"""
Servicio de Gestión de Re-auditorías Programadas (DataCheck.cl).
Cumple con RF-SCHED-03, RF-SCHED-04, RF-SCHED-05, RF-SCHED-06 y RNF-PRIV-01:
- Registro de tareas programadas vinculadas a la auditoría anterior y al sitio.
- Consulta de tareas vencidas (proxima_ejecucion_en <= now).
- Ejecución desatendida del escaneo (reutilizando AuditService como caja negra).
- Generación de informe PDF en memoria y despacho de notificación por correo (EmailService).
"""

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional

from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from src.db.session import AsyncSessionLocal
from src.db.models import AuditoriaProgramada, Auditoria, Hallazgo, SitioAnalizado, utc_now
from src.db.repositories.audit_repository import AuditRepository
from src.services.audit_service import AuditService
from src.services.comparison_service import ComparisonService
from src.services.email_service import EmailService
from src.services.pdf_report_service import PdfReportService
from src.services.remediation_generator import RemediationGenerator

logger = logging.getLogger(__name__)

VALID_INTERVAL_MODES = {
    "INSTANT_NOW",
    "PROD_7_DAYS",
    "PROD_15_DAYS",
    "PROD_30_DAYS",
    "CUSTOM_DATE",
    "DEMO_2_MIN",
}


class ScheduleService:
    @classmethod
    async def _dispatch_instant_diagnostic(
        cls,
        db: AsyncSession,
        auditoria: Auditoria,
        to_email: str,
        base_url: Optional[str] = None,
    ) -> bool:
        """
        Construye el informe PDF y envía de forma instantánea el diagnóstico actual
        al correo indicado sin esperar una nueva ejecución en segundo plano.
        """
        sitio_url = auditoria.sitio.url_normalizada if auditoria.sitio else "https://sitio.cl/"

        pilares_dict: Dict[str, Any] = {}
        findings_list: List[Dict[str, Any]] = []
        for rp in (getattr(auditoria, "resultados_pilares", None) or []):
            pilares_dict[rp.pilar.lower()] = {
                "status": rp.estado,
                "score": rp.puntaje,
                "max_score": rp.puntaje_max,
            }
            h_stmt = select(Hallazgo).where(Hallazgo.resultado_pilar_id == rp.id)
            h_res = await db.execute(h_stmt)
            for h in h_res.scalars().all():
                findings_list.append({
                    "pilar": rp.pilar,
                    "status": h.severidad,
                    "title": h.titulo,
                    "detail": h.detalle,
                    "technical_raw": h.technical_raw,
                    "remediation_ticket": h.recomendacion,
                })

        evidencias = getattr(auditoria, "evidencias_rastreadores", None) or []
        tracker_domains = [ev.valor for ev in evidencias if ev.tipo == "DOMINIO"]
        tracker_cookies = [ev.valor for ev in evidencias if ev.tipo == "COOKIE"]

        custom_snippets = RemediationGenerator.generate_custom_snippets(
            target_url=sitio_url,
            tracker_domains=tracker_domains,
            tracker_cookies=tracker_cookies,
            findings=findings_list,
            pilares=pilares_dict,
        )

        comparison = None
        previous_verdict = auditoria.verdict
        previous_score = int(auditoria.score or 0)
        try:
            if getattr(auditoria, "sitio_id", None) and getattr(auditoria, "ejecutada_en", None):
                prev_audit = await AuditRepository.get_previous_valid_audit(
                    db=db,
                    sitio_id=auditoria.sitio_id,
                    current_executed_at=auditoria.ejecutada_en,
                    current_audit_id=auditoria.id,
                )
                if prev_audit is not None:
                    comparison = ComparisonService.compare_audits(
                        current_audit=auditoria,
                        previous_audit=prev_audit,
                    )
                    previous_verdict = prev_audit.verdict
                    previous_score = int(prev_audit.score or 0)
        except Exception as ce:
            logger.debug(f"No se pudo calcular comparativa previa para envío instantáneo: {ce}")

        audit_payload = {
            "target_url": sitio_url,
            "page_load_status": auditoria.page_load_status,
            "verdict": auditoria.verdict,
            "score": int(auditoria.score or 0),
            "verdict_summary": auditoria.resumen or "",
            "pilares": pilares_dict,
            "findings": findings_list,
            "custom_snippets": custom_snippets,
            "comparison": comparison,
        }

        pdf_bytes = None
        try:
            pdf_bytes = PdfReportService.generate_pdf_report(audit_payload).getvalue()
        except Exception as pe:
            logger.warning(f"No se pudo generar PDF para envío instantáneo {auditoria.id}: {pe}")

        pdf_url = f"{base_url.rstrip('/')}/api/v1/audits/{auditoria.id}/pdf" if base_url else f"/api/v1/audits/{auditoria.id}/pdf"

        return await EmailService.send_audit_notification(
            to_email=to_email,
            target_url=sitio_url,
            verdict=auditoria.verdict,
            score=int(auditoria.score or 0),
            previous_verdict=previous_verdict,
            previous_score=previous_score,
            verdict_summary=auditoria.resumen or "",
            findings_count=len(findings_list),
            pdf_bytes=pdf_bytes,
            download_url=pdf_url,
            comparison=comparison,
            custom_snippets=custom_snippets,
            pilares=pilares_dict,
            is_instant_diagnostic=True,
        )

    @classmethod
    async def create_schedule(
        cls,
        db: AsyncSession,
        audit_id: str,
        email: str,
        interval_mode: str = "INSTANT_NOW",
        custom_scheduled_at: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> AuditoriaProgramada:
        """
        Registra un envío inmediato de diagnóstico (INSTANT_NOW) o una re-evaluación
        programada en estado PENDIENTE (PROD_7_DAYS, PROD_15_DAYS, PROD_30_DAYS, CUSTOM_DATE, DEMO_2_MIN).
        """
        # 1. Validación de UUID
        try:
            val_uuid = uuid.UUID(audit_id)
        except (ValueError, AttributeError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="El identificador de auditoría provisto no tiene un formato UUID válido."
            )

        # 2. Validación de correo (Privacy by design: solo sintaxis básica y sin logging)
        clean_email = email.strip() if email else ""
        if not clean_email or "@" not in clean_email or "." not in clean_email.split("@")[-1]:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="El formato del correo electrónico ingresado no es válido."
            )

        # 3. Validación de intervalo
        if interval_mode not in VALID_INTERVAL_MODES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Modo de intervalo inválido: '{interval_mode}'. "
                    "Use 'INSTANT_NOW', 'PROD_7_DAYS', 'PROD_15_DAYS', 'PROD_30_DAYS' o 'CUSTOM_DATE'."
                )
            )

        # 4. Consulta de auditoría previa
        stmt = (
            select(Auditoria)
            .options(
                selectinload(Auditoria.sitio),
                selectinload(Auditoria.resultados_pilares),
                selectinload(Auditoria.evidencias_rastreadores),
            )
            .where(Auditoria.id == val_uuid)
        )
        res = await db.execute(stmt)
        auditoria = res.scalar_one_or_none()

        if not auditoria:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No se encontró ninguna auditoría con ID: {audit_id}"
            )

        now = utc_now()

        # 5. Caso A: Envío instantáneo del diagnóstico actual al correo (permitido para cualquier veredicto)
        if interval_mode == "INSTANT_NOW":
            await cls._dispatch_instant_diagnostic(
                db=db,
                auditoria=auditoria,
                to_email=clean_email,
                base_url=base_url,
            )
            schedule = AuditoriaProgramada(
                sitio_id=auditoria.sitio_id,
                ultima_auditoria_id=auditoria.id,
                email_notificacion=clean_email,
                intervalo_tipo="INSTANT_NOW",
                proxima_ejecucion_en=now,
                estado="COMPLETADA",
                ejecutado_en=now,
                nueva_auditoria_id=auditoria.id,
            )
            db.add(schedule)
            await db.commit()
            await db.refresh(schedule)

            stmt_refresh = (
                select(AuditoriaProgramada)
                .options(selectinload(AuditoriaProgramada.sitio))
                .where(AuditoriaProgramada.id == schedule.id)
            )
            res_refresh = await db.execute(stmt_refresh)
            refreshed_schedule = res_refresh.scalar_one()
            logger.info(f"Diagnóstico instantáneo enviado y registrado con ID: {schedule.id}")
            return refreshed_schedule

        # 6. Caso B: Re-auditoría futura (solo sitios con brechas: RECHAZADO o CON_OBSERVACIONES)
        if auditoria.verdict not in ("RECHAZADO", "CON_OBSERVACIONES"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Solo se pueden programar re-evaluaciones para sitios con veredicto RECHAZADO o CON_OBSERVACIONES."
            )

        # 7. Cálculo de fecha de ejecución
        if interval_mode == "DEMO_2_MIN":
            next_run = now + timedelta(minutes=2)
        elif interval_mode == "PROD_7_DAYS":
            next_run = now + timedelta(days=7)
        elif interval_mode == "PROD_15_DAYS":
            next_run = now + timedelta(days=15)
        elif interval_mode == "PROD_30_DAYS":
            next_run = now + timedelta(days=30)
        elif interval_mode == "CUSTOM_DATE":
            if not custom_scheduled_at or not custom_scheduled_at.strip():
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Debe seleccionar una fecha y hora personalizada para el modo CUSTOM_DATE."
                )
            try:
                parsed_dt = datetime.fromisoformat(custom_scheduled_at.strip().replace("Z", "+00:00"))
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                else:
                    parsed_dt = parsed_dt.astimezone(timezone.utc)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="El formato de la fecha personalizada no es válido (use ISO 8601)."
                )
            if parsed_dt <= now + timedelta(seconds=30):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="La fecha personalizada debe ser posterior a la hora actual."
                )
            if parsed_dt > now + timedelta(days=365):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="La fecha personalizada no puede superar los 365 días desde hoy."
                )
            next_run = parsed_dt
        else:
            next_run = now + timedelta(days=15)

        schedule = AuditoriaProgramada(
            sitio_id=auditoria.sitio_id,
            ultima_auditoria_id=auditoria.id,
            email_notificacion=clean_email,
            intervalo_tipo=interval_mode,
            proxima_ejecucion_en=next_run,
            estado="PENDIENTE"
        )
        db.add(schedule)
        await db.commit()
        await db.refresh(schedule)

        # Cargar relaciones necesarias para la respuesta
        stmt_refresh = (
            select(AuditoriaProgramada)
            .options(selectinload(AuditoriaProgramada.sitio))
            .where(AuditoriaProgramada.id == schedule.id)
        )
        res_refresh = await db.execute(stmt_refresh)
        refreshed_schedule = res_refresh.scalar_one()

        logger.info(f"Re-auditoría programada creada con ID: {schedule.id} para {interval_mode}")
        return refreshed_schedule

    @classmethod
    async def get_schedule(cls, db: AsyncSession, schedule_id: str) -> Optional[AuditoriaProgramada]:
        """Obtiene una auditoría programada por su UUID."""
        try:
            val_uuid = uuid.UUID(schedule_id)
        except (ValueError, AttributeError):
            return None

        stmt = (
            select(AuditoriaProgramada)
            .options(
                selectinload(AuditoriaProgramada.sitio),
                selectinload(AuditoriaProgramada.ultima_auditoria),
                selectinload(AuditoriaProgramada.nueva_auditoria)
            )
            .where(AuditoriaProgramada.id == val_uuid)
        )
        res = await db.execute(stmt)
        return res.scalar_one_or_none()

    @classmethod
    async def get_due_schedules(cls, db: AsyncSession) -> List[AuditoriaProgramada]:
        """Consulta tareas pendientes cuya proxima_ejecucion_en sea menor o igual a ahora."""
        now = utc_now()
        stmt = (
            select(AuditoriaProgramada)
            .options(selectinload(AuditoriaProgramada.sitio))
            .where(
                AuditoriaProgramada.estado == "PENDIENTE",
                AuditoriaProgramada.proxima_ejecucion_en <= now
            )
            .order_by(AuditoriaProgramada.proxima_ejecucion_en.asc())
        )
        res = await db.execute(stmt)
        return list(res.scalars().all())

    @classmethod
    async def process_due_schedules(cls) -> None:
        """
        Paso del worker periódico:
        1. Consulta tareas vencidas.
        2. Marca su estado en PROCESANDO atómicamente para evitar colisiones.
        3. Despacha tareas asíncronas para su ejecución.
        """
        async with AsyncSessionLocal() as session:
            try:
                due_schedules = await cls.get_due_schedules(session)
                if not due_schedules:
                    return

                logger.info(f"Scheduler encontró {len(due_schedules)} auditoría(s) vencida(s) para ejecutar.")
                task_ids = []
                for sched in due_schedules:
                    sched.estado = "PROCESANDO"
                    task_ids.append(sched.id)
                await session.commit()

                for task_id in task_ids:
                    asyncio.create_task(cls.execute_scheduled_audit(task_id))
            except Exception as e:
                logger.warning(f"Error consultando tareas vencidas en el scheduler: {e}")

    @classmethod
    async def execute_scheduled_audit(cls, schedule_id: uuid.UUID) -> None:
        """
        Ejecuta el ciclo de re-auditoría para una tarea programada:
        1. Rescata la URL original.
        2. Llama a AuditService.execute_audit (Scraping pasivo Playwright + RulesEngine).
        3. Persiste la nueva auditoría en la base de datos.
        4. Genera el PDF en memoria.
        5. Envía la notificación con comparativa y PDF adjunto por correo electrónico.
        6. Marca la tarea como COMPLETADA (o maneja reintentos en caso de fallo).
        """
        async with AsyncSessionLocal() as session:
            try:
                stmt = (
                    select(AuditoriaProgramada)
                    .options(
                        selectinload(AuditoriaProgramada.sitio),
                        selectinload(AuditoriaProgramada.ultima_auditoria)
                    )
                    .where(AuditoriaProgramada.id == schedule_id)
                )
                res = await session.execute(stmt)
                schedule = res.scalar_one_or_none()

                if not schedule:
                    logger.error(f"Auditoría programada no encontrada: {schedule_id}")
                    return

                target_url = schedule.sitio.url_normalizada if schedule.sitio else None
                if not target_url:
                    logger.error(f"No se encontró URL asociada a la auditoría programada: {schedule_id}")
                    schedule.estado = "FALLIDA"
                    await session.commit()
                    return

                logger.info(f"Iniciando re-auditoría automática para {target_url} (Tarea {schedule_id})...")

                # Ejecutar auditoría pasiva reutilizando el servicio como caja negra
                audit_service = AuditService()
                new_audit_result = await audit_service.execute_audit(
                    raw_url=target_url,
                    db_session=session
                )

                new_audit_id_str = new_audit_result.get("audit_id")
                new_audit_id = uuid.UUID(new_audit_id_str) if new_audit_id_str else None

                # Calcular comparativa evolutiva si no vino pre-calculada y existe auditoría previa
                comparison = new_audit_result.get("comparison")
                if not comparison and schedule.ultima_auditoria:
                    comparison = ComparisonService.compare_audits(
                        current_audit=new_audit_result,
                        previous_audit=schedule.ultima_auditoria,
                    )
                    new_audit_result["comparison"] = comparison

                # Generar PDF en memoria
                pdf_bytes = None
                try:
                    pdf_buf = PdfReportService.generate_pdf_report(new_audit_result)
                    pdf_bytes = pdf_buf.getvalue()
                except Exception as pe:
                    logger.warning(f"No se pudo generar PDF para re-auditoría {schedule_id}: {pe}")

                # Datos comparativos
                previous_verdict = schedule.ultima_auditoria.verdict if schedule.ultima_auditoria else "RECHAZADO"
                previous_score = schedule.ultima_auditoria.score if schedule.ultima_auditoria else 0
                download_url = f"/api/v1/audits/{new_audit_id_str}/pdf" if new_audit_id_str else None

                # Despachar correo electrónico
                await EmailService.send_audit_notification(
                    to_email=schedule.email_notificacion,
                    target_url=target_url,
                    verdict=new_audit_result.get("verdict", "RECHAZADO"),
                    score=new_audit_result.get("score", 0),
                    previous_verdict=previous_verdict,
                    previous_score=previous_score,
                    verdict_summary=new_audit_result.get("verdict_summary", ""),
                    findings_count=len(new_audit_result.get("findings", [])),
                    pdf_bytes=pdf_bytes,
                    download_url=download_url,
                    comparison=comparison,
                    custom_snippets=new_audit_result.get("custom_snippets"),
                    pilares=new_audit_result.get("pilares"),
                )

                # Actualizar estado de la tarea programada
                schedule.estado = "COMPLETADA"
                schedule.ejecutado_en = utc_now()
                schedule.nueva_auditoria_id = new_audit_id
                await session.commit()
                logger.info(f"Re-auditoría programada {schedule_id} completada exitosamente.")

            except Exception as e:
                logger.exception(f"Fallo durante la ejecución de la re-auditoría {schedule_id}: {e}")
                try:
                    stmt_err = select(AuditoriaProgramada).where(AuditoriaProgramada.id == schedule_id)
                    res_err = await session.execute(stmt_err)
                    sched_err = res_err.scalar_one_or_none()
                    if sched_err:
                        sched_err.reintentos += 1
                        if sched_err.reintentos >= 3:
                            sched_err.estado = "FALLIDA"
                        else:
                            sched_err.estado = "PENDIENTE"
                        await session.commit()
                except Exception as db_err:
                    logger.error(f"Error al registrar fallo de tarea programada {schedule_id}: {db_err}")
