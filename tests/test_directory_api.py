"""
Pruebas de integración para el Directorio Público de Sitios Auditados (src/api/routes/directory.py).
Valida:
- Agregación por dominio y exclusión de auditorías fallidas (page_load_status = 0).
- Cálculo de métricas agregadas (total_sites_audited, compliance_rate_percent, top_trackers).
- Filtros por veredicto, ordenamiento y paginación (limit / offset).
- Privacy by Design: nunca expone correos de re-auditoría ni parámetros sensibles.
"""

from datetime import datetime, timedelta, timezone

import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.api.main import app
from src.db.models import (
    Auditoria,
    AuditoriaProgramada,
    EvidenciaRastreador,
    SitioAnalizado,
)
from src.db.session import Base, get_db_session


@pytest.mark.asyncio
async def test_public_directory_filters_pagination_stats_and_privacy():
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSession = async_sessionmaker(test_engine, class_=AsyncSession, expire_on_commit=False)

    t0 = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
    async with TestSession() as session:
        # Sitio 1: RECHAZADO (2 auditorías válidas + 1 WAF inválida)
        s1 = SitioAnalizado(url_normalizada="https://retail-a.cl/", dominio="www.retail-a.cl")
        # Sitio 2: APROBADO (1 auditoría válida)
        s2 = SitioAnalizado(url_normalizada="https://institucion-b.cl/", dominio="institucion-b.cl")
        # Sitio 3: CON_OBSERVACIONES (1 auditoría válida)
        s3 = SitioAnalizado(url_normalizada="https://portal-c.cl/", dominio="portal-c.cl")
        # Sitio 4: Solo WAF inválida (no debe aparecer en el directorio)
        s4 = SitioAnalizado(url_normalizada="https://bloqueado-d.cl/", dominio="bloqueado-d.cl")
        session.add_all([s1, s2, s3, s4])
        await session.flush()

        a1_old = Auditoria(
            sitio_id=s1.id, ejecutada_en=t0, page_load_status=1,
            verdict="RECHAZADO", score=30, duracion_ms=1200, resumen="Antigua"
        )
        a1_new = Auditoria(
            sitio_id=s1.id, ejecutada_en=t0 + timedelta(days=1), page_load_status=1,
            verdict="RECHAZADO", score=45, duracion_ms=1100, resumen="Actual"
        )
        a1_waf = Auditoria(
            sitio_id=s1.id, ejecutada_en=t0 + timedelta(days=2), page_load_status=0,
            verdict="NO_ACCESIBLE", score=0, duracion_ms=500, resumen="WAF"
        )
        a2 = Auditoria(
            sitio_id=s2.id, ejecutada_en=t0 + timedelta(hours=5), page_load_status=1,
            verdict="APROBADO", score=100, duracion_ms=900, resumen="Conforme"
        )
        a3 = Auditoria(
            sitio_id=s3.id, ejecutada_en=t0 + timedelta(hours=10), page_load_status=1,
            verdict="CON_OBSERVACIONES", score=75, duracion_ms=1000, resumen="Obs"
        )
        a4_waf = Auditoria(
            sitio_id=s4.id, ejecutada_en=t0 + timedelta(hours=12), page_load_status=0,
            verdict="NO_ACCESIBLE", score=0, duracion_ms=400, resumen="Bloqueado"
        )
        session.add_all([a1_old, a1_new, a1_waf, a2, a3, a4_waf])
        await session.flush()

        session.add_all([
            EvidenciaRastreador(auditoria_id=a1_new.id, tipo="DOMINIO", valor="google-analytics.com", categoria="Analítica"),
            EvidenciaRastreador(auditoria_id=a1_new.id, tipo="COOKIE", valor="_ga", categoria="Analítica"),
            EvidenciaRastreador(auditoria_id=a3.id, tipo="DOMINIO", valor="google-analytics.com", categoria="Analítica"),
        ])

        # Registrar una re-auditoría programada con correo sensible para comprobar Privacy by Design
        sched = AuditoriaProgramada(
            sitio_id=s1.id,
            ultima_auditoria_id=a1_new.id,
            email_notificacion="correo-privado-sensible@retail-a.cl",
            intervalo_tipo="DEMO_2_MIN",
            proxima_ejecucion_en=t0 + timedelta(days=3),
            estado="PENDIENTE",
        )
        session.add(sched)
        await session.commit()

    async def override_db():
        async with TestSession() as s:
            yield s

    app.dependency_overrides[get_db_session] = override_db
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Consulta completa (default: most_audited)
            res = await client.get("/api/v1/public/directory?verdict=ALL&sort=most_audited&limit=20&offset=0")
            assert res.status_code == 200
            raw_text = res.text
            # Privacy by Design: jamás exponer el correo de re-auditoría
            assert "correo-privado-sensible@retail-a.cl" not in raw_text

            data = res.json()
            assert data["stats"]["total_sites_audited"] == 3  # Excluyó bloqueado-d.cl
            assert data["stats"]["compliance_rate_percent"] == 33.3
            assert data["stats"]["top_trackers"][0] == "google-analytics.com"

            assert data["total_items"] == 3
            assert len(data["items"]) == 3
            # El más auditado es retail-a.cl (2 auditorías válidas)
            assert data["items"][0]["domain"] == "retail-a.cl"
            assert data["items"][0]["audit_count"] == 2
            assert data["items"][0]["latest_verdict"] == "RECHAZADO"
            assert data["items"][0]["latest_score"] == 45
            assert data["items"][0]["detected_trackers_count"] == 2

            # 2. Filtro por veredicto APROBADO
            res_ok = await client.get("/api/v1/public/directory?verdict=APROBADO")
            assert res_ok.status_code == 200
            d_ok = res_ok.json()
            assert d_ok["total_items"] == 1
            assert d_ok["items"][0]["domain"] == "institucion-b.cl"

            # 3. Paginación y ordenamiento por mayor puntaje
            res_page = await client.get("/api/v1/public/directory?sort=highest_score&limit=1&offset=1")
            assert res_page.status_code == 200
            d_page = res_page.json()
            assert d_page["total_items"] == 3
            assert len(d_page["items"]) == 1
            assert d_page["items"][0]["domain"] == "portal-c.cl"  # 2° puntaje más alto (75)

            # 4. Endpoint independiente /api/v1/public/stats
            res_stats = await client.get("/api/v1/public/stats")
            assert res_stats.status_code == 200
            assert res_stats.json()["total_sites_audited"] == 3
    finally:
        app.dependency_overrides.pop(get_db_session, None)
        await test_engine.dispose()
