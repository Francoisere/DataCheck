"""
Servicio asíncrono de notificación por correo electrónico para DataCheck.cl.
Soporta:
- Plantilla HTML con la identidad visual oficial de DataCheck.cl (Bricolage Grotesque, paleta clara y logo embebido CID).
- Envío instantáneo de diagnóstico actual y notificaciones de re-auditoría programada con comparativa "Antes vs. Después".
- Adjunto de reporte técnico en PDF generado en memoria.
- Modo graceful fallback para entornos locales sin servidor SMTP activo (no rompe el worker).
"""

import base64
import html as html_lib
import logging
import os
from email.message import EmailMessage
from typing import Dict, Any, List, Optional

import aiosmtplib

from src.core.config import settings

logger = logging.getLogger(__name__)

TEMPLATE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "templates",
    "email_notification.html",
)

LOGO_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "ui",
    "img",
    "datacheck-logo.png",
)


def _format_verdict_label(verdict: str) -> str:
    mapping = {
        "APROBADO": "Aprobado",
        "CON_OBSERVACIONES": "Con observaciones",
        "RECHAZADO": "Rechazado",
        "NO_ACCESIBLE": "No accesible",
    }
    return mapping.get(str(verdict or "").upper(), str(verdict or "").replace("_", " ").title())


class EmailService:
    @staticmethod
    def build_email_content(
        target_url: str,
        verdict: str,
        score: int,
        previous_verdict: str,
        previous_score: int,
        verdict_summary: str,
        findings_count: int,
        download_url: Optional[str] = None,
        comparison: Optional[Dict[str, Any]] = None,
        custom_snippets: Optional[List[Dict[str, Any]]] = None,
        pilares: Optional[Dict[str, Any]] = None,
        is_instant_diagnostic: bool = False,
        embed_logo_cid: bool = False,
    ) -> str:
        """Genera el HTML del correo con la identidad visual oficial de DataCheck.cl."""
        verdict_colors = {
            "APROBADO": "#1b7f4b",
            "CON_OBSERVACIONES": "#b45f06",
            "RECHAZADO": "#c62828",
            "NO_ACCESIBLE": "#0e1b33",
        }
        verdict_color = verdict_colors.get(verdict, "#0e1b33")
        verdict_display = _format_verdict_label(verdict)

        score_delta = int(score) - int(previous_score)
        if comparison and isinstance(comparison.get("score_comparison"), dict):
            score_delta = int(comparison["score_comparison"].get("delta", score_delta))

        if score_delta > 0:
            delta_label = f"+{score_delta} pts"
            delta_color = "#1b7f4b"
        elif score_delta < 0:
            delta_label = f"{score_delta} pts"
            delta_color = "#c62828"
        else:
            delta_label = "0 pts (Sin cambio)"
            delta_color = "#5b6478"

        transition_status = "UNCHANGED"
        if comparison and isinstance(comparison.get("verdict_transition"), dict):
            transition_status = comparison["verdict_transition"].get("status", "UNCHANGED")
        elif score_delta > 0 or (previous_verdict == "RECHAZADO" and verdict == "APROBADO"):
            transition_status = "IMPROVED"
        elif score_delta < 0:
            transition_status = "REGRESSED"

        transition_labels = {
            "IMPROVED": "Mejoró",
            "REGRESSED": "Regresión",
            "UNCHANGED": "Sin cambios",
        }
        transition_label = transition_labels.get(transition_status, transition_status)

        has_comparison = bool(comparison and comparison.get("has_previous")) or (not is_instant_diagnostic)

        # Logo oficial incrustado como data URI (no genera archivo .png adjunto)
        logo_html = (
            '<div style="font-size:22px; font-weight:700; color:#0e1b33; letter-spacing:-0.02em;">'
            'DataCheck<span style="color:#2250d6;">.cl</span></div>'
        )
        if embed_logo_cid and os.path.exists(LOGO_PATH):
            try:
                with open(LOGO_PATH, "rb") as img_f:
                    logo_b64 = base64.b64encode(img_f.read()).decode("ascii")
                logo_html = (
                    f'<img src="data:image/png;base64,{logo_b64}" alt="DataCheck.cl" width="154" height="41" '
                    'style="display:block; height:41px; width:auto; border:0;">'
                )
            except Exception as img_err:
                logger.debug(f"No se pudo codificar el logo para el correo: {img_err}")

        if is_instant_diagnostic:
            email_subtitle = "Diagnóstico Técnico de Cumplimiento de Datos Personales (Ley N° 21.719 / 19.628)"
            intro_paragraph = (
                f"Te enviamos el diagnóstico técnico generado para <strong>{html_lib.escape(str(target_url))}</strong> "
                "junto con el informe PDF oficial adjunto y los parches de remediación sugeridos."
            )
        else:
            email_subtitle = "Informe de Re-auditoría Programada de Datos Personales (Ley N° 21.719 / 19.628)"
            intro_paragraph = (
                f"Se ha completado la re-auditoría automática programada para "
                f"<strong>{html_lib.escape(str(target_url))}</strong>."
            )

        delta_badge_html = (
            f'<span class="delta-pill">{html_lib.escape(delta_label)}</span>'
            if has_comparison
            else ""
        )

        # Bloque de Pilares (cuando se provee)
        pilares_summary_html = ""
        if pilares:
            pilar_meta = [
                ("politica_privacidad", "Política de Privacidad"),
                ("canales_arco", "Derechos ARCO"),
                ("consentimiento_cookies", "Consentimiento y Cookies"),
            ]
            rows = []
            for key, label in pilar_meta:
                p = pilares.get(key)
                if not p:
                    continue
                st = str(p.get("status", "FALLA")).upper()
                st_color = "#1b7f4b" if st == "CUMPLE" else ("#b45f06" if st == "OBSERVACION" else "#c62828")
                st_label = "Cumple" if st == "CUMPLE" else ("Observación" if st == "OBSERVACION" else "Falla")
                rows.append(
                    f"<tr>"
                    f"<td data-label='Pilar'><strong>{label}</strong></td>"
                    f"<td data-label='Estado'><strong style='color:{st_color};'>{st_label}</strong></td>"
                    f"<td data-label='Puntaje'>{p.get('score', 0)} / {p.get('max_score', 35)} pts</td>"
                    f"</tr>"
                )
            if rows:
                pilares_summary_html = (
                    '<div class="section-box">'
                    '<p class="section-title">Evaluación por Pilares Normativos</p>'
                    '<div class="table-wrap">'
                    '<table class="comp-table">'
                    '<thead><tr><th style="width:46%;">Pilar</th><th style="width:27%;">Estado</th><th style="width:27%;">Puntaje</th></tr></thead>'
                    f'<tbody>{"".join(rows)}</tbody>'
                    '</table>'
                    '</div>'
                    '</div>'
                )

        # Bloque de Rastreadores Diff
        trackers_diff_html = ""
        if comparison and isinstance(comparison.get("trackers_diff"), dict):
            td = comparison["trackers_diff"]
            remediated = td.get("remediated") or []
            persistent = td.get("persistent") or []
            regressions = td.get("regressions") or []

            parts = []
            if remediated:
                items_str = ", ".join(f"<code>{html_lib.escape(str(r.get('valor')))}</code> ({html_lib.escape(str(r.get('tipo')))})" for r in remediated)
                parts.append(f"<p style='margin:6px 0; color:#1b7f4b;'><strong>Rastreadores Remediados ({len(remediated)}):</strong> {items_str}</p>")
            if persistent:
                items_str = ", ".join(f"<code>{html_lib.escape(str(p.get('valor')))}</code>" for p in persistent)
                parts.append(f"<p style='margin:6px 0; color:#b45f06;'><strong>Rastreadores Persistentes ({len(persistent)}):</strong> {items_str}</p>")
            if regressions:
                items_str = ", ".join(f"<code>{html_lib.escape(str(reg.get('valor')))}</code> ({html_lib.escape(str(reg.get('tipo')))})" for reg in regressions)
                parts.append(f"<p style='margin:6px 0; color:#c62828;'><strong>Nuevas Regresiones ({len(regressions)}):</strong> {items_str}</p>")

            if parts:
                trackers_diff_html = "<div class='tracker-box'>" + "".join(parts) + "</div>"

        # Bloque Comparativa Antes vs Después
        comparison_section_html = ""
        if has_comparison:
            comparison_section_html = (
                '<div class="section-box">'
                '<p class="section-title">Comparativa de Evolución (Antes vs. Después)</p>'
                '<div class="table-wrap">'
                '<table class="comp-table">'
                '<thead><tr><th style="width:24%;">Métrica</th><th style="width:26%;">Anterior</th><th style="width:26%;">Actual</th><th style="width:24%;">Variación</th></tr></thead>'
                '<tbody>'
                f'<tr><td data-label="Métrica"><strong>Dictamen</strong></td><td data-label="Auditoría Anterior">{html_lib.escape(str(previous_verdict))}</td>'
                f'<td data-label="Auditoría Actual"><strong style="color:{verdict_color};">{html_lib.escape(str(verdict))}</strong></td>'
                f'<td data-label="Variación" data-status="{html_lib.escape(transition_status)}">{html_lib.escape(transition_label)}</td></tr>'
                f'<tr><td data-label="Métrica"><strong>Puntaje Global</strong></td><td data-label="Auditoría Anterior">{previous_score} pts</td>'
                f'<td data-label="Auditoría Actual"><strong>{score} pts</strong></td>'
                f'<td data-label="Variación"><strong style="color:{delta_color};">{html_lib.escape(delta_label)}</strong></td></tr>'
                f'<tr><td data-label="Métrica"><strong>Evidencias</strong></td><td data-label="Detalle" colspan="3">{findings_count} hallazgos registrados</td></tr>'
                '</tbody></table>'
                '</div>'
                f'{trackers_diff_html}'
                '</div>'
            )

        # Bloque Acción Rápida (Snippet Personalizado Prioritario)
        quick_patch_html = ""
        if custom_snippets:
            primary = custom_snippets[0]
            p_title = html_lib.escape(str(primary.get("title", "Parche prioritario de remediación")))
            p_desc = html_lib.escape(str(primary.get("description", "")))
            p_code = html_lib.escape(str(primary.get("code", ""))[:1200])
            quick_patch_html = (
                "<div class='section-box' style='border-left:4px solid #2250d6;'>"
                f"<p style='margin:0 0 6px 0; color:#2250d6; font-weight:700; font-size:14px;'>Acción Rápida — {p_title}</p>"
                f"<p style='margin:0 0 10px 0; font-size:13px; color:#5b6478;'>{p_desc}</p>"
                f"<pre class='snippet-pre'>{p_code}</pre>"
                "</div>"
            )

        resolved_pdf_url = ""
        if download_url:
            raw_dl = str(download_url).strip()
            if raw_dl.startswith("http://") or raw_dl.startswith("https://"):
                resolved_pdf_url = raw_dl
            elif raw_dl.startswith("/"):
                resolved_pdf_url = f"{settings.PUBLIC_BASE_URL.rstrip('/')}{raw_dl}"

        top_pdf_actions_html = ""
        download_button_html = ""
        if resolved_pdf_url:
            safe_dl_url = html_lib.escape(resolved_pdf_url)
            inline_sep = "&" if "?" in resolved_pdf_url else "?"
            safe_inline_url = html_lib.escape(f"{resolved_pdf_url}{inline_sep}inline=true")
            top_pdf_actions_html = (
                "<div class='pdf-actions-box'>"
                f"<a href='{safe_inline_url}' target='_blank' rel='noopener noreferrer' class='pdf-btn-primary'>Abrir informe PDF</a>"
                f"<a href='{safe_dl_url}' target='_blank' rel='noopener noreferrer' class='pdf-btn-secondary'>Descargar PDF</a>"
                "</div>"
            )
            download_button_html = (
                f'<a href="{safe_dl_url}" target="_blank" rel="noopener noreferrer" class="btn" style="color:#ffffff;">Descargar Informe PDF</a>'
            )

        if os.path.exists(TEMPLATE_PATH):
            with open(TEMPLATE_PATH, "r", encoding="utf-8") as f:
                template = f.read()
            return (
                template.replace("{{logo_html}}", logo_html)
                .replace("{{email_subtitle}}", email_subtitle)
                .replace("{{top_pdf_actions_html}}", top_pdf_actions_html)
                .replace("{{intro_paragraph}}", intro_paragraph)
                .replace("{{target_url}}", html_lib.escape(str(target_url)))
                .replace("{{verdict}}", html_lib.escape(str(verdict)))
                .replace("{{verdict_display}}", html_lib.escape(verdict_display))
                .replace("{{score}}", str(score))
                .replace("{{verdict_summary}}", html_lib.escape(str(verdict_summary)))
                .replace("{{verdict_color}}", verdict_color)
                .replace("{{delta_color}}", delta_color)
                .replace("{{delta_badge_html}}", delta_badge_html)
                .replace("{{pilares_summary_html}}", pilares_summary_html)
                .replace("{{comparison_section_html}}", comparison_section_html)
                .replace("{{quick_patch_html}}", quick_patch_html)
                .replace("{{download_button_html}}", download_button_html)
            )

        return f"""<!DOCTYPE html>
<html lang="es">
<body>
  <p>Diagnóstico para {target_url}: {verdict} ({score}/100 pts, {delta_label}).</p>
  {comparison_section_html}
  {quick_patch_html}
</body>
</html>"""

    @classmethod
    async def send_audit_notification(
        cls,
        to_email: str,
        target_url: str,
        verdict: str,
        score: int,
        previous_verdict: str,
        previous_score: int,
        verdict_summary: str,
        findings_count: int,
        pdf_bytes: Optional[bytes] = None,
        download_url: Optional[str] = None,
        comparison: Optional[Dict[str, Any]] = None,
        custom_snippets: Optional[List[Dict[str, Any]]] = None,
        pilares: Optional[Dict[str, Any]] = None,
        is_instant_diagnostic: bool = False,
    ) -> bool:
        """
        Despacha el correo de notificación por SMTP asíncrono con el logo oficial embebido (CID)
        y el PDF adjunto.
        """
        has_logo_file = os.path.exists(LOGO_PATH)
        html_content = cls.build_email_content(
            target_url=target_url,
            verdict=verdict,
            score=score,
            previous_verdict=previous_verdict,
            previous_score=previous_score,
            verdict_summary=verdict_summary,
            findings_count=findings_count,
            download_url=download_url,
            comparison=comparison,
            custom_snippets=custom_snippets,
            pilares=pilares,
            is_instant_diagnostic=is_instant_diagnostic,
            embed_logo_cid=has_logo_file,
        )

        message = EmailMessage()
        message["From"] = settings.SMTP_FROM_EMAIL
        message["To"] = to_email
        if is_instant_diagnostic:
            message["Subject"] = f"[DataCheck.cl] Diagnóstico de Cumplimiento: {target_url} ({verdict})"
        else:
            message["Subject"] = f"[DataCheck.cl] Resultado de Re-auditoría: {target_url} ({verdict})"

        message.set_content(
            f"Diagnóstico DataCheck.cl para {target_url}: {verdict} ({score}/100 pts).\n"
            f"Resumen: {verdict_summary}\n"
            f"Revise el informe PDF adjunto para más detalles."
        )
        message.add_alternative(html_content, subtype="html")

        # Adjuntar PDF si fue provisto
        if pdf_bytes:
            safe_domain = target_url.replace("https://", "").replace("http://", "").split("/")[0] or "sitio"
            prefix = "DataCheck_Diagnostico" if is_instant_diagnostic else "DataCheck_ReAuditoria"
            filename = f"{prefix}_{safe_domain}.pdf"
            message.add_attachment(
                pdf_bytes,
                maintype="application",
                subtype="pdf",
                filename=filename
            )

        try:
            logger.info(f"Enviando correo de notificación a {to_email} vía {settings.SMTP_HOST}:{settings.SMTP_PORT}...")
            use_tls = settings.SMTP_TLS
            start_tls = True if settings.SMTP_PORT == 587 else False
            if use_tls:
                start_tls = False

            await aiosmtplib.send(
                message,
                hostname=settings.SMTP_HOST,
                port=settings.SMTP_PORT,
                username=settings.SMTP_USER or None,
                password=settings.SMTP_PASSWORD or None,
                use_tls=use_tls,
                start_tls=start_tls,
                timeout=15
            )
            logger.info(f"Correo de notificación enviado exitosamente a {to_email}")
            return True

        except Exception as e:
            logger.warning(
                f"No se pudo despachar el correo SMTP a {to_email} (Servidor SMTP no disponible o simulado): {e}"
            )
            return False
