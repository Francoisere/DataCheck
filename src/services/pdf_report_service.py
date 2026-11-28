"""
Servicio de Generación de Informes de Auditoría en Formato PDF (DataCheck.cl).
Cumple con AC-REP-01, AC-REP-02, AC-LEG-01 y AC-SEC-01:
- Generación de informe formal de diagnóstico en buffer binario (io.BytesIO) en < 3.0 segundos.
- Soporte de sustento normativo Ley 21.719 / 19.628, principios y sanciones APDP.
- Desglose por los 3 pilares legales, hallazgos empíricos y tickets técnicos de remediación.
- Auditoría de Banner de Consentimiento y Marcos Embebidos (iframes y Shadow DOM).
- Disclaimer formal de exención de patrocinio judicial.
"""

import io
import time
from typing import Dict, Any, List
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    HRFlowable,
    KeepTogether
)

from src.core.legal_catalog import get_legal_basis


class NumberedCanvas:
    """Canvas auxiliar para agregar numeración de páginas y pie institucional."""
    pass


class PdfReportService:
    @staticmethod
    def generate_pdf_report(
        audit_data: Dict[str, Any]
    ) -> io.BytesIO:
        """
        Compila el documento PDF formal a partir de los datos estructurados de una auditoría.
        Retorna un buffer BytesIO listo para streaming HTTP.
        """
        start_time = time.perf_counter()

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            leftMargin=36,
            rightMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Estilos tipográficos personalizados
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.HexColor("#0F172A")
        )
        
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#64748B")
        )

        h2_style = ParagraphStyle(
            "SectionH2",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#1E293B"),
            spaceBefore=12,
            spaceAfter=6
        )

        body_style = ParagraphStyle(
            "BodyDark",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#334155"),
            splitLongWords=0,
        )

        cell_style = ParagraphStyle(
            "TableCellDark",
            parent=body_style,
            fontName="Helvetica",
            fontSize=8.5,
            leading=11.5,
            textColor=colors.HexColor("#334155"),
            splitLongWords=0,
        )

        badge_style = ParagraphStyle(
            "BadgeStyle",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=10.5,
            leading=13.5,
            alignment=1,
            splitLongWords=0,
        )

        story = []

        # 1. ENCABEZADO INSTITUCIONAL
        target_url = audit_data.get("target_url", "https://ejemplo.cl")
        verdict = audit_data.get("verdict", "RECHAZADO")
        score = audit_data.get("score", 0)
        timestamp_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M:%S UTC")

        header_table_data = [
            [
                Paragraph("<b>DataCheck.cl</b><br/><font size='8' color='#64748B'>Plataforma de Auditoría de Cumplimiento de Datos Personales (Chile)</font>", title_style),
                Paragraph(f"<b>INFORME TÉCNICO LEGAL</b><br/><font size='8'>Fecha: {timestamp_str}</font>", subtitle_style)
            ]
        ]
        t_header = Table(header_table_data, colWidths=[360, 180])
        t_header.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t_header)
        story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor("#0284C7"), spaceAfter=10))

        # 2. RESUMEN EJECUTIVO Y DICTAMEN
        verdict_colors = {
            "APROBADO": ("#10B981", "#ECFDF5", "#065F46"),
            "CON_OBSERVACIONES": ("#F59E0B", "#FFFBEB", "#92400E"),
            "RECHAZADO": ("#EF4444", "#FEF2F2", "#991B1B"),
            "NO_ACCESIBLE": ("#64748B", "#F1F5F9", "#334155"),
        }
        border_col, bg_col, text_col = verdict_colors.get(verdict, ("#64748B", "#F8FAFC", "#0F172A"))

        verdict_display = escape(str(verdict).replace("_", " "))
        verdict_text = f"<font color='{text_col}'>DICTAMEN: <b>{verdict_display}</b><br/>({score}/100 pts)</font>"
        summary_text = escape(str(audit_data.get("verdict_summary", "")))

        resumen_box_data = [
            [
                Paragraph(verdict_text, badge_style),
                Paragraph(f"<b>Sitio Auditado:</b> {escape(str(target_url))}<br/>{summary_text}", body_style)
            ]
        ]
        t_resumen = Table(resumen_box_data, colWidths=[170, 370])
        t_resumen.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg_col)),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(border_col)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(t_resumen)
        story.append(Spacer(1, 10))

        # 2.5. BLOQUE COMPARATIVO EVOLUTIVO ("ANTES VS. DESPUÉS") SI EXISTE HISTORIAL PREVIO (RF-HIST-04)
        comp = audit_data.get("comparison") or {}
        if isinstance(comp, dict) and comp.get("has_previous"):
            vt = comp.get("verdict_transition") or {}
            sc = comp.get("score_comparison") or {}
            td = comp.get("trackers_diff") or {}
            prev_v = escape(str(vt.get("from", "-")).replace("_", " "))
            curr_v = escape(str(vt.get("to", verdict)).replace("_", " "))
            raw_status = str(vt.get("status", "UNCHANGED"))
            status_labels = {
                "IMPROVED": "Mejoró",
                "REGRESSED": "Regresión",
                "UNCHANGED": "Sin cambios",
            }
            t_status = escape(status_labels.get(raw_status, raw_status))
            prev_sc = sc.get("previous_score", 0)
            curr_sc = sc.get("current_score", score)
            delta_sc = sc.get("delta", 0)
            delta_str = f"+{delta_sc} pts" if delta_sc > 0 else f"{delta_sc} pts"
            remediated_cnt = len(td.get("remediated") or [])
            persistent_cnt = len(td.get("persistent") or [])
            regressions_cnt = len(td.get("regressions") or [])

            story.append(Paragraph("Comparativa Evolutiva (Antes vs. Después)", h2_style))
            comp_table_data = [
                ["Veredicto Anterior", "Veredicto Actual", "Variación Puntaje", "Balance de Rastreadores"],
                [
                    Paragraph(f"<b>{prev_v}</b> ({prev_sc} pts)", cell_style),
                    Paragraph(f"<b>{curr_v}</b> ({curr_sc} pts)", cell_style),
                    Paragraph(f"<b>{delta_str}</b> ({t_status})", cell_style),
                    Paragraph(f"Remediados: <b>{remediated_cnt}</b> &nbsp;|&nbsp; Persistentes: <b>{persistent_cnt}</b> &nbsp;|&nbsp; Regresiones: <b>{regressions_cnt}</b>", cell_style),
                ],
            ]
            t_comp = Table(comp_table_data, colWidths=[115, 115, 100, 210])
            t_comp.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F8FAFC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(t_comp)
            story.append(Spacer(1, 10))

        # 3. TABLA DE EVALUACIÓN POR PILARES (Ley 21.719)
        story.append(Paragraph("1. Evaluación por Pilares Normativos Auditables", h2_style))
        
        pilares = audit_data.get("pilares", {})
        p_priv = pilares.get("politica_privacidad", {})
        p_arco = pilares.get("canales_arco", {})
        p_cook = pilares.get("consentimiento_cookies", {})

        def _fmt_status(raw_st: str) -> str:
            st = str(raw_st or "FALLA").replace("_", " ")
            return "OBSERVACIÓN" if st == "OBSERVACION" else st

        pilares_table_data = [
            ["Pilar Normativo", "Estado", "Puntaje", "Fundamento Ley 21.719"],
            [
                Paragraph("Política de Privacidad y Transparencia", cell_style),
                Paragraph(f"<b>{escape(_fmt_status(p_priv.get('status', 'FALLA')))}</b>", cell_style),
                Paragraph(f"{p_priv.get('score', 0)} / {p_priv.get('max_score', 35)} pts", cell_style),
                Paragraph("Art. 11 (Deber de Transparencia e Información)", cell_style),
            ],
            [
                Paragraph("Canales de Ejercicio de Derechos ARCOP + Bloqueo", cell_style),
                Paragraph(f"<b>{escape(_fmt_status(p_arco.get('status', 'FALLA')))}</b>", cell_style),
                Paragraph(f"{p_arco.get('score', 0)} / {p_arco.get('max_score', 30)} pts", cell_style),
                Paragraph("Arts. 19 a 24 (Acceso, Rectificación, Cancelación, Oposición)", cell_style),
            ],
            [
                Paragraph("Consentimiento Previo y Cookies de Rastreo", cell_style),
                Paragraph(f"<b>{escape(_fmt_status(p_cook.get('status', 'FALLA')))}</b>", cell_style),
                Paragraph(f"{p_cook.get('score', 0)} / {p_cook.get('max_score', 35)} pts", cell_style),
                Paragraph("Arts. 12 y 14 (Principio de Licitud y Opt-in estricto)", cell_style),
            ],
        ]

        t_pilares = Table(pilares_table_data, colWidths=[160, 90, 65, 225])
        t_pilares.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t_pilares)
        story.append(Spacer(1, 10))

        # 4. TABLA DE AUDITORÍA DE BANNER DE CONSENTIMIENTO Y FRAMES (Paso 10 / Fase 3)
        cb = audit_data.get("consent_banner_audit") or {}
        fa = audit_data.get("frames_audit") or {}
        
        banner_detected = cb.get("banner_detected", False)
        cmp_provider = cb.get("cmp_provider") or ("Genérico / Heurístico" if banner_detected else "No detectado")
        has_reject = "Sí" if cb.get("has_reject_option") else "No"
        has_accept = "Sí" if cb.get("has_accept_option") else "No"
        has_settings = "Sí" if cb.get("has_settings_option") else "No"
        buttons_list = ", ".join(cb.get("detected_buttons", [])) or ("Ninguno identificado" if not banner_detected else "Sin botones visibles")
        source_frame = cb.get("banner_source_frame") or "Frame Principal"
        verifiable = "Sí" if cb.get("buttons_verifiable", True) else "No (Shadow DOM Cerrado)"
        
        blocks_val = cb.get("blocks_prior_to_consent")
        if blocks_val is True:
            blocks_str = "Sí (Bloqueo preventivo activo)"
        elif blocks_val is False:
            blocks_str = "No (Trackers detectados pre-consentimiento)"
        else:
            blocks_str = "No aplica"

        total_frames = fa.get("total_frames", 1)
        third_party = fa.get("third_party_frames", 0)
        cmp_frames = fa.get("cmp_frames", 0)

        story.append(Paragraph("2. Auditoría del Banner de Consentimiento y Marcos Embebidos (CMPs / Iframes)", h2_style))

        consent_table_data = [
            ["Parámetro de Consentimiento", "Resultado de Inspección", "Marco y Entorno", "Auditoría de Frames"],
            [
                Paragraph(f"<b>Banner Detectado:</b> {'Sí' if banner_detected else 'No'}<br/><b>Proveedor CMP:</b> {escape(cmp_provider)}", cell_style),
                Paragraph(f"<b>Opción Rechazo:</b> {has_reject}<br/><b>Opción Aceptar:</b> {has_accept}<br/><b>Configuración:</b> {has_settings}", cell_style),
                Paragraph(f"<b>Origen:</b> <font size='7.5'>{escape(source_frame[:45])}</font><br/><b>Verificable:</b> {verifiable}<br/><b>Bloqueo Previo:</b> {blocks_str}", cell_style),
                Paragraph(f"<b>Total Frames:</b> {total_frames}<br/><b>Terceros:</b> {third_party}<br/><b>Frames CMP:</b> {cmp_frames}", cell_style)
            ],
            [
                Paragraph(f"<b>Botones Identificados en Banner:</b> {escape(buttons_list)}", cell_style),
                "", "", ""
            ]
        ]

        t_consent = Table(consent_table_data, colWidths=[135, 135, 140, 130])
        t_consent.setStyle(TableStyle([
            ("SPAN", (0, 2), (3, 2)),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(t_consent)
        story.append(Spacer(1, 10))

        sec_counter = 3

        # 3. TRANSPARENCIA DEL RESPONSABLE (Art. 14 ter Ley 21.719)
        rp = audit_data.get("responsible_party_audit")
        if rp:
            story.append(Paragraph(f"{sec_counter}. Transparencia del Responsable y Canales de Contacto (Art. 14 ter)", h2_style))
            sec_counter += 1

            is_ident = rp.get("identified") or rp.get("representative_found")
            corp = rp.get("corporate_name")
            rut = rp.get("detected_rut")
            mail = rp.get("contact_email")
            addr = rp.get("postal_address")

            ident_lines = []
            if corp:
                ident_lines.append(f"<b>Razón Social:</b> {escape(corp)}")
            if rut:
                ident_lines.append(f"<b>RUT:</b> {escape(rut)}")
            if not ident_lines:
                ident_lines.append("Detectado (Representante)" if is_ident else "No individualizado explícitamente")
            ident_html = "<br/>".join(ident_lines)

            dpo_mail = rp.get("dpo_email")
            if dpo_mail:
                dpo_text = f"<b>DPO:</b> Indicado / Nombrado ({escape(dpo_mail)})"
            elif rp.get("dpo_found"):
                dpo_text = "<b>DPO:</b> Indicado / Nombrado"
            else:
                dpo_text = "<b>DPO:</b> No especificado (Opcional según Art. 49/50)"

            channel_lines = []
            if mail:
                channel_lines.append(f"<b>Email:</b> {escape(mail)}")
            if "formulario" in rp.get("contact_channels_found", []):
                channel_lines.append("<b>Formulario:</b> Web detectado")
            if addr:
                channel_lines.append(f"<b>Domicilio:</b> {escape(addr[:40])}")
            elif "domicilio" in rp.get("contact_channels_found", []):
                channel_lines.append("<b>Domicilio:</b> Físico")
            if not channel_lines:
                channel_lines.append("Ninguno detectado")
            channels_html = "<br/>".join(channel_lines)

            rp_verdict = rp.get("verdict", "OBSERVACION")
            rp_verdict_display = str(rp_verdict).replace("_", " ")
            if rp_verdict_display == "OBSERVACION":
                rp_verdict_display = "OBSERVACIÓN"

            resp_table_data = [
                ["Individualización del Responsable", "Encargado Prevención (DPO)", "Canales de Notificación", "Dictamen Art. 14 ter"],
                [
                    Paragraph(ident_html, cell_style),
                    Paragraph(dpo_text, cell_style),
                    Paragraph(channels_html, cell_style),
                    Paragraph(f"<b>{escape(rp_verdict_display)}</b>", cell_style)
                ]
            ]

            t_resp = Table(resp_table_data, colWidths=[140, 140, 140, 120])
            t_resp.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(t_resp)

            if rp_verdict != "CUMPLE":
                disc_rp = "<font size='7' color='#64748B'><i>Diagnóstico técnico pasivo de caja negra: la ausencia de detección no implica necesariamente inexistencia jurídica, sino que los datos no se encuentran visibles de forma estructurada en la página pública evaluada.</i></font>"
                story.append(Spacer(1, 3))
                story.append(Paragraph(disc_rp, body_style))

            story.append(Spacer(1, 10))

        # SECCIÓN DE FLUJO MULTIETAPA (si existe información de flujo en la auditoría)
        stages = audit_data.get("stages_evaluated") or audit_data.get("stages") or []
        if stages or audit_data.get("flow_verdict"):
            story.append(Paragraph(f"{sec_counter}. Mapa de Navegación del Flujo de Compra/Registro (Nivel 0)", h2_style))
            sec_counter += 1
            flow_verdict = audit_data.get("flow_verdict", "NO_APLICABLE")
            flow_summary = audit_data.get("flow_verdict_summary", "")
            story.append(Paragraph(f"<b>Dictamen del Flujo:</b> {escape(str(flow_verdict))} - {escape(str(flow_summary))}", body_style))
            story.append(Spacer(1, 6))

            flow_table_data = [
                ["Etapa", "URL", "Veredicto", "Rastreadores Nuevos", "Cookies Nuevas"]
            ]
            for s in stages:
                doms = ", ".join(s.get("new_tracker_domains", [])) or "Ninguno"
                cookies = ", ".join(s.get("new_tracker_cookies", [])) or "Ninguna"
                stage_v = str(s.get("verdict", "")).replace("_", " ")
                flow_table_data.append([
                    Paragraph(escape(str(s.get("stage_label", s.get("stage_name", "")))), cell_style),
                    Paragraph(f"<font size='7.5'>{escape(str(s.get('url', '')))}</font>", cell_style),
                    Paragraph(f"<b>{escape(stage_v)}</b>", cell_style),
                    Paragraph(escape(doms), cell_style),
                    Paragraph(escape(cookies), cell_style),
                ])

            t_flow = Table(flow_table_data, colWidths=[90, 155, 85, 105, 105])
            t_flow.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(t_flow)
            story.append(Spacer(1, 10))

        # 5. DESGLOSE DETALLADO DE HALLAZGOS Y SUSTENTO JURÍDICO
        findings_sec_title = f"{sec_counter}. Desglose de Hallazgos Empíricos, Sustento Legal y Tickets de Remediación"
        story.append(Paragraph(findings_sec_title, h2_style))

        findings = audit_data.get("findings", [])
        if not findings:
            story.append(Paragraph("No se registraron hallazgos técnicos en este escaneo.", body_style))
        else:
            for idx, f in enumerate(findings, 1):
                pilar_name = f.get("pilar", "")
                status = f.get("status", "OK")
                title = f.get("title", "")
                detail = f.get("detail", "")
                remediation = f.get("remediation_ticket", "")
                raw = f.get("technical_raw", "")
                pilar_name = escape(str(pilar_name))
                title = escape(str(title))
                detail = escape(str(detail))
                remediation = escape(str(remediation or ""))
                raw = escape(str(raw or ""))

                # Obtener sustento legal desde el catálogo
                citation = get_legal_basis(pilar_name, status)
                art_ley = f.get("articulo_ley") or citation.articulo_ley
                principio = f.get("principio_vulnerado") or citation.principio_vulnerado
                sancion = f.get("sancion_estimada") or citation.sancion_estimada
                art_ley = escape(str(art_ley))
                principio = escape(str(principio))
                sancion = escape(str(sancion))

                status_color = "#10B981" if status == "OK" else ("#F59E0B" if status == "WARNING" else "#EF4444")

                pilar_labels = {
                    "POLITICA_PRIVACIDAD": "Política de Privacidad",
                    "CANALES_ARCO": "Canales ARCO",
                    "CONSENTIMIENTO_COOKIES": "Consentimiento y Cookies",
                    "ACCESIBILIDAD": "Accesibilidad",
                }
                pilar_display = escape(pilar_labels.get(str(f.get("pilar", "")), str(f.get("pilar", "")).replace("_", " ").title()))
                remediation_html = remediation.replace("\n", "<br/>")

                finding_table_data = [
                    [
                        Paragraph(f"<b>#{idx} [{status}] {title}</b>", ParagraphStyle("Hdr", parent=cell_style, fontName="Helvetica-Bold", textColor=colors.HexColor(status_color))),
                        Paragraph(f"<b>Pilar:</b> {pilar_display}", subtitle_style)
                    ],
                    [
                        Paragraph(f"<b>Evidencia Técnica:</b> {detail}" + (f"<br/><font face='Courier' size='8'>Dato crudo: {raw}</font>" if raw else ""), cell_style),
                        Paragraph(f"<b>Sustento Legal:</b> {art_ley}<br/><b>Principio:</b> {principio}<br/><b>Sanción APDP:</b> {sancion}", cell_style)
                    ],
                    [
                        Paragraph(f"<b>Ticket Técnico de Remediación:</b><br/>{remediation_html}", ParagraphStyle("Rem", parent=cell_style, fontName="Helvetica", textColor=colors.HexColor("#0369A1"))),
                        ""
                    ]
                ]

                t_finding = Table(finding_table_data, colWidths=[340, 200])
                t_finding.setStyle(TableStyle([
                    ("SPAN", (0, 2), (1, 2)),
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("LINELEFT", (0, 0), (0, -1), 3, colors.HexColor(status_color)),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]))
                story.append(KeepTogether([t_finding, Spacer(1, 6)]))

        # 5.5. ANEXO TÉCNICO: SNIPPETS Y PARCHES DE REMEDIACIÓN PERSONALIZADOS
        custom_snippets = audit_data.get("custom_snippets") or []
        if custom_snippets:
            sec_counter += 1
            story.append(Spacer(1, 6))
            story.append(Paragraph(f"{sec_counter}. Anexo Técnico: Snippets y Parches de Remediación Personalizados", h2_style))
            code_style = ParagraphStyle(
                "CodeBlock",
                parent=cell_style,
                fontName="Courier",
                fontSize=7.2,
                leading=9.5,
                textColor=colors.HexColor("#0F172A"),
                splitLongWords=1,
            )
            for sn in custom_snippets:
                sn_title = escape(str(sn.get("title", "Parche de remediación")))
                sn_desc = escape(str(sn.get("description", "")))
                sn_prio = escape(str(sn.get("priority", "ALTA")))
                sn_code_html = escape(str(sn.get("code", ""))).replace("\n", "<br/>").replace("  ", "&nbsp;&nbsp;")

                snippet_table = Table(
                    [
                        [Paragraph(f"<b>[{sn_prio}] {sn_title}</b><br/><font color='#475569'>{sn_desc}</font>", cell_style)],
                        [Paragraph(sn_code_html, code_style)],
                    ],
                    colWidths=[540],
                )
                snippet_table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#F1F5F9")),
                    ("BACKGROUND", (0, 1), (0, 1), colors.HexColor("#F8FAFC")),
                    ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#CBD5E1")),
                    ("LINELEFT", (0, 0), (0, -1), 3, colors.HexColor("#0284C7")),
                    ("LINEBELOW", (0, 0), (0, 0), 0.5, colors.HexColor("#CBD5E1")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ]))
                story.append(KeepTogether([snippet_table, Spacer(1, 6)]))

        # 6. DESCARGO DE RESPONSABILIDAD LEGAL (AC-SEC-01)
        story.append(Spacer(1, 8))
        disclaimer_text = (
            "<b>AVISO LEGAL DE RESPONSABILIDAD ACADÉMICA (Ley 21.719 / 19.628):</b> "
            "DataCheck.cl es una herramienta de auditoría técnica y diagnóstico automatizado pasivo de caja negra desarrollada "
            "con fines académicos en la Universidad Católica del Maule. El presente reporte no constituye dictamen ni asesoría "
            "jurídica vinculante, ni sustituye una auditoría integral de cumplimiento de la Agencia de Protección de Datos Personales (APDP). "
            "Prohibida la reproducción con fines judiciales sin revisión previa de un abogado colegiado."
        )
        t_disc = Table([[Paragraph(disclaimer_text, ParagraphStyle("Disc", parent=body_style, fontSize=7, leading=9, textColor=colors.HexColor("#64748B")))]], colWidths=[540])
        t_disc.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F1F5F9")),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#94A3B8")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(KeepTogether(t_disc))

        doc.build(story)
        buffer.seek(0)
        return buffer

    @classmethod
    def generate_audit_pdf(cls, audit_data: Dict[str, Any]) -> bytes:
        return cls.generate_pdf_report(audit_data).getvalue()


PDFReportService = PdfReportService
