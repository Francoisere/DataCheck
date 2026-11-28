"""
Pruebas unitarias e integración para el Generador de Snippets Personalizados (remediation_generator.py).
Valida inyección dinámica de dominios/cookies, HTML5 ARCO sin checkbox pre-marcado,
renderizado en PDF (ReportLab) y correo (EmailService).
"""

from src.services.email_service import EmailService
from src.services.pdf_report_service import PdfReportService
from src.services.remediation_generator import RemediationGenerator


def test_generates_dynamic_tracker_and_cookie_patch():
    snippets = RemediationGenerator.generate_custom_snippets(
        target_url="https://www.mi-tienda.cl/productos",
        tracker_domains=["google-analytics.com", "static.hotjar.com"],
        tracker_cookies=["_ga", "_fbp"],
        findings=[],
        pilares={
            "politica_privacidad": {"status": "CUMPLE", "score": 35, "max_score": 35},
            "canales_arco": {"status": "CUMPLE", "score": 30, "max_score": 30},
            "consentimiento_cookies": {"status": "FALLA", "score": 0, "max_score": 35},
        },
    )

    assert len(snippets) == 1
    patch_item = snippets[0]
    assert patch_item["id"] == "PATCH-GTM-CONSENT"
    assert patch_item["priority"] == "ALTA"
    assert "mi-tienda.cl" in patch_item["code"]
    assert "google-analytics.com" in patch_item["code"]
    assert "static.hotjar.com" in patch_item["code"]
    assert "_ga" in patch_item["code"]
    assert "_fbp" in patch_item["code"]
    assert "datacheck_consent" in patch_item["code"]
    assert "gtag('consent', 'default'" in patch_item["code"]


def test_generates_arco_form_and_banner_patches_without_prechecked_checkbox():
    snippets = RemediationGenerator.generate_custom_snippets(
        target_url="https://portal-ejemplo.cl/",
        tracker_domains=[],
        tracker_cookies=[],
        findings=[
            {
                "pilar": "CANALES_ARCO",
                "status": "FAIL",
                "title": "Ausencia de canal formal ARCO",
            }
        ],
        pilares={
            "politica_privacidad": {"status": "FALLA", "score": 0, "max_score": 35},
            "canales_arco": {"status": "FALLA", "score": 0, "max_score": 30},
            "consentimiento_cookies": {"status": "CUMPLE", "score": 35, "max_score": 35},
        },
        consent_banner_audit={
            "banner_detected": True,
            "cmp_provider": "OneTrust",
            "has_reject_option": False,
        },
    )

    ids = {s["id"] for s in snippets}
    assert "PATCH-BANNER-REJECT" in ids
    assert "PATCH-ARCO-FORM" in ids
    assert "PATCH-PRIVACY-LINK" in ids

    arco_patch = next(s for s in snippets if s["id"] == "PATCH-ARCO-FORM")
    assert '<input type="checkbox"' in arco_patch["code"]
    assert "required>" in arco_patch["code"]
    assert " checked" not in arco_patch["code"].lower()
    assert "privacidad@portal-ejemplo.cl" in arco_patch["code"]
    assert "https://portal-ejemplo.cl/privacidad" in arco_patch["code"]


def test_custom_snippets_integrate_into_pdf_and_email():
    snippets = RemediationGenerator.generate_custom_snippets(
        target_url="https://retail-test.cl/",
        tracker_domains=["connect.facebook.net"],
        tracker_cookies=["_fbp"],
        findings=[],
        pilares={},
    )

    pdf_buf = PdfReportService.generate_pdf_report({
        "target_url": "https://retail-test.cl/",
        "verdict": "RECHAZADO",
        "score": 45,
        "verdict_summary": "Trackers detectados pre-consentimiento.",
        "pilares": {},
        "findings": [],
        "custom_snippets": snippets,
    })
    pdf_bytes = pdf_buf.getvalue()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1500

    html = EmailService.build_email_content(
        target_url="https://retail-test.cl/",
        verdict="RECHAZADO",
        score=45,
        previous_verdict="RECHAZADO",
        previous_score=45,
        verdict_summary="Trackers detectados.",
        findings_count=1,
        custom_snippets=snippets,
    )
    assert "Acción Rápida" in html
    assert "connect.facebook.net" in html
    assert "_fbp" in html
