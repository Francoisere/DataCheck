"""
Motor Paramétrico de Generación de Snippets y Parches de Remediación Personalizados (DataCheck.cl).
Evoluciona remediation_catalog.py inyectando dinámicamente los dominios, cookies y
brechas específicas detectadas en cada sitio auditado para generar bloques de código
listos para copiar y pegar en producción:
- Google Tag Manager Consent Mode v2 y wrapper JS de bloqueo preventivo pre-consentimiento.
- Fragmento HTML5 semántico de consentimiento en formularios y canal ARCO (sin checkbox pre-marcado).
- Ruta canónica y estructura de Política de Privacidad (Art. 14 ter Ley 21.719).
"""

import json
import urllib.parse
from typing import Any, Dict, List, Optional


def _extract_domain(target_url: str) -> str:
    cleaned = (target_url or "").strip()
    if not cleaned:
        return "ejemplo.cl"
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    try:
        host = (urllib.parse.urlsplit(cleaned).hostname or "ejemplo.cl").lower()
        return host[4:] if host.startswith("www.") else host
    except Exception:
        return "ejemplo.cl"


class RemediationGenerator:
    """Generador determinista y paramétrico de parches de remediación por sitio."""

    @classmethod
    def generate_custom_snippets(
        cls,
        target_url: str,
        tracker_domains: Optional[List[str]] = None,
        tracker_cookies: Optional[List[str]] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        pilares: Optional[Dict[str, Any]] = None,
        consent_banner_audit: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Genera una lista priorizada de snippets personalizados según las evidencias reales del sitio.
        """
        domain = _extract_domain(target_url)
        domains = sorted({str(d).strip() for d in (tracker_domains or []) if str(d).strip()})
        cookies = sorted({str(c).strip() for c in (tracker_cookies or []) if str(c).strip()})
        findings_list = findings or []
        pilares_map = pilares or {}
        banner = consent_banner_audit or {}

        snippets: List[Dict[str, Any]] = []

        # 1. Parche JS de Bloqueo Preventivo + GTM Consent Mode v2 cuando hay rastreadores o cookies no autorizadas
        if domains or cookies:
            offenders = domains + cookies
            domains_json = json.dumps(domains, ensure_ascii=False)
            cookies_json = json.dumps(cookies, ensure_ascii=False)
            offenders_comment = ", ".join(offenders[:8])
            if len(offenders) > 8:
                offenders_comment += f" (+{len(offenders) - 8} más)"

            js_code = f"""<!-- Parche DataCheck.cl para {domain} — Bloqueo Preventivo & GTM Consent Mode v2 -->
<!-- Rastreadores/cookies detectados pre-consentimiento: {offenders_comment} -->
<script>
  // 1. Google Tag Manager Consent Mode v2 (denegado por defecto antes del opt-in)
  window.dataLayer = window.dataLayer || [];
  function gtag(){{ dataLayer.push(arguments); }}
  gtag('consent', 'default', {{
    'ad_storage': 'denied',
    'ad_user_data': 'denied',
    'ad_personalization': 'denied',
    'analytics_storage': 'denied',
    'wait_for_update': 500
  }});

  // 2. Wrapper preventivo para rastreadores y cookies detectados en {domain}
  (function () {{
    var BLOCKED_DOMAINS = {domains_json};
    var BLOCKED_COOKIES = {cookies_json};

    function hasConsent() {{
      return localStorage.getItem('datacheck_consent') === 'granted';
    }}

    window.grantDataCheckConsent = function () {{
      localStorage.setItem('datacheck_consent', 'granted');
      gtag('consent', 'update', {{
        'ad_storage': 'granted',
        'ad_user_data': 'granted',
        'ad_personalization': 'granted',
        'analytics_storage': 'granted'
      }});
      window.dataLayer.push({{ 'event': 'datacheck_consent_granted', 'site': '{domain}' }});
    }};

    window.loadTrackerIfConsented = function (srcUrl) {{
      var isBlocked = BLOCKED_DOMAINS.some(function (d) {{ return srcUrl.indexOf(d) !== -1; }});
      if (isBlocked && !hasConsent()) {{
        console.warn('[DataCheck] Script bloqueado previo al consentimiento:', srcUrl);
        return false;
      }}
      var s = document.createElement('script');
      s.src = srcUrl;
      s.async = true;
      document.head.appendChild(s);
      return true;
    }};

    window.setSafeCookie = function (name, value, days) {{
      var isTrackerCookie = BLOCKED_COOKIES.indexOf(name) !== -1;
      if (isTrackerCookie && !hasConsent()) {{
        console.warn('[DataCheck] Cookie bloqueada previo al consentimiento:', name);
        return false;
      }}
      var exp = new Date(Date.now() + (days || 30) * 86400000).toUTCString();
      document.cookie = name + '=' + encodeURIComponent(value) + '; expires=' + exp + '; path=/; SameSite=Lax; Secure';
      return true;
    }};
  }})();
</script>"""

            snippets.append({
                "id": "PATCH-GTM-CONSENT",
                "title": f"Bloqueo Preventivo de Rastreadores y Consent Mode v2 ({domain})",
                "category": "TRACKERS",
                "language": "html",
                "priority": "ALTA",
                "description": (
                    f"Condiciona el disparo de los rastreadores y cookies detectados ({offenders_comment}) "
                    "al consentimiento explícito afirmativo (localStorage 'datacheck_consent' === 'granted')."
                ),
                "affected_items": offenders,
                "code": js_code,
            })

        # 2. Parche de Banner con botón simétrico de rechazo si el banner existe sin rechazo
        if banner.get("banner_detected") and not banner.get("has_reject_option"):
            cmp_name = banner.get("cmp_provider") or "Banner actual"
            banner_code = f"""<!-- Parche DataCheck.cl para {domain} — Botón Simétrico de Rechazo ({cmp_name}) -->
<div id="datacheck-cookie-banner" role="dialog" aria-label="Preferencias de cookies de {domain}">
  <p>En <strong>{domain}</strong> utilizamos cookies no esenciales solo con tu consentimiento explícito.</p>
  <div class="dc-banner-actions">
    <button type="button" onclick="window.grantDataCheckConsent && window.grantDataCheckConsent(); this.closest('#datacheck-cookie-banner').remove();">
      Aceptar todas
    </button>
    <button type="button" onclick="localStorage.setItem('datacheck_consent', 'denied'); this.closest('#datacheck-cookie-banner').remove();">
      Rechazar todas
    </button>
  </div>
</div>"""
            snippets.append({
                "id": "PATCH-BANNER-REJECT",
                "title": f"Opción Simétrica de Rechazo en Banner ({domain})",
                "category": "COOKIES",
                "language": "html",
                "priority": "ALTA",
                "description": (
                    "Añade un control de rechazo en primer nivel con igual jerarquía visual que el botón de aceptación "
                    "(Art. 14 Ley 21.719)."
                ),
                "affected_items": [cmp_name],
                "code": banner_code,
            })

        # 3. Parche HTML5 de Formularios / Canal ARCO si falla o tiene observación en ARCO o hallazgos de formulario
        arco_status = (pilares_map.get("canales_arco") or {}).get("status", "")
        has_form_or_arco_issue = arco_status in ("FALLA", "OBSERVACION") or any(
            (f.get("pilar") in ("CANALES_ARCO", "FORMULARIOS") and f.get("status") in ("FAIL", "WARNING"))
            or ("formulario" in str(f.get("title", "")).lower() and f.get("status") in ("FAIL", "WARNING"))
            for f in findings_list
        )
        if has_form_or_arco_issue:
            arco_html = f"""<!-- Parche DataCheck.cl para {domain} — Consentimiento en Formularios y Canal ARCO -->
<form action="/contacto" method="post" class="datacheck-compliant-form">
  <div class="consent-field">
    <label for="consent-datos-{domain.replace('.', '-')}">
      <!-- Importante: SIN atributo 'checked' (opt-in expreso obligatorio) -->
      <input type="checkbox" id="consent-datos-{domain.replace('.', '-')}" name="acepta_privacidad" required>
      He leído y acepto la
      <a href="https://{domain}/privacidad" target="_blank" rel="noopener noreferrer">
        Política de Privacidad de {domain}
      </a>
      para el tratamiento de mis datos personales (Ley N° 21.719).
    </label>
  </div>
  <p class="arco-channel">
    Para ejercer derechos ARCOP + Bloqueo escriba a
    <a href="mailto:privacidad@{domain}?subject=Solicitud%20Derechos%20ARCOP">privacidad@{domain}</a>.
  </p>
  <button type="submit">Enviar solicitud</button>
</form>"""
            snippets.append({
                "id": "PATCH-ARCO-FORM",
                "title": f"Checkbox Opt-in sin Pre-marcar y Canal ARCO ({domain})",
                "category": "FORMULARIOS",
                "language": "html",
                "priority": "MEDIA",
                "description": (
                    f"Implementa casilla de consentimiento opt-in obligatorio (sin atributo checked) con enlace a "
                    f"https://{domain}/privacidad y canal formal privacidad@{domain}."
                ),
                "affected_items": [f"privacidad@{domain}", f"https://{domain}/privacidad"],
                "code": arco_html,
            })

        # 4. Parche de Política de Privacidad si falla el pilar de privacidad
        priv_status = (pilares_map.get("politica_privacidad") or {}).get("status", "")
        if priv_status in ("FALLA", "OBSERVACION"):
            priv_html = f"""<!-- Parche DataCheck.cl para {domain} — Enlace Canónico y Aviso Art. 14 ter -->
<footer class="site-footer">
  <nav aria-label="Información Legal y Privacidad">
    <a href="https://{domain}/privacidad" rel="privacy-policy">Política de Privacidad y Protección de Datos</a>
    |
    <a href="mailto:privacidad@{domain}?subject=Derechos%20ARCOP">Canal de Derechos ARCOP</a>
  </nav>
</footer>"""
            snippets.append({
                "id": "PATCH-PRIVACY-LINK",
                "title": f"Enlace Canónico a Política de Privacidad ({domain})",
                "category": "PRIVACIDAD",
                "language": "html",
                "priority": "MEDIA",
                "description": (
                    f"Expone la ruta canónica https://{domain}/privacidad con respuesta HTTP 200 en el pie de página "
                    "junto al canal de contacto del responsable (Art. 14 ter)."
                ),
                "affected_items": [f"https://{domain}/privacidad"],
                "code": priv_html,
            })

        return snippets
