"""
Pruebas de Rate Limiting (OBS-05) y Mitigación Anti-DNS Rebinding (OBS-04).
Valida:
1. Bloqueo HTTP 429 ante escaneos repetidos al mismo dominio en < 60 segundos.
2. Bloqueo HTTP 429 ante ráfagas > 5 escaneos/hora desde la misma IP cliente.
3. Expiración de ventana deslizante (TTL).
4. Integración HTTP 429 real en POST /api/v1/scan.
5. Ausencia de caché DNS en is_ssrf_safe_host() y bloqueo inmediato en DNS Rebinding (TOCTOU).
"""

import pytest
from fastapi import HTTPException
from httpx import AsyncClient, ASGITransport
from unittest.mock import AsyncMock, MagicMock, patch

from src.api.main import app
from src.api.middleware.rate_limiter import SlidingWindowRateLimiter, scan_rate_limiter
from src.core.sanitizer import is_ssrf_safe_host
from src.scanner.inspector import block_non_get_route


def test_rate_limiter_blocks_same_domain_within_60_seconds():
    limiter = SlidingWindowRateLimiter(
        domain_window_seconds=60,
        ip_max_requests=5,
        ip_window_seconds=3600,
        enforce_in_tests=True,
    )
    limiter.check_and_record(client_ip="203.0.113.10", raw_url="https://www.tienda.cl/", now=1000.0)

    # Segundo escaneo al mismo dominio (con o sin www) en < 60s -> HTTP 429
    with pytest.raises(HTTPException) as exc_info:
        limiter.check_and_record(client_ip="203.0.113.11", raw_url="https://tienda.cl/productos", now=1025.0)
    assert exc_info.value.status_code == 429
    assert "Retry-After" in (exc_info.value.headers or {})
    assert int(exc_info.value.headers["Retry-After"]) >= 35

    # Pasados 60 segundos, se vuelve a permitir
    limiter.check_and_record(client_ip="203.0.113.11", raw_url="https://tienda.cl/", now=1061.0)


def test_rate_limiter_blocks_ip_after_5_scans_per_hour():
    limiter = SlidingWindowRateLimiter(
        domain_window_seconds=60,
        ip_max_requests=5,
        ip_window_seconds=3600,
        enforce_in_tests=True,
    )
    ip = "198.51.100.7"
    for i in range(5):
        limiter.check_and_record(client_ip=ip, raw_url=f"https://sitio-{i}.cl/", now=2000.0 + i)

    # 6° escaneo en la misma hora desde la misma IP -> HTTP 429
    with pytest.raises(HTTPException) as exc_info:
        limiter.check_and_record(client_ip=ip, raw_url="https://sitio-extra.cl/", now=2100.0)
    assert exc_info.value.status_code == 429
    assert "5 escaneos por hora" in exc_info.value.detail

    # Otra IP distinta sí puede escanear
    limiter.check_and_record(client_ip="198.51.100.8", raw_url="https://sitio-extra.cl/", now=2100.0)

    # Pasada la hora (3600s), la IP original vuelve a tener cupo
    limiter.check_and_record(client_ip=ip, raw_url="https://sitio-nuevo.cl/", now=5601.0)


@pytest.mark.asyncio
async def test_api_scan_returns_429_on_burst():
    mock_result = {
        "target_url": "https://burst-test.cl/",
        "page_load_status": 1,
        "verdict": "APROBADO",
        "score": 100,
        "verdict_summary": "Conforme",
        "pilares": {
            "politica_privacidad": {"status": "CUMPLE", "score": 35, "max_score": 35},
            "canales_arco": {"status": "CUMPLE", "score": 30, "max_score": 30},
            "consentimiento_cookies": {"status": "CUMPLE", "score": 35, "max_score": 35},
        },
        "findings": [],
        "custom_snippets": [],
        "legal_disclaimer": "Aviso académico",
    }

    scan_rate_limiter.reset()
    scan_rate_limiter.enforce_in_tests = True
    try:
        with patch("src.api.routes.scan.audit_service.execute_audit", new=AsyncMock(return_value=mock_result)):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                r1 = await client.post(
                    "/api/v1/scan",
                    json={"url": "https://burst-test.cl/"},
                    headers={"X-Forwarded-For": "203.0.113.55"},
                )
                assert r1.status_code == 200

                r2 = await client.post(
                    "/api/v1/scan",
                    json={"url": "https://burst-test.cl/"},
                    headers={"X-Forwarded-For": "203.0.113.55"},
                )
                assert r2.status_code == 429
                assert "Retry-After" in r2.headers
    finally:
        scan_rate_limiter.enforce_in_tests = False
        scan_rate_limiter.reset()


@pytest.mark.asyncio
async def test_dns_rebinding_not_cached_in_sanitizer_or_playwright():
    """
    OBS-04: Si un dominio primero resuelve a una IP pública y luego cambia (DNS Rebinding)
    a una IP interna/metadatos (169.254.169.254), la segunda validación DEBE bloquearlo.
    """
    public_addr = [(2, 1, 6, "", ("93.184.216.34", 0))]
    metadata_addr = [(2, 1, 6, "", ("169.254.169.254", 0))]

    with patch("src.core.sanitizer.socket.getaddrinfo", side_effect=[public_addr, metadata_addr]):
        assert is_ssrf_safe_host("rebind-attacker.example") is True
        assert is_ssrf_safe_host("rebind-attacker.example") is False

    # Validar también en el interceptor real de Playwright (block_non_get_route)
    with patch("src.core.sanitizer.socket.getaddrinfo", side_effect=[public_addr, metadata_addr]):
        route_1 = MagicMock()
        route_1.request.method = "GET"
        route_1.request.url = "https://rebind-attacker.example/script.js"
        route_1.continue_ = AsyncMock()
        route_1.abort = AsyncMock()
        await block_non_get_route(route_1)
        route_1.continue_.assert_awaited_once()

        route_2 = MagicMock()
        route_2.request.method = "GET"
        route_2.request.url = "https://rebind-attacker.example/latest/meta-data/"
        route_2.continue_ = AsyncMock()
        route_2.abort = AsyncMock()
        await block_non_get_route(route_2)
        route_2.abort.assert_awaited_once_with("blockedbyclient")
