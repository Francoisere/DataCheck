"""
Middleware / Dependencia de Rate Limiting con ventana deslizante en memoria (OBS-05).
Protege los recursos del VPS (Playwright/Chromium) limitando:
- Máximo 1 escaneo por minuto (60s) por dominio normalizado.
- Máximo 5 escaneos por hora (3600s) por dirección IP cliente.

Retorna HTTP 429 Too Many Requests con cabecera Retry-After cuando se excede algún límite.
"""

import math
import os
import time
import urllib.parse
from collections import deque
from typing import Deque, Dict, Optional

from fastapi import HTTPException, Request, status

from src.core.config import settings


def extract_client_ip(request: Optional[Request]) -> str:
    """Extrae la IP cliente respetando X-Forwarded-For (proxy inverso Caddy) o request.client."""
    if request is None:
        return "unknown"
    forwarded = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def normalize_domain_for_limit(raw_url: str) -> str:
    """Extrae el dominio canónico en minúsculas para aplicar el límite por dominio."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        return host
    except Exception:
        return cleaned.lower()


class SlidingWindowRateLimiter:
    """
    Controlador de tasa en memoria con limpieza automática por TTL.
    """

    def __init__(
        self,
        domain_window_seconds: int = settings.RATE_LIMIT_DOMAIN_WINDOW_SECONDS,
        ip_max_requests: int = settings.RATE_LIMIT_IP_MAX_REQUESTS,
        ip_window_seconds: int = settings.RATE_LIMIT_IP_WINDOW_SECONDS,
        enforce_in_tests: bool = False,
    ):
        self.domain_window_seconds = domain_window_seconds
        self.ip_max_requests = ip_max_requests
        self.ip_window_seconds = ip_window_seconds
        self.enforce_in_tests = enforce_in_tests

        self._domain_timestamps: Dict[str, float] = {}
        self._ip_timestamps: Dict[str, Deque[float]] = {}

    def reset(self) -> None:
        """Limpia todos los registros acumulados (útil para tests y mantenimiento)."""
        self._domain_timestamps.clear()
        self._ip_timestamps.clear()

    def _cleanup_expired(self, now: float) -> None:
        """Purga entradas vencidas para acotar el uso de memoria en producción."""
        expired_domains = [
            dom
            for dom, ts in self._domain_timestamps.items()
            if (now - ts) >= self.domain_window_seconds
        ]
        for dom in expired_domains:
            del self._domain_timestamps[dom]

        expired_ips = []
        for ip, q in self._ip_timestamps.items():
            while q and (now - q[0]) >= self.ip_window_seconds:
                q.popleft()
            if not q:
                expired_ips.append(ip)
        for ip in expired_ips:
            del self._ip_timestamps[ip]

    def check_and_record(
        self,
        client_ip: str,
        raw_url: str,
        now: Optional[float] = None,
    ) -> None:
        """
        Verifica los límites por dominio e IP. Si cumple, registra la solicitud;
        si excede alguno, lanza HTTPException(429) con cabecera Retry-After.
        """
        if not settings.RATE_LIMIT_ENABLED:
            return
        if os.getenv("PYTEST_CURRENT_TEST") and not self.enforce_in_tests:
            return

        current_ts = now if now is not None else time.monotonic()
        self._cleanup_expired(current_ts)

        domain = normalize_domain_for_limit(raw_url)

        # 1. Límite por dominio: máximo 1 escaneo por minuto
        if domain:
            last_domain_ts = self._domain_timestamps.get(domain)
            if last_domain_ts is not None:
                elapsed = current_ts - last_domain_ts
                if elapsed < self.domain_window_seconds:
                    retry_after = max(1, int(math.ceil(self.domain_window_seconds - elapsed)))
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=(
                            f"Límite de frecuencia alcanzado para '{domain}': "
                            f"solo se permite 1 escaneo por minuto por dominio. "
                            f"Reintente en {retry_after} segundos."
                        ),
                        headers={"Retry-After": str(retry_after)},
                    )

        # 2. Límite por IP cliente: máximo 5 escaneos por hora
        ip_key = client_ip or "unknown"
        ip_queue = self._ip_timestamps.setdefault(ip_key, deque())
        while ip_queue and (current_ts - ip_queue[0]) >= self.ip_window_seconds:
            ip_queue.popleft()

        if len(ip_queue) >= self.ip_max_requests:
            oldest_ts = ip_queue[0]
            retry_after = max(1, int(math.ceil(self.ip_window_seconds - (current_ts - oldest_ts))))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Límite de frecuencia alcanzado para su dirección IP: "
                    f"máximo {self.ip_max_requests} escaneos por hora. "
                    f"Reintente en {retry_after} segundos."
                ),
                headers={"Retry-After": str(retry_after)},
            )

        # Registrar solicitud permitida
        if domain:
            self._domain_timestamps[domain] = current_ts
        ip_queue.append(current_ts)

    def check_request(self, request: Optional[Request], raw_url: str) -> None:
        """Helper para invocar directamente desde los endpoints FastAPI."""
        client_ip = extract_client_ip(request)
        self.check_and_record(client_ip=client_ip, raw_url=raw_url)


# Instancia singleton compartida por la aplicación
scan_rate_limiter = SlidingWindowRateLimiter()
