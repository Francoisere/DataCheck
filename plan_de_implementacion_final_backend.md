# Plan de Implementación Final: Directorio Público, Generador de Snippets Personalizados y Endurecimiento Pre-Despliegue

**Proyecto:** DataCheck.cl  
**Objetivo:** Consolidar el Incremento Final antes del lanzamiento a producción (VPS < $20.000 CLP) y cerrar la totalidad de las observaciones de la Segunda Defensa (`OBS-01` a `OBS-06`).  
**Restricción Estricta:** El motor de scraping pasivo (`src/scanner/inspector.py`) se mantiene intacto en su lógica de extracción, añadiendo únicamente los controles de seguridad de red requeridos.

---

## 1. Alcance del Incremento Final

1. **Directorio Público de Sitios Auditados y Estadísticas Agregadas (Backend + UI):**
   * Exponer los sitios analizados por la plataforma en una vista pública conectada a PostgreSQL (`GET /api/v1/public/directory`), mostrando los dominios más auditados, su último veredicto, puntaje, fecha y contador de auditorías.
   * Incluir métricas agregadas de cumplimiento nacional (% de sitios conformes vs. reprobados y top rastreadores detectados).
2. **Generador de Snippets y Parches de Remediación Personalizados (UI + PDF + Correo):**
   * Evolucionar `remediation_catalog.py` hacia un motor paramétrico (`remediation_generator.py`) que inyecte dinámicamente los dominios y cookies específicos detectados en el sitio (ej. `_ga`, `_fbp`, `hotjar`) dentro de bloques de código listos para copiar y pegar (Google Tag Manager Consent Mode v2, wrappers JS de bloqueo previo y etiquetas HTML ARCO).
   * Renderizar estos parches personalizados tanto en el **Dashboard Web**, como en el **Reporte PDF** (`WeasyPrint`) y en el **Correo de Re-auditoría** (`EmailService`).
3. **Cierre de Observaciones Críticas Pre-Despliegue (`OBS-01` a `OBS-06`):**
   * **Seguridad Anti-DNS Rebinding (`OBS-04`):** Eliminar el caché DNS de `is_ssrf_safe_host()` y validar la IP resuelta en tiempo real dentro del interceptor `page.route` de Playwright.
   * **Rate Limiting en Producción (`OBS-05`):** Implementar middleware de control de frecuencia (`slowapi` / PostgreSQL) limitando a **1 escaneo por minuto por dominio** y **5 escaneos por hora por IP** (`HTTP 429 Too Many Requests`).
   * **Pruebas E2E Reales sin Mocks y Conciliación de Benchmark (`OBS-02`, `OBS-03`):** Reconciliar `docs/benchmark_10_sitios.md` y añadir tests de integración reales.

---

## 2. Arquitectura y Módulos a Desarrollar

```
.
├── docker-compose.prod.yml             # NUEVO: Orquestación producción con límites de RAM y shm_size 1GB
├── Caddyfile                           # NUEVO: Proxy inverso con HTTPS automático (Let's Encrypt)
├── src/
│   ├── api/
│   │   ├── middleware/
│   │   │   └── rate_limiter.py         # NUEVO: Protección contra abuso (1 req/min/dominio, 5 req/hora/IP)
│   │   └── routes/
│   │       └── directory.py            # NUEVO: Endpoints GET /api/v1/public/directory y /stats
│   ├── core/
│   │   └── sanitizer.py                # MODIFICADO: Remoción de caché DNS para evitar TOCTOU/DNS Rebinding
│   ├── services/
│   │   ├── remediation_generator.py    # NUEVO: Generador paramétrico de snippets según trackers detectados
│   │   ├── pdf_report_service.py       # MODIFICADO: Inyecta snippets personalizados en plantilla A4
│   │   └── email_service.py            # MODIFICADO: Incluye resumen de parches sugeridos en el correo
│   ├── templates/
│   │   ├── report_template.html        # MODIFICADO: Bloque de código monospace con parches por dominio
│   │   └── email_notification.html     # MODIFICADO: Sección de acción rápida con snippet principal
│   └── ui/
│       ├── index.html                  # MODIFICADO: Nueva pestaña/sección "Sitios Auditados" + KPIs
│       ├── app.js                      # MODIFICADO: Renderizado de directorio público y botón "Copiar código"
│       └── style.css                   # MODIFICADO: Estilos para bloques de código y tarjetas de directorio
└── tests/
    ├── test_directory_api.py           # NUEVO: Pruebas de paginación, filtros y privacidad del directorio
    ├── test_remediation_generator.py   # NUEVO: Validación de generación dinámica de snippets
    └── test_rate_limiter.py            # NUEVO: Validación de bloqueo HTTP 429 ante ráfagas
```

---

## 3. Especificación Técnica de las Funcionalidades

### 3.1. Directorio Público de Sitios Auditados (`src/api/routes/directory.py`)
* **Endpoint:** `GET /api/v1/public/directory?verdict=ALL&sort=most_audited&limit=20&offset=0`
* **Consulta SQL Optimizada:** Agrupa sobre `sitios_analizados` y su última auditoría válida (`page_load_status = 1`), garantizando *Privacy by Design* (nunca expone correos de re-auditoría ni parámetros de consulta).
* **Response (`200 OK`):**
  ```json
  {
    "stats": {
      "total_sites_audited": 42,
      "compliance_rate_percent": 28.5,
      "top_trackers": ["google-analytics.com", "connect.facebook.net", "googletagmanager.com"]
    },
    "items": [
      {
        "domain": "ejemplo-retail.cl",
        "audit_count": 5,
        "last_audited_at": "2026-11-28T14:20:00Z",
        "latest_verdict": "RECHAZADO",
        "latest_score": 45,
        "detected_trackers_count": 3
      }
    ]
  }
  ```

### 3.2. Generador de Snippets Personalizados (`src/services/remediation_generator.py`)
Toma la lista real de `EvidenciaRastreador` de una auditoría y construye parches adaptados:
* **Si detecta cookies de analítica/publicidad (`_ga`, `_fbp`, `tiktok`):** Genera un bloque `<script>` con bloqueo preventivo y disparo condicionado a `localStorage.getItem('datacheck_consent') === 'granted'`, listando explícitamente los dominios infractores del sitio.
* **Si falla el pilar de Formularios (checkbox pre-marcado o falta de cláusula):** Genera el fragmento HTML5 semántico con `<input type="checkbox" required>` (sin `checked`) y enlace directo a la política de privacidad.
* **Integración Multi-Canal:**
  * **UI:** Botón *"Copiar parche"* con feedback visual.
  * **PDF (`WeasyPrint`):** Anexo técnico formateado con bordes y fuente monoespaciada (`DejaVu Sans Mono`).
  * **Correo (`EmailService`):** Resumen del parche prioritario junto al comparativo *Antes vs. Después*.

### 3.3. Endurecimiento de Seguridad Pre-Despliegue
1. **Mitigación DNS Rebinding:** En `src/core/sanitizer.py`, eliminar `@lru_cache` de `is_ssrf_safe_host()`. Adicionalmente, en el interceptor de Playwright, verificar la IP del servidor remoto antes de permitir la descarga de recursos.
2. **Rate Limiter (`rate_limiter.py`):** Registro en memoria con ventana deslizante (TTL) para bloquear escaneos repetidos al mismo dominio en $< 60\text{ s}$ y limitar a $5$ escaneos/hora por IP cliente, protegiendo la RAM del VPS.

---

## 4. Plan de Ejecución por Fases

1. **Fase 1 — Seguridad y Rate Limiting (Día 1):** Eliminar caché DNS en `sanitizer.py`, implementar `rate_limiter.py` y validar con `pytest tests/test_rate_limiter.py`.
2. **Fase 2 — Motor de Snippets Personalizados (Día 2):** Implementar `remediation_generator.py` e integrarlo en `ScanResponse`, `report_template.html` (PDF) y `email_notification.html`.
3. **Fase 3 — Directorio Público y Estadísticas (Día 3):** Crear endpoints en `directory.py` y conectar la tabla/tarjetas en `index.html` y `app.js` con filtros por veredicto.
4. **Fase 4 — Despliegue en VPS de Producción (Día 4):** Provisionar VPS (Hetzner CX23), configurar `swapfile` de 2 GB, apuntar DNS de `datacheck.cl` y levantar `docker compose -f docker-compose.prod.yml up -d --build`.