"""
Esquemas de datos Pydantic V2 para la API de DataCheck.cl.
Alineados estrictamente con el contrato OpenAPI C-01 / C-04 del Incremento 2.
"""

from typing import List, Dict, Any, Optional, Union
from pydantic import BaseModel, ConfigDict, Field


class ScanRequest(BaseModel):
    url: str = Field(
        ...,
        examples=["https://tienda-ejemplo.cl"],
        description="URL del sitio web a auditar"
    )


class PilarScore(BaseModel):
    status: str = Field(..., description="Estado del pilar: CUMPLE | OBSERVACION | FALLA")
    score: int = Field(..., description="Puntaje obtenido en el pilar")
    max_score: int = Field(..., description="Puntaje máximo asignable al pilar")


class RemediationFinding(BaseModel):
    pilar: str = Field(..., description="Pilar evaluado (POLITICA_PRIVACIDAD, CANALES_ARCO, CONSENTIMIENTO_COOKIES)")
    status: str = Field(..., description="Severidad del hallazgo: OK | WARNING | FAIL")
    title: str = Field(..., description="Título técnico descriptivo")
    detail: str = Field(..., description="Detalle técnico del hallazgo (máx. 300 caracteres)")
    technical_raw: Optional[str] = Field(None, description="Dato técnico crudo (dominio, cookie, código HTTP)")
    items: Optional[List[str]] = Field(default=None, description="Lista de elementos detectados con su clasificación de invasividad")
    remediation_ticket: str = Field(..., description="Ticket técnico con recomendación accionable para desarrolladores")
    # Sustento normativo Ley 21.719
    articulo_ley: Optional[str] = Field(None, description="Artículo legal vulnerado o conforme (Ley 21.719)")
    principio_vulnerado: Optional[str] = Field(None, description="Principio legal afectado")
    sancion_estimada: Optional[str] = Field(None, description="Rango sancionatorio potencial ante la APDP")


class ConsentBannerAudit(BaseModel):
    banner_detected: bool = Field(..., description="Si se detectó un banner/modal de consentimiento de cookies")
    cmp_provider: Optional[str] = Field(None, description="Proveedor CMP identificado (cookiebot, onetrust, didomi, etc.)")
    has_reject_option: bool = Field(False, description="Si el banner ofrece opción real de rechazo")
    has_accept_option: bool = Field(False, description="Si el banner ofrece botón de aceptar")
    has_settings_option: bool = Field(False, description="Si el banner ofrece opción de configurar/personalizar")
    detected_buttons: List[str] = Field(default_factory=list, description="Textos de botones detectados en el banner")
    banner_source_frame: Optional[str] = Field(None, description="URL del frame donde se detectó el banner")
    buttons_verifiable: bool = Field(True, description="Si los controles del banner fueron verificables (False en Shadow DOM cerrado)")
    blocks_prior_to_consent: Optional[bool] = Field(None, description="True si bloquea trackers pre-consentimiento, False si no bloquea, None si no hay banner")


class FrameInfo(BaseModel):
    url: str = Field(..., description="URL o src del frame")
    origin: str = Field(..., description="Origen del frame (scheme + host + port)")
    is_third_party: bool = Field(False, description="Si el frame es de un origen de terceros")
    is_cmp_frame: bool = Field(False, description="Si el frame pertenece a un CMP conocido")
    detected_cmp: Optional[str] = Field(None, description="Nombre del CMP si fue identificado")


class FramesAudit(BaseModel):
    total_frames: int = Field(0, description="Número total de frames detectados")
    third_party_frames: Union[int, List[FrameInfo]] = Field(0, description="Cantidad o lista de frames de terceros")
    cmp_frames: Union[int, List[FrameInfo]] = Field(0, description="Cantidad o lista de frames de CMPs de consentimiento")
    frames: List[FrameInfo] = Field(default_factory=list, description="Lista detallada de frames detectados")


# --- Esquemas para Auditoría de Flujo Multietapa (C-05) ---

class FlowCandidateItem(BaseModel):
    """Etapa candidata detectada en la portada durante la Fase 1."""
    stage_name: str = Field(..., description="Nombre de la etapa detectada (catalogo, registro, carrito)")
    stage_label: str = Field(..., description="Etiqueta legible de la etapa")
    url: str = Field(..., description="URL candidata sanitizada dentro del dominio")


class FlowDiscoveryInfo(BaseModel):
    """Resultado de autodetección de flujo comercial en portada (Fase 1)."""
    flow_detected: bool = Field(False, description="True si se detectó un flujo de compra comercial auditable")
    candidates: List[FlowCandidateItem] = Field(default_factory=list, description="Etapas candidatas descubiertas")


class FlowScanRequest(BaseModel):
    """Solicitud de auditoría de flujo de compra/registro."""
    url: str = Field(
        ...,
        examples=["https://tienda-ejemplo.cl"],
        description="URL del sitio web cuyo flujo de compra/registro se auditará"
    )
    audit_id: Optional[str] = Field(
        default=None,
        description="UUID opcional de la auditoría de 3 pilares para vincular las etapas del flujo"
    )


class FlowStageFinding(BaseModel):
    """Hallazgo específico de una etapa del flujo."""
    stage: str = Field(..., description="Nombre de la etapa (inicio, catalogo, registro, carrito)")
    stage_label: str = Field(..., description="Etiqueta legible de la etapa")
    status: str = Field(..., description="Severidad: OK | WARNING | FAIL")
    title: str = Field(..., description="Título del hallazgo")
    detail: str = Field(..., description="Detalle técnico (máx. 300 caracteres)")
    technical_raw: Optional[str] = Field(None, description="Dato técnico crudo")
    remediation_ticket: str = Field(..., description="Recomendación accionable")


class FlowStageResult(BaseModel):
    """Resultado evaluado de una etapa individual del flujo."""
    stage_name: str = Field(..., description="Nombre de la etapa")
    stage_label: str = Field(..., description="Etiqueta legible")
    url: str = Field(..., description="URL visitada en la etapa")
    verdict: str = Field(..., description="CUMPLE | NO_CUMPLE | NO_VERIFICABLE | NO_ALCANZADA")
    new_tracker_domains: List[str] = Field(default_factory=list, description="Dominios de rastreo nuevos en esta etapa")
    new_tracker_cookies: List[str] = Field(default_factory=list, description="Cookies de rastreo nuevas en esta etapa")


class FlowAuditResponse(BaseModel):
    """Respuesta de auditoría de flujo multietapa (C-05)."""
    target_url: str = Field(..., description="URL auditada")
    flow_detected: bool = Field(..., description="Si se detectó un flujo de compra/registro")
    flow_not_detected_reason: Optional[str] = Field(None, description="Razón si no se detectó flujo")
    flow_verdict: str = Field(..., description="CUMPLE | NO_CUMPLE | NO_VERIFICABLE | NO_APLICABLE")
    flow_verdict_summary: str = Field(..., description="Resumen ejecutivo del dictamen del flujo")
    total_stages_evaluated: int = Field(0, description="Número de etapas evaluadas")
    stages_evaluated: List[FlowStageResult] = Field(default_factory=list, description="Resultados por etapa")
    flow_findings: List[FlowStageFinding] = Field(default_factory=list, description="Hallazgos del flujo")
    limitations: List[str] = Field(default_factory=list, description="Limitaciones declaradas de la inspección")
    legal_disclaimer: str = Field(..., description="Descargo de responsabilidad")


class ResponsiblePartyAudit(BaseModel):
    """Auditoría de transparencia del responsable (Art. 14 ter b y c Ley 21.719)."""
    identified: bool = Field(..., description="Indica si se identificó razón social, RUT o titular de la entidad")
    representative_found: bool = Field(..., description="Si se menciona representante legal")
    dpo_found: bool = Field(..., description="Si se menciona encargado de prevención o DPO (Art. 49/50)")
    contact_channels_found: List[str] = Field(default_factory=list, description="Canales identificados (email, formulario, domicilio)")
    verdict: str = Field(..., description="CUMPLE | OBSERVACION | NO_VERIFICABLE")
    notes: str = Field(..., description="Resumen o justificación técnica de la evaluación")
    corporate_name: Optional[str] = Field(None, description="Razón Social o nombre de la entidad identificada")
    detected_rut: Optional[str] = Field(None, description="RUT de la empresa/responsable identificado")
    contact_email: Optional[str] = Field(None, description="Correo electrónico formal de contacto o notificación")
    postal_address: Optional[str] = Field(None, description="Domicilio postal o dirección detectada")
    dpo_email: Optional[str] = Field(None, description="Correo electrónico específico del Delegado de Protección de Datos (DPO)")


# --- Esquemas para Comparador de Regresiones e Historial Evolutivo (RF-HIST-01 a RF-HIST-03) ---

class VerdictTransition(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_verdict: str = Field(..., alias="from", serialization_alias="from", description="Veredicto anterior")
    to: str = Field(..., description="Veredicto actual")
    status: str = Field(..., description="IMPROVED | REGRESSED | UNCHANGED")


class ScoreComparison(BaseModel):
    previous_score: int = Field(..., description="Puntaje de la auditoría anterior")
    current_score: int = Field(..., description="Puntaje de la auditoría actual")
    delta: int = Field(..., description="Variación de puntaje (current - previous)")


class PillarDelta(BaseModel):
    pilar: str = Field(..., description="Identificador del pilar normativo")
    previous_status: str = Field(..., description="Estado en la auditoría anterior")
    current_status: str = Field(..., description="Estado en la auditoría actual")
    previous_score: int = Field(..., description="Puntaje anterior del pilar")
    current_score: int = Field(..., description="Puntaje actual del pilar")
    delta: int = Field(..., description="Variación de puntaje del pilar")


class TrackerDiffItem(BaseModel):
    tipo: str = Field(..., description="DOMINIO | COOKIE")
    valor: str = Field(..., description="Nombre del dominio o cookie de rastreo")
    categoria: str = Field(default="TRACKER", description="Categoría funcional del rastreador")


class TrackersDiff(BaseModel):
    remediated: List[TrackerDiffItem] = Field(default_factory=list, description="Rastreadores eliminados desde la auditoría anterior")
    persistent: List[TrackerDiffItem] = Field(default_factory=list, description="Rastreadores que siguen presentes")
    regressions: List[TrackerDiffItem] = Field(default_factory=list, description="Nuevos rastreadores inyectados")


class AuditDiffResponse(BaseModel):
    current_audit_id: str = Field(..., description="UUID de la auditoría evaluada")
    previous_audit_id: Optional[str] = Field(None, description="UUID de la auditoría válida anterior")
    has_previous: bool = Field(False, description="True si existe una auditoría válida previa para comparar")
    time_elapsed_hours: Optional[float] = Field(None, description="Horas transcurridas entre ambas auditorías")
    verdict_transition: Optional[VerdictTransition] = Field(None, description="Transición del veredicto normativo")
    score_comparison: Optional[ScoreComparison] = Field(None, description="Comparativa numérica de puntaje global")
    pilares_delta: List[PillarDelta] = Field(default_factory=list, description="Evolución desglosada por pilar")
    trackers_diff: TrackersDiff = Field(default_factory=TrackersDiff, description="Diferencial de rastreadores y cookies")


class SiteHistoryItem(BaseModel):
    audit_id: str = Field(..., description="UUID de la auditoría")
    executed_at: str = Field(..., description="Fecha y hora ISO 8601 de ejecución")
    verdict: str = Field(..., description="Veredicto obtenido")
    score: int = Field(..., description="Puntaje global obtenido")
    score_delta_from_previous: Optional[int] = Field(None, description="Variación de puntaje respecto a la auditoría válida previa")
    trackers_count: int = Field(0, description="Cantidad de rastreadores/cookies detectados")


class SiteHistoryResponse(BaseModel):
    domain: str = Field(..., description="Dominio normalizado consultado")
    total_audits: int = Field(..., description="Total histórico de auditorías registradas para el dominio")
    latest_verdict: str = Field(..., description="Veredicto más reciente del dominio")
    overall_score_delta: int = Field(0, description="Variación neta de puntaje entre la primera y la última auditoría válida")
    timeline: List[SiteHistoryItem] = Field(default_factory=list, description="Línea de tiempo de auditorías ordenadas descendentemente")


class CustomRemediationSnippet(BaseModel):
    """Parche de código personalizado generado dinámicamente según las evidencias del sitio."""
    id: str = Field(..., description="Identificador único del parche (ej: PATCH-GTM-CONSENT)")
    title: str = Field(..., description="Título descriptivo del parche")
    category: str = Field(..., description="Categoría: TRACKERS | COOKIES | FORMULARIOS | PRIVACIDAD")
    language: str = Field(default="html", description="Lenguaje del bloque de código (html, javascript)")
    priority: str = Field(default="ALTA", description="Prioridad de remediación (ALTA | MEDIA)")
    description: str = Field(..., description="Explicación técnica breve del parche")
    affected_items: List[str] = Field(default_factory=list, description="Dominios, cookies o rutas inyectadas en el parche")
    code: str = Field(..., description="Bloque de código listo para copiar y pegar")


class DirectoryStats(BaseModel):
    """Métricas agregadas de cumplimiento nacional del directorio público."""
    total_sites_audited: int = Field(0, description="Total de dominios distintos con auditoría válida")
    compliance_rate_percent: float = Field(0.0, description="Porcentaje de sitios con dictamen APROBADO")
    rejected_rate_percent: float = Field(0.0, description="Porcentaje de sitios con dictamen RECHAZADO")
    observations_rate_percent: float = Field(0.0, description="Porcentaje de sitios CON_OBSERVACIONES")
    top_trackers: List[str] = Field(default_factory=list, description="Rastreadores más frecuentemente detectados")


class DirectorySiteItem(BaseModel):
    """Resumen público de un dominio auditado (Privacy by Design: sin correos ni query params)."""
    domain: str = Field(..., description="Dominio canónico auditado")
    audit_count: int = Field(..., description="Cantidad total de auditorías válidas registradas")
    last_audited_at: str = Field(..., description="Fecha y hora ISO 8601 de la última auditoría válida")
    latest_verdict: str = Field(..., description="Último dictamen obtenido")
    latest_score: int = Field(..., description="Último puntaje global (0-100)")
    detected_trackers_count: int = Field(0, description="Cantidad de rastreadores/cookies detectados en la última auditoría")


class DirectoryResponse(BaseModel):
    """Respuesta paginada del Directorio Público de Sitios Auditados."""
    stats: DirectoryStats
    total_items: int = Field(0, description="Total de dominios que coinciden con el filtro aplicado")
    limit: int = Field(20, description="Límite de ítems por página")
    offset: int = Field(0, description="Desplazamiento de paginación")
    items: List[DirectorySiteItem] = Field(default_factory=list, description="Listado de sitios auditados")


class ScanResponse(BaseModel):
    audit_id: Optional[str] = Field(None, description="Identificador único UUID de la auditoría en PostgreSQL")
    target_url: str = Field(..., description="URL normalizada y auditada")
    page_load_status: int = Field(..., description="1 si cargó correctamente, 0 en caso de error/bloqueo")
    verdict: str = Field(..., description="Dictamen: APROBADO | CON_OBSERVACIONES | RECHAZADO")
    score: int = Field(..., ge=0, le=100, description="Puntaje global consolidado de 0 a 100")
    verdict_summary: str = Field(..., description="Resumen ejecutivo del dictamen")
    pilares: Dict[str, PilarScore] = Field(..., description="Desglose por los 3 pilares legales auditables")
    findings: List[RemediationFinding] = Field(..., description="Lista de evidencias técnicas y tickets de remediación")
    custom_snippets: List[CustomRemediationSnippet] = Field(default_factory=list, description="Parches de código personalizados listos para copiar")
    technical_raw: Optional[Dict[str, Any]] = Field(None, description="Metadatos técnicos complementarios")
    consent_banner_audit: Optional[ConsentBannerAudit] = Field(None, description="Resultado de la detección de banner de consentimiento")
    frames_audit: Optional[FramesAudit] = Field(None, description="Resultado del análisis de frames e iframes")
    responsible_party_audit: Optional[ResponsiblePartyAudit] = Field(None, description="Resultado de la auditoría de deberes del responsable (Art. 14 ter b y c Ley 21.719)")
    legal_disclaimer: str = Field(..., description="Aviso legal de descargo de responsabilidad académica")
    pdf_report_url: Optional[str] = Field(None, description="Enlace para descargar el informe oficial en PDF")
    comparison: Optional[AuditDiffResponse] = Field(None, description="Comparativa evolutiva respecto a la auditoría válida inmediatamente anterior")
    flow_discovery: Optional[FlowDiscoveryInfo] = Field(None, description="Resultado de la autodetección de flujo de compra en portada")


class ScheduleCreateRequest(BaseModel):
    audit_id: str = Field(..., description="UUID de la auditoría evaluada")
    email: str = Field(..., description="Correo electrónico para recibir los resultados")
    interval_mode: str = Field(
        default="INSTANT_NOW",
        description=(
            "Modo de envío/intervalo: 'INSTANT_NOW' (envío inmediato del diagnóstico actual), "
            "'PROD_7_DAYS' (7 días), 'PROD_15_DAYS' (15 días), 'PROD_30_DAYS' (30 días), "
            "'CUSTOM_DATE' (fecha personalizada vía custom_scheduled_at) o 'DEMO_2_MIN' (legado)."
        )
    )
    custom_scheduled_at: Optional[str] = Field(
        default=None,
        description="Fecha y hora ISO 8601 personalizada para ejecutar la re-auditoría (requerida si interval_mode='CUSTOM_DATE')"
    )


class ScheduleResponse(BaseModel):
    schedule_id: str = Field(..., description="UUID de la tarea programada")
    target_url: str = Field(..., description="URL que será re-auditada")
    email: str = Field(..., description="Correo destinatario")
    scheduled_at: str = Field(..., description="Fecha y hora ISO de próxima ejecución")
    status: str = Field(..., description="Estado de la tarea (PENDIENTE, etc.)")
    message: str = Field(..., description="Mensaje informativo para el usuario")
    executed_at: Optional[str] = Field(None, description="Fecha y hora ISO de ejecución")
    nueva_auditoria_id: Optional[str] = Field(None, description="UUID de la nueva auditoría ejecutada")
