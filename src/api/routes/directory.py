"""
Endpoints del Directorio Público de Sitios Auditados y Estadísticas Agregadas (DataCheck.cl).
Cumple estrictamente con Privacy by Design:
- Solo agrupa sitios con auditorías válidas (page_load_status = 1).
- Nunca expone correos de notificación, tokens ni parámetros de consulta de URLs.
"""

from collections import Counter
from typing import Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from src.api.schemas import DirectoryResponse, DirectorySiteItem, DirectoryStats
from src.db.models import Auditoria, SitioAnalizado
from src.db.session import get_db_session

router = APIRouter(prefix="/api/v1/public", tags=["Directorio Público"])

ALLOWED_VERDICTS = {"ALL", "APROBADO", "CON_OBSERVACIONES", "RECHAZADO"}
ALLOWED_SORTS = {"most_audited", "recent", "highest_score", "lowest_score"}


def _canonical_domain(domain: str) -> str:
    d = (domain or "").strip().lower()
    return d[4:] if d.startswith("www.") else d


async def _load_directory_snapshot(
    db: AsyncSession,
) -> Tuple[DirectoryStats, List[DirectorySiteItem]]:
    """
    Carga sitios y auditorías válidas (page_load_status = 1) evitando consultas N+1
    mediante selectinload, y consolida por dominio canónico.
    """
    stmt = (
        select(SitioAnalizado)
        .options(
            selectinload(SitioAnalizado.auditorias).selectinload(
                Auditoria.evidencias_rastreadores
            )
        )
    )
    res = await db.execute(stmt)
    sitios = res.scalars().unique().all()

    # Agrupar por dominio canónico (ej. www.ejemplo.cl y ejemplo.cl -> ejemplo.cl)
    by_domain: Dict[str, List[Auditoria]] = {}
    for sitio in sitios:
        valid_audits = [
            a
            for a in (sitio.auditorias or [])
            if a.page_load_status == 1 and a.score is not None
        ]
        if not valid_audits:
            continue
        dom = _canonical_domain(sitio.dominio)
        if not dom:
            continue
        by_domain.setdefault(dom, []).extend(valid_audits)

    all_items: List[DirectorySiteItem] = []
    tracker_counter: Counter = Counter()
    approved_count = 0
    rejected_count = 0
    observations_count = 0

    for dom, audits in by_domain.items():
        audits_sorted = sorted(audits, key=lambda a: a.ejecutada_en, reverse=True)
        latest = audits_sorted[0]
        latest_evidences = latest.evidencias_rastreadores or []

        for ev in latest_evidences:
            if ev.valor:
                tracker_counter[ev.valor] += 1

        if latest.verdict == "APROBADO":
            approved_count += 1
        elif latest.verdict == "RECHAZADO":
            rejected_count += 1
        elif latest.verdict == "CON_OBSERVACIONES":
            observations_count += 1

        executed_iso = latest.ejecutada_en.isoformat() if latest.ejecutada_en else ""
        all_items.append(
            DirectorySiteItem(
                domain=dom,
                audit_count=len(audits_sorted),
                last_audited_at=executed_iso,
                latest_verdict=latest.verdict,
                latest_score=int(latest.score or 0),
                detected_trackers_count=len(latest_evidences),
            )
        )

    total_sites = len(all_items)
    compliance_rate = round((approved_count / total_sites) * 100.0, 1) if total_sites else 0.0
    rejected_rate = round((rejected_count / total_sites) * 100.0, 1) if total_sites else 0.0
    obs_rate = round((observations_count / total_sites) * 100.0, 1) if total_sites else 0.0
    top_trackers = [name for name, _ in tracker_counter.most_common(5)]

    stats = DirectoryStats(
        total_sites_audited=total_sites,
        compliance_rate_percent=compliance_rate,
        rejected_rate_percent=rejected_rate,
        observations_rate_percent=obs_rate,
        top_trackers=top_trackers,
    )
    return stats, all_items


@router.get(
    "/stats",
    response_model=DirectoryStats,
    summary="Métricas agregadas de cumplimiento nacional",
)
async def get_public_stats(db: AsyncSession = Depends(get_db_session)):
    """Retorna estadísticas agregadas de cumplimiento y top rastreadores detectados."""
    stats, _ = await _load_directory_snapshot(db)
    return stats


@router.get(
    "/directory",
    response_model=DirectoryResponse,
    summary="Directorio público paginado de sitios auditados",
)
async def get_public_directory(
    verdict: str = Query(
        default="ALL",
        description="Filtro por último dictamen: ALL | APROBADO | CON_OBSERVACIONES | RECHAZADO",
    ),
    sort: str = Query(
        default="most_audited",
        description="Ordenamiento: most_audited | recent | highest_score | lowest_score",
    ),
    limit: int = Query(default=20, ge=1, le=100, description="Cantidad máxima de sitios a retornar"),
    offset: int = Query(default=0, ge=0, description="Desplazamiento para paginación"),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Expone el directorio público de sitios auditados con métricas agregadas,
    filtros por dictamen, ordenamiento y paginación.
    """
    verdict_norm = (verdict or "ALL").strip().upper()
    if verdict_norm not in ALLOWED_VERDICTS:
        verdict_norm = "ALL"

    sort_norm = (sort or "most_audited").strip().lower()
    if sort_norm not in ALLOWED_SORTS:
        sort_norm = "most_audited"

    stats, all_items = await _load_directory_snapshot(db)

    if verdict_norm != "ALL":
        filtered = [item for item in all_items if item.latest_verdict == verdict_norm]
    else:
        filtered = list(all_items)

    if sort_norm == "most_audited":
        filtered.sort(key=lambda x: (x.audit_count, x.last_audited_at), reverse=True)
    elif sort_norm == "recent":
        filtered.sort(key=lambda x: x.last_audited_at, reverse=True)
    elif sort_norm == "highest_score":
        filtered.sort(key=lambda x: (x.latest_score, x.audit_count), reverse=True)
    elif sort_norm == "lowest_score":
        filtered.sort(key=lambda x: (x.latest_score, -x.audit_count))

    total_items = len(filtered)
    paginated = filtered[offset : offset + limit]

    return DirectoryResponse(
        stats=stats,
        total_items=total_items,
        limit=limit,
        offset=offset,
        items=paginated,
    )
