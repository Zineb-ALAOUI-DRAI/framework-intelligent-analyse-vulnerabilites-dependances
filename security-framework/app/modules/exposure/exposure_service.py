from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from .endpoint_analyzer import analyze_sources
from .schemas import (
    EXPO_HIGH,
    EXPO_LOW,
    EXPO_MEDIUM,
    EXPO_UNKNOWN,
    PUBLIC_UNAUTHENTICATED,
    SESSION_GUARDED,
    ExposureFinding,
)

_REACHABLE = "REACHABLE"
_INCOMPLETE = "INCOMPLETE"
_NOT_REACHED = "NOT_REACHED"

def store_endpoints(session: Session, sbom_id: str, controllers_dir: str) -> int:
    endpoints = analyze_sources(controllers_dir)
    stored = 0
    for ep in endpoints:
        exists = session.scalar(
            select(models.Endpoint).where(
                models.Endpoint.sbom_id == sbom_id,
                models.Endpoint.http_method == ep.http_method,
                models.Endpoint.path == ep.path,
                models.Endpoint.handler_method == ep.handler_method,
            )
        )
        if exists:
            exists.access_control = ep.access_control
            exists.note = ep.note
            continue
        session.add(models.Endpoint(
            sbom_id=sbom_id, http_method=ep.http_method, path=ep.path,
            handler_class=ep.handler_class, handler_method=ep.handler_method,
            handler=ep.handler, access_control=ep.access_control,
            admin_path=ep.admin_path, note=ep.note,
        ))
        stored += 1
    session.commit()
    return stored

def _exposure_level(reach_state: str, access_control: str) -> tuple[str, str]:
    if reach_state == _NOT_REACHED:
        return EXPO_LOW, "Méthode vulnérable non atteinte dans le modèle analysé."
    public = access_control == PUBLIC_UNAUTHENTICATED
    if reach_state == _REACHABLE and public:
        return EXPO_HIGH, "Atteignable depuis un endpoint sans contrôle d'accès détecté."
    if reach_state == _REACHABLE and access_control == SESSION_GUARDED:
        return EXPO_MEDIUM, "Atteignable, mais derrière un contrôle de session « maison »."
    if reach_state == _INCOMPLETE and public:
        return EXPO_MEDIUM, "Potentiellement atteignable (analyse incomplète) via un endpoint public."
    return EXPO_UNKNOWN, "Contexte d'accès/atteignabilité à confirmer."

def correlate_exposure(session: Session, sbom_id: str) -> list[ExposureFinding]:
    reach = session.scalars(
        select(models.ReachabilityResult).where(models.ReachabilityResult.sbom_id == sbom_id)
    ).all()
    endpoints = session.scalars(
        select(models.Endpoint).where(models.Endpoint.sbom_id == sbom_id)
    ).all()
    by_handler: dict[str, list[models.Endpoint]] = {}
    for ep in endpoints:
        by_handler.setdefault(ep.handler, []).append(ep)

    findings: list[ExposureFinding] = []
    for r in reach:
        matched = by_handler.get(r.entry_point or "", [])
        if not matched:

            level, why = _exposure_level(r.state, "UNKNOWN")
            findings.append(ExposureFinding(
                cve=r.cve, purl_coordinates=r.purl_coordinates, reachability_state=r.state,
                http_method="-", path="(point d'entrée non-HTTP)", handler=r.entry_point or "-",
                access_control="UNKNOWN", exposure_level=level, rationale=why,
            ))
            continue
        for ep in matched:
            level, why = _exposure_level(r.state, ep.access_control)
            findings.append(ExposureFinding(
                cve=r.cve, purl_coordinates=r.purl_coordinates, reachability_state=r.state,
                http_method=ep.http_method, path=ep.path, handler=ep.handler,
                access_control=ep.access_control, exposure_level=level, rationale=why,
            ))
    return findings
