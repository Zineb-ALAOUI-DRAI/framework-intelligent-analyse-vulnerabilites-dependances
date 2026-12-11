from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from ..exposure.exposure_service import correlate_exposure
from ..exposure.schemas import PUBLIC_UNAUTHENTICATED, SESSION_GUARDED
from .risk_engine import RiskInput, RiskScore, compute_risk

_ACCESS_RANK = {PUBLIC_UNAUTHENTICATED: 3, "ROLE_RESTRICTED": 2, "AUTHENTICATED": 2,
                SESSION_GUARDED: 2, "INTERNAL": 1, "UNKNOWN": 0}

@dataclass
class RiskRun:
    scored: int = 0
    priorities: dict[str, int] = field(default_factory=dict)
    top: list[tuple[str, int, str]] = field(default_factory=list)

def _severity_rank(sev: str | None) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get((sev or "").upper(), 0)

def _vuln_aggregate(session: Session, sbom_id: str) -> dict[tuple[str, str], dict]:
    rows = session.scalars(
        select(models.Vulnerability).where(models.Vulnerability.sbom_id == sbom_id)
    ).all()
    agg: dict[tuple[str, str], dict] = {}
    for v in rows:
        key = (v.component_id, v.vuln_id)
        cur = agg.setdefault(key, {"cvss_score": None, "severity": None})
        if v.cvss_score is not None and (cur["cvss_score"] is None or v.cvss_score > cur["cvss_score"]):
            cur["cvss_score"] = v.cvss_score
        if _severity_rank(v.severity) > _severity_rank(cur["severity"]):
            cur["severity"] = v.severity
    return agg

def _reachability_by_cve(session: Session, sbom_id: str) -> dict[str, str]:
    rows = session.scalars(
        select(models.ReachabilityResult).where(models.ReachabilityResult.sbom_id == sbom_id)
    ).all()
    return {r.cve: r.state for r in rows}

def _component_app_reachable(session: Session, sbom_id: str) -> dict[str, bool | None]:
    rows = session.scalars(
        select(models.Component).where(models.Component.sbom_id == sbom_id)
    ).all()
    return {c.id: c.app_reachable for c in rows}

def _fallback_state(catalog_state: str | None, app_reachable: bool | None) -> str:
    if catalog_state:
        return catalog_state
    if app_reachable is False:
        return "NOT_REACHED"
    return "UNKNOWN"

def _access_by_cve(session: Session, sbom_id: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in correlate_exposure(session, sbom_id):
        prev = out.get(f.cve)
        if prev is None or _ACCESS_RANK.get(f.access_control, 0) > _ACCESS_RANK.get(prev, 0):
            out[f.cve] = f.access_control
    return out

def _persist(session: Session, sbom_id: str, component_id: str | None,
             inp: RiskInput, score: RiskScore) -> bool:
    existing = session.scalar(
        select(models.RiskScore).where(
            models.RiskScore.sbom_id == sbom_id,
            models.RiskScore.component_id.is_(component_id),
            models.RiskScore.cve == inp.cve,
        )
    )
    fields = dict(
        cvss_score=inp.cvss_score, severity=inp.severity,
        reachability_state=inp.reachability_state, access_control=inp.access_control,
        cvss_points=score.cvss_points, reachability_points=score.reachability_points,
        exposure_points=score.exposure_points, total_score=score.total, priority=score.priority,
        epss=inp.epss, in_kev=inp.in_kev,
        modifiers="; ".join(score.modifiers) if score.modifiers else None,
        rationale=score.rationale,
    )
    if existing is None:
        session.add(models.RiskScore(sbom_id=sbom_id, component_id=component_id, cve=inp.cve, **fields))
        return True
    for k, v in fields.items():
        setattr(existing, k, v)
    return False

def score_sbom(session: Session, sbom_id: str) -> RiskRun:
    agg = _vuln_aggregate(session, sbom_id)
    reach = _reachability_by_cve(session, sbom_id)
    comp_reach = _component_app_reachable(session, sbom_id)
    access = _access_by_cve(session, sbom_id)

    run = RiskRun()
    computed: list[tuple[str, int, str]] = []
    for (component_id, cve), data in agg.items():
        state = _fallback_state(reach.get(cve), comp_reach.get(component_id))
        inp = RiskInput(
            cve=cve, cvss_score=data["cvss_score"], severity=data["severity"],
            reachability_state=state, access_control=access.get(cve),
        )
        score = compute_risk(inp)
        _persist(session, sbom_id, component_id, inp, score)
        run.scored += 1
        run.priorities[score.priority] = run.priorities.get(score.priority, 0) + 1
        computed.append((cve, score.total, score.priority))
    session.commit()
    run.top = sorted(computed, key=lambda x: x[1], reverse=True)[:15]
    return run
