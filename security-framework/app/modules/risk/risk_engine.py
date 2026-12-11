from __future__ import annotations

from dataclasses import dataclass, field

_SEVERITY_TO_SCORE = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}

_REACH_POINTS = {"REACHABLE": 30, "NOT_REACHED": 5, "UNKNOWN": 15, "INCOMPLETE": 15}

_EXPO_POINTS = {
    "PUBLIC_UNAUTHENTICATED": 30,
    "ROLE_RESTRICTED": 20,
    "AUTHENTICATED": 20,
    "SESSION_GUARDED": 20,
    "INTERNAL": 10,
    "UNKNOWN": 15,
}

_THRESHOLDS = [(80, "CRITICAL"), (60, "HIGH"), (35, "MEDIUM"), (0, "LOW")]
_PRIORITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

@dataclass
class RiskInput:
    cve: str
    cvss_score: float | None = None
    severity: str | None = None
    reachability_state: str | None = None
    access_control: str | None = None
    epss: float | None = None
    in_kev: bool = False

@dataclass
class RiskScore:
    cve: str
    total: int
    priority: str
    cvss_points: int
    reachability_points: int
    exposure_points: int
    modifiers: list[str] = field(default_factory=list)
    rationale: str = ""

def _cvss_value(cvss_score: float | None, severity: str | None) -> float | None:
    if cvss_score is not None:
        return cvss_score
    return _SEVERITY_TO_SCORE.get((severity or "").upper())

def cvss_points(cvss_score: float | None, severity: str | None) -> tuple[int, str]:
    v = _cvss_value(cvss_score, severity)
    if v is None:
        return 15, "CVSS inconnu (valeur médiane 15/40)"
    if v < 4:
        return 5, f"CVSS {v} (faible)"
    if v < 7:
        return 15, f"CVSS {v} (moyen)"
    if v < 9:
        return 30, f"CVSS {v} (élevé)"
    return 40, f"CVSS {v} (critique)"

def reachability_points(state: str | None) -> int:
    return _REACH_POINTS.get((state or "UNKNOWN").upper(), 15)

def exposure_points(access_control: str | None) -> int:
    return _EXPO_POINTS.get((access_control or "UNKNOWN").upper(), 15)

def _priority_for(score: int) -> str:
    for threshold, label in _THRESHOLDS:
        if score >= threshold:
            return label
    return "LOW"

def compute_risk(inp: RiskInput) -> RiskScore:
    cp, cp_note = cvss_points(inp.cvss_score, inp.severity)
    rp = reachability_points(inp.reachability_state)
    ep = exposure_points(inp.access_control)
    total = cp + rp + ep
    modifiers: list[str] = []

    if inp.epss is not None and inp.epss >= 0.5:
        total = min(100, total + 10)
        modifiers.append(f"EPSS élevé ({inp.epss:.0%}) +10")

    priority = _priority_for(total)

    if inp.in_kev and _PRIORITY_RANK[priority] < _PRIORITY_RANK["HIGH"]:
        priority = "HIGH"
        modifiers.append("CISA KEV : priorité relevée à HIGH")

    rationale = (f"{cp_note} ; atteignabilité={inp.reachability_state or 'UNKNOWN'} (+{rp}) ; "
                 f"accès={inp.access_control or 'UNKNOWN'} (+{ep})")
    return RiskScore(
        cve=inp.cve, total=total, priority=priority,
        cvss_points=cp, reachability_points=rp, exposure_points=ep,
        modifiers=modifiers, rationale=rationale,
    )
