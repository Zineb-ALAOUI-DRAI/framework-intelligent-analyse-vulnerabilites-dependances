from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.risk.risk_engine import RiskInput, compute_risk

def test_critical_reachable_public():

    r = compute_risk(RiskInput("CVE-X", cvss_score=9.2,
                               reachability_state="REACHABLE",
                               access_control="PUBLIC_UNAUTHENTICATED"))
    assert r.total == 100
    assert r.priority == "CRITICAL"

def test_not_reached_lowers_score():

    r = compute_risk(RiskInput("CVE-X", cvss_score=9.2,
                               reachability_state="NOT_REACHED", access_control="UNKNOWN"))
    assert r.total == 60
    assert r.priority == "HIGH"

def test_severity_fallback_when_no_cvss():

    r = compute_risk(RiskInput("CVE-X", cvss_score=None, severity="CRITICAL",
                               reachability_state="REACHABLE",
                               access_control="PUBLIC_UNAUTHENTICATED"))
    assert r.cvss_points == 40
    assert r.priority == "CRITICAL"

def test_unknown_cvss_uses_median():
    r = compute_risk(RiskInput("CVE-X", cvss_score=None, severity=None,
                               reachability_state="UNKNOWN", access_control="UNKNOWN"))
    assert r.cvss_points == 15

def test_kev_floors_priority_to_high():

    r = compute_risk(RiskInput("CVE-X", cvss_score=2.0,
                               reachability_state="NOT_REACHED",
                               access_control="UNKNOWN", in_kev=True))
    assert r.priority == "HIGH"
    assert any("KEV" in m for m in r.modifiers)

def test_epss_bump():
    base = compute_risk(RiskInput("CVE-X", cvss_score=7.0, reachability_state="UNKNOWN",
                                  access_control="UNKNOWN"))
    boosted = compute_risk(RiskInput("CVE-X", cvss_score=7.0, reachability_state="UNKNOWN",
                                     access_control="UNKNOWN", epss=0.9))
    assert boosted.total == min(100, base.total + 10)
