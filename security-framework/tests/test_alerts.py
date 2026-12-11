from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.db import models
from app.modules.alerts.alert_service import sync_alerts

class CapturingNotifier:
    def __init__(self):
        self.messages = []

    def notify(self, subject, body, html=None):
        self.messages.append(subject)
        self.last_html = html

def _setup(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/alerts.db", future=True)
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine, future=True)()
    app = models.Application(name="vulnshop")
    s.add(app); s.flush()
    sbom = models.Sbom(application_id=app.id, file_hash="h")
    s.add(sbom); s.flush()
    comp = models.Component(sbom_id=sbom.id, name="log4j-core", version="2.14.1",
                            purl_coordinates="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
    s.add(comp); s.flush()
    return s, sbom.id, comp.id

def _risk(s, sbom_id, comp_id, cve, score, prio):
    s.add(models.RiskScore(sbom_id=sbom_id, component_id=comp_id, cve=cve,
                           total_score=score, priority=prio))
    s.commit()

def test_alert_lifecycle(tmp_path):
    s, sbom_id, comp_id = _setup(tmp_path)
    n = CapturingNotifier()

    _risk(s, sbom_id, comp_id, "CVE-2021-44228", 75, "HIGH")
    r = sync_alerts(s, sbom_id, notifier=n, min_priority="HIGH")
    assert r.created == 1 and r.notified == 1

    r = sync_alerts(s, sbom_id, notifier=n, min_priority="HIGH")
    assert r.created == 0 and r.unchanged == 1 and r.notified == 0

    rs = s.scalar(select(models.RiskScore))
    rs.total_score, rs.priority = 100, "CRITICAL"
    s.commit()
    r = sync_alerts(s, sbom_id, notifier=n, min_priority="HIGH")
    assert r.escalated == 1 and r.notified == 1

    s.delete(s.scalar(select(models.RiskScore))); s.commit()
    r = sync_alerts(s, sbom_id, notifier=n, min_priority="HIGH")
    assert r.resolved == 1
    assert s.scalar(select(models.Alert)).status == "RESOLVED"

    _risk(s, sbom_id, comp_id, "CVE-2021-44228", 90, "CRITICAL")
    r = sync_alerts(s, sbom_id, notifier=n, min_priority="HIGH")
    assert r.reopened == 1
    assert s.scalar(select(models.Alert)).status == "REOPENED"
    s.close()

def test_below_threshold_no_alert(tmp_path):
    s, sbom_id, comp_id = _setup(tmp_path)
    _risk(s, sbom_id, comp_id, "CVE-LOW", 20, "LOW")
    r = sync_alerts(s, sbom_id, notifier=CapturingNotifier(), min_priority="HIGH")
    assert r.created == 0
    s.close()
