from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from ..alerts.alert_service import sync_alerts
from ..alerts.notifications import Notifier, build_notifier
from ..risk.risk_service import score_sbom
from ..vulnerability.osv_client import OsvClient
from ..vulnerability.vulnerability_service import scan_with_osv

@dataclass
class MonitorRun:
    sboms_scanned: int = 0
    new_alerts: int = 0
    reopened: int = 0
    resolved: int = 0
    notified: int = 0
    per_sbom: list[dict] = field(default_factory=list)

def rescan_all(
    session: Session, osv_client: OsvClient | None = None,
    notifier: Notifier | None = None, min_priority: str = "HIGH",
) -> MonitorRun:
    osv_client = osv_client or OsvClient()
    notifier = notifier or build_notifier()
    run = MonitorRun()

    sboms = session.scalars(select(models.Sbom)).all()
    for sbom in sboms:
        scan_with_osv(session, sbom.id, client=osv_client)
        score_sbom(session, sbom.id)

        sync = sync_alerts(session, sbom.id, notifier=notifier,
                           min_priority=min_priority, post_deployment=True)
        run.sboms_scanned += 1
        run.new_alerts += sync.created
        run.reopened += sync.reopened
        run.resolved += sync.resolved
        run.notified += sync.notified
        run.per_sbom.append({
            "sbom_id": sbom.id, "created": sync.created, "escalated": sync.escalated,
            "reopened": sync.reopened, "resolved": sync.resolved, "notified": sync.notified,
        })

    session.add(models.MonitoringRun(
        sboms_scanned=run.sboms_scanned, new_alerts=run.new_alerts,
        reopened=run.reopened, resolved=run.resolved, notified=run.notified,
    ))
    session.commit()
    return run
