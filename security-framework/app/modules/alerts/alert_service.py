from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from ..risk.risk_engine import _PRIORITY_RANK
from .email_templates import AlertRecord, render_digest, render_html
from .notifications import ConsoleNotifier, Notifier

@dataclass
class AlertSync:
    created: int = 0
    escalated: int = 0
    reopened: int = 0
    resolved: int = 0
    unchanged: int = 0
    notified: int = 0
    events: list[str] = field(default_factory=list)

def _dedup_key(purl: str | None, cve: str) -> str:
    return f"{purl or '?'}::{cve}"

def _record(r: models.RiskScore, purl: str, kind: str, post_deployment: bool) -> AlertRecord:
    return AlertRecord(
        priority=r.priority, kind=kind, cve=r.cve, purl=purl, score=r.total_score,
        reachability=r.reachability_state, exposure=r.access_control,
        in_kev=bool(r.in_kev), epss=r.epss, post_deployment=post_deployment,
    )

def _queue(pending: list, sync: AlertSync, subject: str, body: str,
           alert: models.Alert, record: AlertRecord) -> None:
    pending.append((subject, body, alert, record))
    sync.events.append(subject)

def _flush(notifier: Notifier, pending: list, sync: AlertSync, digest: bool,
           app_name: str) -> None:
    if not pending:
        return
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    records = [rec for _, _, _, rec in pending]
    if digest and len(pending) > 1:
        subject, text, html = render_digest(app_name, records)
        notifier.notify(subject, text, html=html)
    else:
        for subject, body, _, rec in pending:
            notifier.notify(subject, body, html=render_html(app_name, [rec]))
    for _, _, alert, _ in pending:
        alert.last_notified_at = now
    sync.notified = len(pending)

def sync_alerts(
    session: Session, sbom_id: str, notifier: Notifier | None = None,
    min_priority: str = "HIGH", post_deployment: bool = False, digest: bool = True,
) -> AlertSync:
    notifier = notifier or ConsoleNotifier()
    min_rank = _PRIORITY_RANK.get(min_priority.upper(), 2)
    sync = AlertSync()
    pending: list = []

    risks = session.scalars(
        select(models.RiskScore).where(models.RiskScore.sbom_id == sbom_id)
    ).all()

    current = {
        _dedup_key(_purl_of(session, r.component_id), r.cve): r
        for r in risks if _PRIORITY_RANK.get(r.priority, 0) >= min_rank
    }

    existing = {
        a.dedup_key: a
        for a in session.scalars(
            select(models.Alert).where(models.Alert.sbom_id == sbom_id)
        ).all()
    }

    for key, r in current.items():
        purl = key.split("::", 1)[0]
        alert = existing.get(key)
        if alert is None:
            alert = models.Alert(
                sbom_id=sbom_id, component_id=r.component_id, dedup_key=key,
                cve=r.cve, component_purl=purl, risk_score=r.total_score,
                priority=r.priority, status="NEW", times_seen=1,
                post_deployment=post_deployment,
            )
            session.add(alert)
            sync.created += 1
            tag = "POST-DÉPLOIEMENT — " if post_deployment else ""
            _queue(pending, sync, f"[{r.priority}] {tag}Nouvelle alerte {r.cve} ({r.total_score}/100)",
                    f"Composant {purl}\n{r.rationale or ''}", alert,
                    _record(r, purl, "NEW", post_deployment))
        else:
            alert.times_seen += 1
            if alert.status == "RESOLVED":
                alert.status = "REOPENED"
                alert.risk_score, alert.priority = r.total_score, r.priority
                alert.post_deployment = alert.post_deployment or post_deployment
                sync.reopened += 1
                _queue(pending, sync, f"[{r.priority}] Réouverture {r.cve} ({r.total_score}/100)",
                        f"Composant {purl} : la vulnérabilité est réapparue.", alert,
                        _record(r, purl, "REOPENED", alert.post_deployment))
            elif r.total_score > alert.risk_score:
                alert.risk_score, alert.priority = r.total_score, r.priority
                sync.escalated += 1
                _queue(pending, sync, f"[{r.priority}] Risque en hausse {r.cve} ({r.total_score}/100)",
                        f"Composant {purl}\n{r.rationale or ''}", alert,
                        _record(r, purl, "RISE", alert.post_deployment))
            else:
                alert.risk_score, alert.priority = r.total_score, r.priority
                sync.unchanged += 1

    for key, alert in existing.items():
        if key not in current and alert.status != "RESOLVED":
            alert.status = "RESOLVED"
            sync.resolved += 1
            _queue(pending, sync, f"[RÉSOLU] {alert.cve}",
                    f"Composant {alert.component_purl} : vulnérabilité corrigée ou retombée sous le seuil.",
                    alert,
                    AlertRecord(priority=alert.priority, kind="RESOLVED", cve=alert.cve,
                                purl=alert.component_purl or "?", score=alert.risk_score,
                                post_deployment=alert.post_deployment))

    _flush(notifier, pending, sync, digest, _app_name(session, sbom_id))
    session.commit()
    return sync

def _app_name(session: Session, sbom_id: str) -> str:
    sbom = session.get(models.Sbom, sbom_id)
    if sbom is not None and getattr(sbom, "application_id", None):
        app = session.get(models.Application, sbom.application_id)
        if app is not None and app.name:
            return app.name
    return "Application"

def _purl_of(session: Session, component_id: str | None) -> str | None:
    if not component_id:
        return None
    return session.scalar(
        select(models.Component.purl_coordinates).where(models.Component.id == component_id)
    )
