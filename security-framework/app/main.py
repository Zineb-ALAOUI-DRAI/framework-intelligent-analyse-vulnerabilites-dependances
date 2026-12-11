from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

_STATIC_DIR = Path(__file__).resolve().parent / "static"

from .db import models
from .db.base import SessionLocal, init_db
from .modules.sbom.cyclonedx_parser import parse_cyclonedx
from .modules.sbom.sbom_service import ingest_parsed_sbom
from .modules.scanners.trivy_parser import parse_trivy
from .modules.scanners.dependency_check_parser import parse_dependency_check
from .modules.vulnerability.vulnerability_service import (
    ingest_scanner_findings,
    scan_with_osv,
)
from .modules.exposure.exposure_service import correlate_exposure
from .modules.risk.risk_service import score_sbom
from .modules.alerts.alert_service import sync_alerts
from .modules.alerts.notifications import build_notifier
from .modules.monitoring.monitoring_service import rescan_all

app = FastAPI(
    title="Framework d'analyse des vulnérabilités de dépendances",
    description="SBOM · Reachability · Exposure",
    version="0.1.0",
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.on_event("startup")
def _startup() -> None:
    init_db()

@app.get("/health")
def health() -> dict:
    return {"status": "ok"}

@app.get("/")
def root():
    return RedirectResponse(url="/dashboard")

@app.get("/api/sboms/{sbom_id}/report")
def finding_report(sbom_id: str, cve: str, db: Session = Depends(get_db)):
    import re
    import tempfile
    from .modules.reporting.pdf_report import export_finding_pdf
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", cve)
    out = Path(tempfile.gettempdir()) / f"risque_{safe}.pdf"
    try:
        export_finding_pdf(db, sbom_id, cve, str(out))
    except ValueError:
        raise HTTPException(status_code=404, detail="Vulnérabilité introuvable")
    return FileResponse(out, media_type="application/pdf", filename=f"risque_{safe}.pdf")

@app.get("/api/sboms/{sbom_id}/report-full")
def full_report(sbom_id: str, db: Session = Depends(get_db)):
    import tempfile
    from .modules.reporting.pdf_report import export_pdf
    out = Path(tempfile.gettempdir()) / f"rapport_{sbom_id}.pdf"
    export_pdf(db, sbom_id, str(out))
    return FileResponse(out, media_type="application/pdf", filename="rapport_dependances.pdf")

@app.get("/dashboard")
def dashboard():
    return FileResponse(_STATIC_DIR / "dashboard.html")

@app.get("/api/sboms")
def list_sboms(db: Session = Depends(get_db)) -> list[dict]:
    rows = db.scalars(select(models.Sbom).order_by(models.Sbom.created_at.desc())).all()
    out = []
    for sb in rows:
        app_obj = db.get(models.Application, sb.application_id)
        out.append({
            "id": sb.id,
            "application": app_obj.name if app_obj else None,
            "spec_version": sb.spec_version,
            "component_count": sb.component_count,
            "generated_at": sb.generated_at,
        })
    return out

@app.get("/api/sboms/{sbom_id}/summary")
def sbom_summary(sbom_id: str, db: Session = Depends(get_db)) -> dict:
    sbom = db.get(models.Sbom, sbom_id)
    if sbom is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    app_obj = db.get(models.Application, sbom.application_id)

    def _counts(rows, attr):
        d: dict[str, int] = {}
        for r in rows:
            k = getattr(r, attr) or "UNKNOWN"
            d[k] = d.get(k, 0) + 1
        return d

    components = len(db.scalars(select(models.Component).where(models.Component.sbom_id == sbom_id)).all())
    vuln_rows = db.scalars(select(models.Vulnerability).where(models.Vulnerability.sbom_id == sbom_id)).all()
    distinct_cve = len({v.vuln_id for v in vuln_rows})
    risks = db.scalars(select(models.RiskScore).where(models.RiskScore.sbom_id == sbom_id)).all()
    reach = db.scalars(select(models.ReachabilityResult).where(models.ReachabilityResult.sbom_id == sbom_id)).all()
    endpoints = len(db.scalars(select(models.Endpoint).where(models.Endpoint.sbom_id == sbom_id)).all())
    alerts = db.scalars(select(models.Alert).where(models.Alert.sbom_id == sbom_id)).all()

    return {
        "sbom_id": sbom_id,
        "application": app_obj.name if app_obj else None,
        "spec_version": sbom.spec_version,
        "generated_at": sbom.generated_at,
        "components": components,
        "vulnerabilities": distinct_cve,
        "endpoints": endpoints,
        "by_priority": _counts(risks, "priority"),
        "by_reachability": _counts(reach, "state"),
        "alerts": _counts(alerts, "status"),
    }

@app.post("/api/sbom/ingest")
async def ingest_sbom(file: UploadFile, db: Session = Depends(get_db)) -> dict:
    raw = await file.read()
    try:
        import json
        parsed = parse_cyclonedx(json.loads(raw.decode("utf-8")))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"SBOM invalide : {exc}")

    result = ingest_parsed_sbom(db, parsed, file_bytes=raw, file_name=file.filename)
    return {
        "sbom_id": result.sbom_id,
        "application_id": result.application_id,
        "created": result.created,
        "components": result.component_count,
        "dependency_edges": result.dependency_edge_count,
        "has_dependency_graph": parsed.has_dependency_graph,
        "scope_breakdown": parsed.scope_breakdown,
        "warnings": result.warnings,
    }

@app.get("/api/applications")
def list_applications(db: Session = Depends(get_db)) -> list[dict]:
    apps = db.scalars(select(models.Application)).all()
    return [
        {
            "id": a.id,
            "group": a.group_name,
            "name": a.name,
            "version": a.version,
            "sbom_count": len(a.sboms),
        }
        for a in apps
    ]

@app.get("/api/sboms/{sbom_id}/components")
def list_components(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    sbom = db.get(models.Sbom, sbom_id)
    if sbom is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    return [
        {
            "group": c.group_name,
            "name": c.name,
            "version": c.version,
            "purl": c.purl,
            "purl_coordinates": c.purl_coordinates,
            "scope": c.scope,
        }
        for c in sbom.components
    ]

@app.post("/api/sboms/{sbom_id}/scan/osv")
def scan_osv(sbom_id: str, db: Session = Depends(get_db)) -> dict:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    r = scan_with_osv(db, sbom_id)
    return {"matched": r.matched, "persisted": r.persisted, "updated": r.updated,
            "by_source": r.source_counts, "by_severity": r.severity_counts}

@app.post("/api/sboms/{sbom_id}/scan/scanners")
async def scan_scanners(
    sbom_id: str,
    trivy: UploadFile | None = None,
    dependency_check: UploadFile | None = None,
    db: Session = Depends(get_db),
) -> dict:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    import json
    findings = []
    try:
        if trivy is not None:
            findings += parse_trivy(json.loads((await trivy.read()).decode("utf-8")))
        if dependency_check is not None:
            findings += parse_dependency_check(json.loads((await dependency_check.read()).decode("utf-8")))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Rapport invalide : {exc}")
    r = ingest_scanner_findings(db, sbom_id, findings)
    return {"matched": r.matched, "unmatched": r.unmatched, "persisted": r.persisted,
            "updated": r.updated, "by_source": r.source_counts, "by_severity": r.severity_counts}

@app.get("/api/sboms/{sbom_id}/vulnerabilities")
def list_vulnerabilities(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    rows = db.scalars(
        select(models.Vulnerability).where(models.Vulnerability.sbom_id == sbom_id)
    ).all()
    return [
        {
            "vuln_id": v.vuln_id,
            "source": v.source,
            "severity": v.severity,
            "cvss_score": v.cvss_score,
            "fixed_version": v.fixed_version,
            "component_id": v.component_id,
        }
        for v in rows
    ]

@app.get("/api/sboms/{sbom_id}/reachability")
def list_reachability(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    rows = db.scalars(
        select(models.ReachabilityResult).where(models.ReachabilityResult.sbom_id == sbom_id)
    ).all()
    return [
        {"cve": r.cve, "state": r.state, "entry_point": r.entry_point,
         "sink": f"{r.sink_class}.{r.sink_method}" if r.sink_class else None,
         "call_path": r.call_path.split(" -> ") if r.call_path else []}
        for r in rows
    ]

@app.get("/api/sboms/{sbom_id}/endpoints")
def list_endpoints(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    rows = db.scalars(select(models.Endpoint).where(models.Endpoint.sbom_id == sbom_id)).all()
    return [
        {"http_method": e.http_method, "path": e.path, "handler": e.handler,
         "access_control": e.access_control, "admin_path": e.admin_path}
        for e in rows
    ]

@app.get("/api/sboms/{sbom_id}/exposure")
def list_exposure(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    findings = correlate_exposure(db, sbom_id)
    order = {"ÉLEVÉE": 0, "MOYENNE": 1, "INDÉTERMINÉE": 2, "FAIBLE": 3}
    findings.sort(key=lambda f: order.get(f.exposure_level, 9))
    return [
        {"cve": f.cve, "exposure_level": f.exposure_level, "reachability": f.reachability_state,
         "http_method": f.http_method, "path": f.path, "access_control": f.access_control,
         "handler": f.handler, "rationale": f.rationale}
        for f in findings
    ]

@app.post("/api/sboms/{sbom_id}/risk/score")
def compute_risk_scores(sbom_id: str, db: Session = Depends(get_db)) -> dict:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    run = score_sbom(db, sbom_id)
    return {"scored": run.scored, "priorities": run.priorities,
            "top": [{"cve": c, "score": s, "priority": p} for c, s, p in run.top]}

@app.get("/api/sboms/{sbom_id}/risk")
def list_risk(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    rows = db.scalars(
        select(models.RiskScore).where(models.RiskScore.sbom_id == sbom_id)
        .order_by(models.RiskScore.total_score.desc())
    ).all()
    purls = {c.id: c.purl_coordinates for c in db.scalars(
        select(models.Component).where(models.Component.sbom_id == sbom_id)).all()}
    return [
        {"cve": r.cve, "score": r.total_score, "priority": r.priority,
         "cvss_score": r.cvss_score, "reachability": r.reachability_state,
         "access_control": r.access_control, "rationale": r.rationale,
         "modifiers": r.modifiers, "component": purls.get(r.component_id)}
        for r in rows
    ]

@app.post("/api/sboms/{sbom_id}/alerts/sync")
def sync_alerts_endpoint(sbom_id: str, min_priority: str = "HIGH",
                         db: Session = Depends(get_db)) -> dict:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    s = sync_alerts(db, sbom_id, notifier=build_notifier(), min_priority=min_priority)
    return {"created": s.created, "escalated": s.escalated, "reopened": s.reopened,
            "resolved": s.resolved, "unchanged": s.unchanged, "notified": s.notified}

@app.get("/api/sboms/{sbom_id}/alerts")
def list_alerts(sbom_id: str, db: Session = Depends(get_db)) -> list[dict]:
    if db.get(models.Sbom, sbom_id) is None:
        raise HTTPException(status_code=404, detail="SBOM introuvable")
    rows = db.scalars(
        select(models.Alert).where(models.Alert.sbom_id == sbom_id)
        .order_by(models.Alert.risk_score.desc())
    ).all()
    return [
        {"cve": a.cve, "component_purl": a.component_purl, "priority": a.priority,
         "risk_score": a.risk_score, "status": a.status, "times_seen": a.times_seen,
         "post_deployment": a.post_deployment,
         "first_detected": a.created_at.isoformat() if a.created_at else None}
        for a in rows
    ]

@app.get("/api/monitoring")
def monitoring_runs(db: Session = Depends(get_db)) -> dict:
    runs = db.scalars(
        select(models.MonitoringRun).order_by(models.MonitoringRun.started_at.desc()).limit(20)
    ).all()
    post = db.scalars(select(models.Alert).where(models.Alert.post_deployment.is_(True))).all()
    return {
        "last_run": runs[0].started_at.isoformat() if runs else None,
        "runs": [
            {"started_at": r.started_at.isoformat(), "sboms_scanned": r.sboms_scanned,
             "new_alerts": r.new_alerts, "reopened": r.reopened, "resolved": r.resolved}
            for r in runs
        ],
        "post_deployment_alerts": [
            {"cve": a.cve, "component_purl": a.component_purl, "priority": a.priority,
             "status": a.status, "detected_at": a.created_at.isoformat() if a.created_at else None}
            for a in sorted(post, key=lambda x: x.risk_score, reverse=True)
        ],
    }

@app.post("/api/monitoring/run")
def monitoring_run_now(db: Session = Depends(get_db)) -> dict:
    run = rescan_all(db, notifier=build_notifier())
    return {"sboms_scanned": run.sboms_scanned, "new_alerts": run.new_alerts,
            "reopened": run.reopened, "resolved": run.resolved, "notified": run.notified}
