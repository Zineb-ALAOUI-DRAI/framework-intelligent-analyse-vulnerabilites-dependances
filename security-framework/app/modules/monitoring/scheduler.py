from __future__ import annotations

from ...db.base import SessionLocal, init_db
from .monitoring_service import rescan_all

def _job() -> None:
    init_db()
    session = SessionLocal()
    try:
        run = rescan_all(session)
        print(f"[surveillance] SBOM analysées={run.sboms_scanned} "
              f"nouvelles={run.new_alerts} réouvertes={run.reopened} "
              f"résolues={run.resolved} notifiées={run.notified}")
    finally:
        session.close()

def run_once() -> None:
    _job()

def start_scheduler(interval_hours: int = 24, run_now: bool = True) -> None:

    try:
        from apscheduler.schedulers.blocking import BlockingScheduler
    except ModuleNotFoundError as exc:
        raise SystemExit(
            "APScheduler requis pour le mode planificateur. Installe-le : "
            "pip install apscheduler  (ou pip install -r requirements.txt). "
            "Astuce : 'python scripts/monitor.py --once' n'en a pas besoin."
        ) from exc
    init_db()
    scheduler = BlockingScheduler()
    scheduler.add_job(_job, "interval", hours=interval_hours, id="rescan")
    print(f"[surveillance] démarrée — ré-analyse toutes les {interval_hours} h. Ctrl+C pour arrêter.")
    if run_now:
        _job()
    scheduler.start()
