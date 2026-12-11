#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.monitoring.scheduler import run_once, start_scheduler

def main() -> int:
    ap = argparse.ArgumentParser(description="Surveillance continue des SBOM")
    ap.add_argument("--hours", type=int, default=24, help="Intervalle de ré-analyse (heures)")
    ap.add_argument("--once", action="store_true", help="Un seul passage puis sortir (cron/CI/démo)")
    ap.add_argument("--no-run-now", action="store_true", help="Ne pas lancer immédiatement au démarrage")
    args = ap.parse_args()
    if args.once:
        run_once()
    else:
        start_scheduler(interval_hours=args.hours, run_now=not args.no_run_now)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
