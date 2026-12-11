#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.db.base import SessionLocal, init_db
from app.modules.sbom.cyclonedx_parser import parse_cyclonedx
from app.modules.sbom.sbom_service import ingest_parsed_sbom
from app.modules.vulnerability.vulnerability_service import scan_with_osv
from app.modules.reachability.reachability_service import analyze_sbom
from app.modules.exposure.exposure_service import store_endpoints
from app.modules.risk.risk_service import score_sbom
from app.modules.risk.risk_engine import _PRIORITY_RANK
from app.modules.alerts.alert_service import sync_alerts
from app.modules.alerts.notifications import build_notifier

def main() -> int:
    ap = argparse.ArgumentParser(description="Pipeline DevSecOps + décision CI/CD")
    ap.add_argument("--bom", required=True)
    ap.add_argument("--jar")
    ap.add_argument("--classes")
    ap.add_argument("--controllers")
    ap.add_argument("--osv", action="store_true", help="Enrichir via OSV (réseau)")
    ap.add_argument("--fail-on", default="CRITICAL",
                    choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                    help="Niveau de priorité qui FAIT ÉCHOUER le build")
    ap.add_argument("--min-priority", default="HIGH", help="Seuil de création d'alertes")
    ap.add_argument("--notify", action="store_true", help="Envoyer les notifications d'alerte")
    args = ap.parse_args()

    init_db()
    session = SessionLocal()
    try:
        p = Path(args.bom)
        sbom_id = ingest_parsed_sbom(session, parse_cyclonedx(p),
                                     file_bytes=p.read_bytes(), file_name=p.name).sbom_id
        print(f"SBOM {sbom_id}")

        if args.osv:
            sc = scan_with_osv(session, sbom_id)
            if sc.failed:
                print(f"  (OSV : {sc.failed} composant(s) injoignable(s) — réseau — ignoré(s) ; relance pour compléter)")
        if args.jar or args.classes:
            analyze_sbom(session, sbom_id, classes_dir=args.classes, jar=args.jar)
        if args.controllers:
            store_endpoints(session, sbom_id, args.controllers)

        run = score_sbom(session, sbom_id)
        notifier = build_notifier() if args.notify else None
        if args.notify:
            sync_alerts(session, sbom_id, notifier=notifier, min_priority=args.min_priority)

        fail_rank = _PRIORITY_RANK[args.fail_on]
        high_rank = _PRIORITY_RANK["HIGH"]
        blocking = sum(n for p_, n in run.priorities.items() if _PRIORITY_RANK.get(p_, 0) >= fail_rank)
        notable = sum(n for p_, n in run.priorities.items() if _PRIORITY_RANK.get(p_, 0) >= high_rank)

        print(f"\nPriorités : {run.priorities}")
        print("Top risques :")
        for cve, score, prio in run.top[:10]:
            print(f"  {score:3}/100 [{prio}] {cve}")

        if blocking:
            print(f"\nDÉCISION : FAILURE — {blocking} faille(s) >= {args.fail_on} (politique violée).")
            return 1
        if notable:
            print(f"\nDÉCISION : WARNING — {notable} faille(s) HIGH+ à vérifier (build non bloqué).")
            return 0
        print("\nDÉCISION : SUCCESS — aucune règle de blocage déclenchée.")
        return 0
    finally:
        session.close()

if __name__ == "__main__":
    raise SystemExit(main())
