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
from app.modules.risk.risk_service import score_sbom

def main() -> int:
    ap = argparse.ArgumentParser(description="Moteur de priorisation du risque")
    ap.add_argument("--sbom-id")
    ap.add_argument("--bom", help="SBOM à (ré)importer pour retrouver l'ID")
    args = ap.parse_args()

    init_db()
    session = SessionLocal()
    try:
        sbom_id = args.sbom_id
        if args.bom:
            p = Path(args.bom)
            sbom_id = ingest_parsed_sbom(session, parse_cyclonedx(p),
                                         file_bytes=p.read_bytes(), file_name=p.name).sbom_id
        if not sbom_id:
            print("Fournir --sbom-id ou --bom", file=sys.stderr)
            return 2

        run = score_sbom(session, sbom_id)
        if run.scored == 0:
            print("Aucune vulnérabilité à scorer (lance d'abord les Phases 3-5).")
            return 0
        print(f"\nFailles scorées : {run.scored}  |  priorités : {run.priorities}\n")
        print("Classement du risque (score /100) :\n")
        for cve, score, priority in run.top:
            print(f"  {score:3}/100  [{priority:8}]  {cve}")
        return 0
    finally:
        session.close()

if __name__ == "__main__":
    raise SystemExit(main())
