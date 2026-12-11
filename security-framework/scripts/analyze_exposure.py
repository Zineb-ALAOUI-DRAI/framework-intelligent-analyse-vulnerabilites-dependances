#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.db.base import SessionLocal, init_db
from app.modules.exposure.exposure_service import correlate_exposure, store_endpoints
from app.modules.sbom.cyclonedx_parser import parse_cyclonedx
from app.modules.sbom.sbom_service import ingest_parsed_sbom

def main() -> int:
    ap = argparse.ArgumentParser(description="Analyse d'exposition (endpoints Spring)")
    ap.add_argument("--sbom-id", help="ID d'une SBOM importée")
    ap.add_argument("--bom", help="SBOM à (ré)importer pour retrouver l'ID (dédup par hash)")
    ap.add_argument("--controllers", required=True, help="Dossier des contrôleurs (sources .java)")
    args = ap.parse_args()

    init_db()
    session = SessionLocal()
    try:
        sbom_id = args.sbom_id
        if args.bom:
            from pathlib import Path as _P
            p = _P(args.bom)
            sbom_id = ingest_parsed_sbom(
                session, parse_cyclonedx(p), file_bytes=p.read_bytes(), file_name=p.name
            ).sbom_id
        if not sbom_id:
            print("Fournir --sbom-id ou --bom", file=sys.stderr)
            return 2
        n = store_endpoints(session, sbom_id, args.controllers)
        print(f"Endpoints extraits/stockés : {n}")
        findings = correlate_exposure(session, sbom_id)
        if not findings:
            print("Aucun croisement exposition×atteignabilité (lance d'abord l'analyse de reachability).")
            return 0
        order = {"ÉLEVÉE": 0, "MOYENNE": 1, "INDÉTERMINÉE": 2, "FAIBLE": 3}
        print("\nExposition × atteignabilité (du plus exposé au moins exposé) :\n")
        for f in sorted(findings, key=lambda x: order.get(x.exposure_level, 9)):
            print(f"[{f.exposure_level:12}] {f.cve:16} {f.http_method:4} {f.path}")
            print(f"     reachability={f.reachability_state} | accès={f.access_control}")
            print(f"     → {f.rationale}")
        return 0
    finally:
        session.close()

if __name__ == "__main__":
    raise SystemExit(main())
