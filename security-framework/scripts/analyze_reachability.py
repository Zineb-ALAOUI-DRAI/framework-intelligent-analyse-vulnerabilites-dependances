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
from app.modules.reachability.reachability_service import analyze_sbom

def main() -> int:
    ap = argparse.ArgumentParser(description="Analyse d'atteignabilité (call graph)")
    ap.add_argument("--sbom-id", help="ID d'une SBOM importée")
    ap.add_argument("--bom", help="SBOM à importer d'abord")
    ap.add_argument("--classes", help="Dossier des classes compilées (ex. target/classes)")
    ap.add_argument("--jar", help="JAR packagé (ex. target/vulnshop-1.0.0.jar)")
    ap.add_argument("--package", default="com.vulnshop", help="Préfixe de package applicatif")
    args = ap.parse_args()

    if not args.classes and not args.jar:
        print("Fournir --classes ou --jar", file=sys.stderr)
        return 2

    init_db()
    session = SessionLocal()
    try:
        sbom_id = args.sbom_id
        if args.bom:
            p = Path(args.bom)
            parsed = parse_cyclonedx(p)
            sbom_id = ingest_parsed_sbom(session, parsed, file_bytes=p.read_bytes(), file_name=p.name).sbom_id
        if not sbom_id:
            print("Fournir --sbom-id ou --bom", file=sys.stderr)
            return 2

        run = analyze_sbom(session, sbom_id, classes_dir=args.classes, jar=args.jar, package_prefix=args.package)
        print(f"\nAtteignabilité — {run.state_counts}  (nouvelles {run.persisted}, maj {run.updated})\n")
        for r in sorted(run.results, key=lambda x: x.state):
            head = f"[{r.state}] {r.cve} -> {r.sink_class}.{r.sink_method or ''}"
            print(head)
            if r.call_path:
                print("    " + "  →  ".join(r.call_path))
        return 0
    finally:
        session.close()

if __name__ == "__main__":
    raise SystemExit(main())
