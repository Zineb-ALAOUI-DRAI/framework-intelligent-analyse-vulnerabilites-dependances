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
from app.modules.scanners.normalizer import collect_scanner_findings
from app.modules.vulnerability.vulnerability_service import (
    ingest_scanner_findings,
    scan_with_osv,
)

def _print_result(title: str, r) -> None:
    print(f"\n── {title} ──")
    print(f"  observations corrélées : {r.matched}" + (f" | non corrélées : {r.unmatched}" if r.unmatched else ""))
    print(f"  nouvelles : {r.persisted} | mises à jour : {r.updated}"
          + (f" | composants injoignables (réseau) : {r.failed}" if r.failed else ""))
    if r.source_counts:
        print(f"  par source   : {r.source_counts}")
    if r.severity_counts:
        print(f"  par sévérité : {r.severity_counts}")

def main() -> int:
    ap = argparse.ArgumentParser(description="Détection/enrichissement des vulnérabilités")
    ap.add_argument("--sbom-id", help="ID d'une SBOM déjà importée")
    ap.add_argument("--bom", help="Chemin d'une SBOM à importer d'abord")
    ap.add_argument("--osv", action="store_true", help="Enrichir via OSV (réseau)")
    ap.add_argument("--trivy", help="Rapport JSON Trivy")
    ap.add_argument("--dependency-check", help="Rapport JSON Dependency-Check")
    args = ap.parse_args()

    init_db()
    session = SessionLocal()
    try:
        sbom_id = args.sbom_id
        if args.bom:
            path = Path(args.bom)
            parsed = parse_cyclonedx(path)
            res = ingest_parsed_sbom(session, parsed, file_bytes=path.read_bytes(), file_name=path.name)
            sbom_id = res.sbom_id
            print(f"SBOM importée : {sbom_id} ({res.component_count} composants, "
                  f"graphe {'présent' if parsed.has_dependency_graph else 'absent'})")
        if not sbom_id:
            print("Fournir --sbom-id ou --bom", file=sys.stderr)
            return 2

        if args.osv:
            _print_result("OSV", scan_with_osv(session, sbom_id))

        if args.trivy or args.dependency_check:
            findings = collect_scanner_findings(args.trivy, args.dependency_check)
            _print_result("Scanners (Trivy / Dependency-Check)", ingest_scanner_findings(session, sbom_id, findings))

        if not (args.osv or args.trivy or args.dependency_check):
            print("Rien à faire : ajoute --osv et/ou --trivy/--dependency-check.")
    finally:
        session.close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
