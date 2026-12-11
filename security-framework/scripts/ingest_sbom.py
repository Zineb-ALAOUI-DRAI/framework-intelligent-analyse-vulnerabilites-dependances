#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.sbom.cyclonedx_parser import parse_cyclonedx
from app.modules.sbom.schemas import ParsedSbom

def print_summary(parsed: ParsedSbom) -> None:
    md = parsed.metadata
    print("=" * 68)
    print(f"  SBOM {md.bom_format} {md.spec_version}")
    print(f"  Cible    : {md.target_group or ''} {md.target_name or ''} {md.target_version or ''}".rstrip())
    print(f"  Outil    : {md.tool or '(non renseigné)'}")
    print(f"  Serial   : {md.serial_number or '(aucun)'}")
    print("-" * 68)
    print(f"  Composants          : {parsed.component_count}")
    print(f"  Arêtes de graphe    : {parsed.dependency_edge_count}"
          f"  {'(graphe présent)' if parsed.has_dependency_graph else '(GRAPHE ABSENT)'}")
    print(f"  Sans PURL           : {parsed.components_without_purl}")
    print(f"  Répartition scope   : {parsed.scope_breakdown}")
    print("-" * 68)
    print("  Aperçu (10 premiers composants) :")
    for c in parsed.components[:10]:
        print(f"    - {c.purl_coordinates or (c.group or '') + '/' + c.name} "
              f"[{c.type or '?'} / {c.scope or '?'}]")
    if parsed.warnings:
        print("-" * 68)
        print("  AVERTISSEMENTS :")
        for w in parsed.warnings:
            print(f"    ! {w}")
    print("=" * 68)

def main() -> int:
    ap = argparse.ArgumentParser(description="Importe/parse une SBOM CycloneDX")
    ap.add_argument("path", help="Chemin du fichier bom.json")
    ap.add_argument("--persist", action="store_true", help="Enregistre en base (DATABASE_URL ou SQLite)")
    ap.add_argument("--repo", default=None, help="URL du dépôt de l'application cible")
    args = ap.parse_args()

    path = Path(args.path)
    if not path.exists():
        print(f"Fichier introuvable : {path}", file=sys.stderr)
        return 2

    parsed = parse_cyclonedx(path)
    print_summary(parsed)

    if args.persist:
        from app.db.base import SessionLocal, init_db
        from app.modules.sbom.sbom_service import ingest_parsed_sbom

        init_db()
        session = SessionLocal()
        try:
            result = ingest_parsed_sbom(
                session, parsed,
                file_bytes=path.read_bytes(),
                file_name=path.name,
                repository_url=args.repo,
            )
            print(f"\n  Persistance : sbom_id={result.sbom_id} "
                  f"(créé={result.created}, composants={result.component_count}, "
                  f"arêtes={result.dependency_edge_count})")
        finally:
            session.close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
