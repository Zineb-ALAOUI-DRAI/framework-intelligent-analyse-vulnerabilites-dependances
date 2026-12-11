#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import select

from app.db.base import SessionLocal, init_db
from app.db import models
from app.modules.reporting.pdf_report import export_pdf

def main() -> int:
    ap = argparse.ArgumentParser(description="Export d'un rapport PDF d'analyse des dependances")
    ap.add_argument("--sbom-id", help="ID d'une SBOM analysee (defaut : la plus recente)")
    ap.add_argument("--out", default="rapport_dependances.pdf", help="Fichier PDF de sortie")
    args = ap.parse_args()

    init_db()
    session = SessionLocal()
    try:
        sbom_id = args.sbom_id
        if not sbom_id:
            sbom = session.scalars(select(models.Sbom).order_by(models.Sbom.id.desc())).first()
            if sbom is None:
                print("Aucune SBOM en base : lance d'abord le pipeline.", file=sys.stderr)
                return 2
            sbom_id = sbom.id
        out = export_pdf(session, sbom_id, args.out)
        print(f"Rapport ecrit : {out}")
        return 0
    finally:
        session.close()

if __name__ == "__main__":
    raise SystemExit(main())
