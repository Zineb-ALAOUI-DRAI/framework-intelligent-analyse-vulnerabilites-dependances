#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.alerts.email_templates import AlertRecord, render_digest
from app.modules.alerts.notifications import build_notifier

def _sample() -> list[AlertRecord]:
    return [
        AlertRecord("CRITICAL", "NEW", "CVE-2021-44228",
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", 96,
                    "INCOMPLETE", "PUBLIC_UNAUTHENTICATED", in_kev=True, epss=0.975, post_deployment=True),
        AlertRecord("CRITICAL", "NEW", "CVE-2022-42889",
                    "pkg:maven/org.apache.commons/commons-text@1.9", 92,
                    "REACHABLE", "PUBLIC_UNAUTHENTICATED", in_kev=True, epss=0.943),
        AlertRecord("CRITICAL", "RISE", "CVE-2022-22965",
                    "pkg:maven/org.springframework/spring-beans@5.3.18", 88,
                    "REACHABLE", "PUBLIC_UNAUTHENTICATED", in_kev=True, epss=0.961),
        AlertRecord("HIGH", "NEW", "CVE-2020-36518",
                    "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.12.3", 74,
                    "REACHABLE", "AUTHENTICATED", epss=0.12),
        AlertRecord("HIGH", "NEW", "CVE-2021-23463",
                    "pkg:maven/com.h2database/h2@1.4.200", 68,
                    "NOT_REACHED", "INTERNAL", epss=0.03),
        AlertRecord("MEDIUM", "NEW", "CVE-2022-45688",
                    "pkg:maven/org.json/json@20211205", 48,
                    "NOT_REACHED", "INTERNAL", epss=0.02),
        AlertRecord("LOW", "NEW", "CVE-2023-3635",
                    "pkg:maven/com.squareup.okio/okio@3.0.0", 28,
                    "NOT_REACHED", "INTERNAL"),
    ]

def main() -> int:
    ap = argparse.ArgumentParser(description="Test d'envoi d'une notification")
    ap.add_argument("--simple", action="store_true",
                    help="Envoyer un message texte minimal au lieu du mail HTML d'exemple")
    args = ap.parse_args()

    channel = os.getenv("NOTIFY_CHANNEL", "console")
    print(f"Canal configuré : {channel}")
    if channel == "email":
        print(f"  SMTP {os.getenv('SMTP_HOST')}:{os.getenv('SMTP_PORT')} "
              f"→ {os.getenv('ALERT_TO')}")
    elif channel == "slack":
        print(f"  Webhook : {'défini' if os.getenv('SLACK_WEBHOOK_URL') else 'MANQUANT'}")

    notifier = build_notifier()
    try:
        if args.simple:
            notifier.notify(
                "[TEST] SBOM Guard — notification de test",
                "Si tu reçois ce message, le canal d'alerte est correctement configuré.\n"
                "Les vraies alertes arriveront sur ce même canal.",
            )
        else:
            subject, text, html = render_digest("vulnshop (TEST)", _sample(),
                                                datetime.now(timezone.utc))
            notifier.notify(f"[TEST] {subject}", text, html=html)
            print(f"  Sujet : [TEST] {subject}")
        print("Envoi effectué (vérifie ta boîte / ton canal, pense au dossier Spam).")
        return 0
    except Exception as exc:
        print(f"ÉCHEC d'envoi : {type(exc).__name__}: {exc}", file=sys.stderr)
        print("Vérifie les variables du .env (hôte SMTP, mot de passe d'application, port 587).",
              file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
