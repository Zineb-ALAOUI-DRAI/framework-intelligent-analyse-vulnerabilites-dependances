from __future__ import annotations

import os
from typing import Protocol

from ..vulnerability.http import post_json

class Notifier(Protocol):
    def notify(self, subject: str, body: str, html: str | None = None) -> None: ...

class ConsoleNotifier:
    def notify(self, subject: str, body: str, html: str | None = None) -> None:
        print(f"[NOTIFICATION] {subject}\n{body}\n")

class SlackNotifier:
    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url or os.getenv("SLACK_WEBHOOK_URL")

    def notify(self, subject: str, body: str, html: str | None = None) -> None:
        if not self.webhook_url:
            ConsoleNotifier().notify(subject, body)
            return
        post_json(self.webhook_url, {"text": f"*{subject}*\n{body}"})

class EmailNotifier:
    def __init__(self):
        self.host = os.getenv("SMTP_HOST")
        self.port = int(os.getenv("SMTP_PORT", "587"))
        self.user = os.getenv("SMTP_USER")
        self.password = os.getenv("SMTP_PASSWORD")
        self.sender = os.getenv("ALERT_FROM", self.user or "framework@localhost")
        self.to = os.getenv("ALERT_TO", "")

    def notify(self, subject: str, body: str, html: str | None = None) -> None:
        if not self.host or not self.to:
            ConsoleNotifier().notify(subject, body)
            return
        import smtplib
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = subject, self.sender, self.to
        msg.set_content(body)
        if html:
            msg.add_alternative(html, subtype="html")
        with smtplib.SMTP(self.host, self.port) as s:
            s.starttls()
            if self.user:
                s.login(self.user, self.password or "")
            s.send_message(msg)

def build_notifier() -> Notifier:
    channel = os.getenv("NOTIFY_CHANNEL", "console").lower()
    if channel == "slack":
        return SlackNotifier()
    if channel == "email":
        return EmailNotifier()
    return ConsoleNotifier()
