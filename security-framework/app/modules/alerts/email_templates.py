from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import datetime, timezone

@dataclass
class AlertRecord:
    priority: str
    kind: str
    cve: str
    purl: str
    score: int
    reachability: str | None = None
    exposure: str | None = None
    in_kev: bool = False
    epss: float | None = None
    post_deployment: bool = False

_PRIO_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_PRIO_FR = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne", "LOW": "Faible"}
_PRIO_COLOR = {"CRITICAL": "#8b0000", "HIGH": "#964b00", "MEDIUM": "#785a00", "LOW": "#5a5a5a"}
_KIND_FR = {"REOPENED": "Réouverture. ", "RISE": "Risque en hausse. ", "RESOLVED": "Résolue. "}
_REACH_FR = {
    "REACHABLE": "Atteignable",
    "NOT_REACHED": "Non atteinte",
    "INCOMPLETE": "Partielle",
    "UNKNOWN": "Indéterminée",
}
_EXPO_FR = {
    "PUBLIC_UNAUTHENTICATED": "Publique, sans authentification",
    "AUTHENTICATED": "Authentifiée",
    "ROLE_RESTRICTED": "Restreinte par rôle",
    "SESSION_GUARDED": "Protégée par session",
    "INTERNAL": "Interne",
    "UNKNOWN": "Indéterminée",
}

def _fmt_comp(purl: str) -> str:
    p = purl or ""
    for pref in ("pkg:maven/", "pkg:npm/", "pkg:pypi/", "pkg:"):
        if p.startswith(pref):
            p = p[len(pref):]
            break
    name, _, version = p.partition("@")
    group, _, short = name.rpartition("/")
    parts = [x for x in (group.replace("/", " "), short, version) if x]
    return " ".join(parts) if parts else (purl or "?")

def _counts(records: list[AlertRecord]) -> dict[str, int]:
    c = {k: 0 for k in _PRIO_ORDER}
    for r in records:
        if r.priority in c:
            c[r.priority] += 1
    return c

def _plural(n: int) -> str:
    return "s" if n > 1 else ""

def _repartition(c: dict[str, int]) -> str:
    return (f"{c['CRITICAL']} critique{_plural(c['CRITICAL'])}, {c['HIGH']} élevée{_plural(c['HIGH'])}, "
            f"{c['MEDIUM']} moyenne{_plural(c['MEDIUM'])} et {c['LOW']} faible{_plural(c['LOW'])}")

def render_text(app_name: str, records: list[AlertRecord], generated_at: datetime | None = None) -> str:
    gen = (generated_at or datetime.now(timezone.utc)).strftime("%d/%m/%Y à %H:%M UTC")
    c = _counts(records)
    n = len(records)
    lines = [
        "Rapport d'alertes de sécurité des dépendances",
        f"Généré le {gen}",
        "",
        f"{n} vulnérabilité{_plural(n)} à traiter sur cette analyse : {_repartition(c)}.",
        "",
    ]
    for prio in _PRIO_ORDER:
        grp = [r for r in records if r.priority == prio]
        if not grp:
            continue
        lines.append(f"{_PRIO_FR[prio]} ({len(grp)})")
        for r in grp:
            reach = _REACH_FR.get(r.reachability or "", "Indéterminée")
            expo = _EXPO_FR.get(r.exposure or "", "Indéterminée")
            extra = []
            if r.in_kev:
                extra.append("au catalogue CISA")
            if r.post_deployment:
                extra.append("apparue après le déploiement")
            suffix = (" (" + ", ".join(extra) + ")") if extra else ""
            kind = _KIND_FR.get(r.kind, "")
            lines.append(
                f"  {r.cve}, {r.score} sur 100 : {_fmt_comp(r.purl)}. {kind}"
                f"Atteignabilité : {reach}. Exposition : {expo}.{suffix}")
        lines.append("")
    lines.append("Les alertes déjà notifiées ne sont pas renvoyées ; ce message ne liste que les "
                 "changements de cette analyse. Le détail complet est disponible dans le tableau de bord.")
    return "\n".join(lines)

def _row_html(r: AlertRecord) -> str:
    comp = _fmt_comp(r.purl)
    reach = _REACH_FR.get(r.reachability or "", "Indéterminée")
    expo = _EXPO_FR.get(r.exposure or "", "Indéterminée")
    kev = " Cette faille figure au catalogue CISA des failles activement exploitées." if r.in_kev else ""
    pd = " Elle est apparue après le déploiement." if r.post_deployment else ""
    kind = _KIND_FR.get(r.kind, "")
    detail = f"{kind}Atteignabilité : {reach}. Exposition : {expo}.{kev}{pd}"
    return (
        '<tr><td style="padding:9px 0;border-bottom:1px solid #eeeeee;vertical-align:top;'
        'font-size:13px;line-height:1.5">'
        f'<div style="font-weight:bold;color:#1a1a1a">{html.escape(r.cve)}, {r.score} sur 100</div>'
        f'<div style="color:#333333">{html.escape(comp)}</div>'
        f'<div style="color:#666666;font-size:12px;margin-top:2px">{html.escape(detail)}</div>'
        '</td></tr>'
    )

def _group_html(prio: str, grp: list[AlertRecord]) -> str:
    color = _PRIO_COLOR[prio]
    rows = "".join(_row_html(r) for r in grp)
    return (
        '<tr><td style="padding:18px 30px 0">'
        f'<div style="font-size:14px;font-weight:bold;color:{color}">'
        f'{_PRIO_FR[prio]} &mdash; {len(grp)} vulnérabilité{_plural(len(grp))}</div>'
        f'<table width="100%" cellpadding="0" cellspacing="0" style="margin-top:4px">{rows}</table>'
        '</td></tr>'
    )

def render_html(app_name: str, records: list[AlertRecord], generated_at: datetime | None = None) -> str:
    gen = (generated_at or datetime.now(timezone.utc)).strftime("%d/%m/%Y à %H:%M UTC")
    c = _counts(records)
    n = len(records)
    groups = "".join(_group_html(p, [r for r in records if r.priority == p])
                     for p in _PRIO_ORDER if any(r.priority == p for r in records))
    if n > 1:
        summary = (f"{n} vulnérabilités nécessitent votre attention sur cette analyse. "
                   f"Elles se répartissent en {_repartition(c)}.")
    else:
        summary = "Une vulnérabilité nécessite votre attention sur cette analyse."
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#ffffff">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#ffffff"><tr><td align="center">
<table width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;
font-family:'Times New Roman',Georgia,serif;color:#1a1a1a">

  <tr><td style="padding:28px 30px 0">
    <div style="font-size:21px;font-weight:bold">Rapport d'alertes de sécurité des dépendances</div>
    <div style="font-size:12px;color:#777777;font-style:italic;margin-top:5px">Généré le {gen}</div>
    <div style="border-top:1px solid #cccccc;margin-top:14px"></div>
  </td></tr>

  <tr><td style="padding:16px 30px 0;font-size:14px;line-height:1.65;color:#1a1a1a">{summary}</td></tr>

  {groups}

  <tr><td style="padding:14px 30px 28px">
    <div style="border-top:1px solid #cccccc;margin-bottom:10px"></div>
    <div style="font-size:11px;color:#888888;font-style:italic;line-height:1.6">
      Le score sur cent croise la gravité de la vulnérabilité, l'atteignabilité réelle du code
      vulnérable et son exposition à un attaquant. Les alertes déjà notifiées ne sont pas renvoyées ;
      ce message ne liste que les changements de cette analyse. Le détail complet, les chemins d'appel
      et l'historique sont disponibles dans le tableau de bord.
    </div>
  </td></tr>

</table></td></tr></table></body></html>"""

def render_digest(app_name: str, records: list[AlertRecord], generated_at: datetime | None = None):
    c = _counts(records)
    n = len(records)
    subject = f"Alertes de sécurité des dépendances : {n} à traiter"
    if c["CRITICAL"]:
        subject += f", dont {c['CRITICAL']} critique{_plural(c['CRITICAL'])}"
    elif c["HIGH"]:
        subject += f", dont {c['HIGH']} élevée{_plural(c['HIGH'])}"
    return subject, render_text(app_name, records, generated_at), render_html(app_name, records, generated_at)
