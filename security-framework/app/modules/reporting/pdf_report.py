from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from fpdf import FPDF

_PRIO_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_PRIO_FR = {"CRITICAL": "Critique", "HIGH": "Élevée", "MEDIUM": "Moyenne", "LOW": "Faible"}
_PRIO_RGB = {
    "CRITICAL": (139, 0, 0),
    "HIGH": (150, 75, 0),
    "MEDIUM": (120, 90, 0),
    "LOW": (90, 90, 90),
}
_INK = (26, 26, 26)
_GREY = (90, 90, 90)
_RULE = (190, 190, 190)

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

@dataclass
class Finding:
    cve: str
    component: str
    priority: str
    score: int
    cvss: float | None = None
    cvss_points: int | None = None
    reachability_points: int | None = None
    exposure_points: int | None = None
    reachability: str | None = None
    sink: str | None = None
    entry_point: str | None = None
    call_path: list[str] = field(default_factory=list)
    exposure_level: str | None = None
    access_control: str | None = None
    http_method: str | None = None
    path: str | None = None
    rationale: str | None = None
    modifiers: str | None = None
    in_kev: bool = False
    epss: float | None = None

@dataclass
class ReportModel:
    application: str
    generated_at: datetime
    spec_version: str | None
    total_components: int
    vulnerable_components: int
    findings: list[Finding]

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in _PRIO_ORDER}
        for f in self.findings:
            if f.priority in c:
                c[f.priority] += 1
        return c

def _san(s) -> str:
    if s is None:
        return ""
    s = str(s)
    for a, b in {"→": " puis ", "←": " ", "≥": "au moins ", "≤": "au plus ",
                 "•": " ", "…": "...", " ": " ", " ": " ",
                 "’": "'", "‘": "'", "“": '"', "”": '"',
                 "œ": "oe", "Œ": "OE", "–": " ", "—": " "}.items():
        s = s.replace(a, b)
    return s.encode("latin-1", "replace").decode("latin-1")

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

def _tail(fqcn: str, n: int = 2) -> str:
    parts = (fqcn or "").split(".")
    return ".".join(parts[-n:]) if len(parts) > n else (fqcn or "")

def _num(v) -> str:
    return str(v).replace(".", ",")

def narrative(f: Finding) -> str:
    comp = _fmt_comp(f.component)
    st = f.reachability or "UNKNOWN"
    sink = _tail(f.sink) if f.sink else "la méthode vulnérable"
    out = [f"La dépendance {comp} est concernée par la vulnérabilité {f.cve}."]

    if st == "REACHABLE":
        app_prefix = ".".join((f.entry_point or "").split(".")[:2])
        libs = []
        for node in (f.call_path or [])[1:-1]:
            owner = node[:node.rfind(".")] if "." in node else node
            if app_prefix and not owner.startswith(app_prefix) and owner not in libs:
                libs.append(owner)
        if libs:
            chaine = ", puis ".join(_tail(l, 1) for l in libs)
            out.append(
                f"L'analyse du graphe d'appels montre que le code de l'application atteint réellement "
                f"{sink}, non pas directement mais en passant par {chaine} avant d'arriver au code "
                f"fautif. La présence de cette dépendance n'est donc pas un risque théorique : la "
                f"fonction vulnérable est bel et bien exécutée.")
        else:
            out.append(
                f"L'analyse du graphe d'appels montre que le code de l'application appelle directement "
                f"{sink} depuis l'un de ses points d'entrée. La fonction vulnérable est donc réellement "
                f"exécutée ; ce n'est pas une dépendance présente mais inerte.")
    elif st == "NOT_REACHED":
        out.append(
            f"La dépendance est bien présente, mais aucun chemin d'appel, direct ou indirect, ne relie "
            f"le code de l'application à {sink}. La fonction fautive n'est donc jamais exécutée en "
            f"l'état. Le risque réel est nettement plus faible que ce que la simple présence de la "
            f"dépendance laisse croire. Cela ne vaut pas preuve d'innocuité, car l'analyse statique ne "
            f"capture pas les appels par réflexion ni les mécanismes dynamiques.")
    elif st == "INCOMPLETE":
        out.append(
            f"Le point vulnérable de cette dépendance se déclenche de manière dynamique, par réflexion "
            f"ou par résolution différée, ce qu'une analyse statique ne peut pas tracer avec certitude. "
            f"Par prudence, il est considéré comme potentiellement atteignable plutôt que d'être écarté "
            f"à tort.")
    else:
        out.append(
            f"La dépendance est utilisée par l'application, mais la méthode précise porteuse de la faille "
            f"n'est pas encore répertoriée par l'outil. L'atteignabilité reste indéterminée et le "
            f"composant est traité avec une prudence médiane.")

    ac = f.access_control
    if f.path and f.path.startswith("/"):
        where = f"{f.http_method or ''} {f.path}".strip()
        if (ac or "").startswith("PUBLIC"):
            out.append(
                f"Du côté de l'exposition, le chemin qui mène à ce code passe par un point d'entrée "
                f"public, pour lequel aucun contrôle d'accès n'a été détecté, à l'adresse {where}. Un "
                f"attaquant peut donc l'atteindre sans disposer d'un compte. C'est le facteur qui pèse "
                f"le plus lourd dans la priorisation.")
        else:
            out.append(
                f"Du côté de l'exposition, l'accès passe par un point d'entrée protégé ({where}), "
                f"de niveau {_EXPO_FR.get(ac, '').lower()}. L'exploitation reste possible mais suppose "
                f"un accès valide, ce qui réduit la surface d'attaque.")
    elif st != "NOT_REACHED":
        out.append(
            "Du côté de l'exposition, aucun point d'entrée web ne mène à ce composant : la surface "
            "d'attaque se limite à un usage interne de l'application.")

    tail = (" La priorité reste modérée tant que le code vulnérable n'est pas atteint, mais la dette "
            "subsiste tant que la dépendance vulnérable reste présente." if st == "NOT_REACHED" else "")
    out.append(
        f"Au total, le risque est évalué à {f.score} sur 100, soit une priorité "
        f"{_PRIO_FR.get(f.priority, f.priority).lower()}.{tail} La correction recommandée est de mettre "
        f"à jour cette dépendance vers une version corrigée, ou à défaut de neutraliser l'appel qui mène "
        f"au code vulnérable.")
    return "\n\n".join(out)

def _score_sentence(f: Finding) -> str:
    parts = []
    if f.cvss is not None:
        parts.append(f"la gravité, avec un score CVSS de {_num(f.cvss)} sur 10, vaut "
                     f"{f.cvss_points if f.cvss_points is not None else 15} points sur 40")
    else:
        parts.append(f"la gravité vaut {f.cvss_points if f.cvss_points is not None else 15} points sur 40")
    parts.append(f"l'atteignabilité, {(_REACH_FR.get(f.reachability, 'indéterminée')).lower()}, vaut "
                 f"{f.reachability_points if f.reachability_points is not None else 15} points sur 30")
    parts.append(f"l'exposition, {(_EXPO_FR.get(f.access_control, 'indéterminée')).lower()}, vaut "
                 f"{f.exposure_points if f.exposure_points is not None else 15} points sur 30")
    s = "Le score se compose de trois parts : " + " ; ".join(parts) + f". Le total atteint {f.score} sur 100."
    mods = []
    if f.in_kev:
        mods.append("la vulnérabilité figure au catalogue CISA des failles activement exploitées, "
                    "ce qui relève sa priorité")
    if f.epss is not None and f.epss >= 0.5:
        mods.append(f"sa probabilité d'exploitation estimée est élevée, de l'ordre de "
                    f"{round(f.epss * 100)} pour cent")
    if mods:
        s += " À cela s'ajoute que " + ", et ".join(mods) + "."
    return s

_METHODO_REACH = [
    ("Comment l'atteignabilité est déterminée",
     "Le framework ne se contente pas de constater qu'une dépendance vulnérable est présente : il "
     "cherche à savoir si le code fautif est réellement appelé. Pour cela, il reconstruit le graphe "
     "d'appels de l'application à partir du bytecode compilé, en partant des points d'entrée que sont "
     "les méthodes des contrôleurs. Un référentiel associe à chaque vulnérabilité la classe et les "
     "méthodes précises qui portent la faille. L'analyse suit ensuite les appels de méthode en méthode, "
     "y compris à l'intérieur des librairies, jusqu'à atteindre ou non l'une de ces méthodes."),
    ("Atteignable",
     "Un chemin d'appel relie un point d'entrée de l'application à la méthode vulnérable, soit "
     "directement, soit en traversant une ou plusieurs librairies intermédiaires. Le chemin complet est "
     "conservé comme preuve. C'est le cas qui pèse le plus lourd dans la priorisation."),
    ("Non atteinte",
     "La dépendance est présente mais aucun chemin d'appel identifié ne mène à la méthode vulnérable. "
     "Le code fautif n'est donc pas exécuté en l'état. Ce constat n'est pas une preuve d'innocuité, car "
     "l'analyse statique ne couvre pas les appels par réflexion ni les mécanismes dynamiques ; le risque "
     "est réduit, pas annulé."),
    ("Partielle",
     "La méthode vulnérable se déclenche de façon dynamique, par exemple par réflexion ou par résolution "
     "différée, ce qu'une analyse statique ne peut pas tracer avec certitude. Par prudence, la faille est "
     "alors considérée comme potentiellement atteignable. Ce cas survient aussi lorsque l'exploration a "
     "été volontairement bornée pour en limiter le coût."),
    ("Indéterminée",
     "Le composant est utilisé mais la méthode précise porteuse de la faille n'est pas encore "
     "répertoriée par l'outil. L'atteignabilité reste indéterminée et le composant est traité avec une "
     "prudence médiane."),
]

_METHODO_EXPO = [
    ("Comment l'exposition est déterminée",
     "L'exposition répond à une autre question : le chemin qui mène au code vulnérable est-il accessible "
     "à un attaquant ? Le framework recense d'abord les points d'entrée web de l'application à partir des "
     "annotations de routage Spring, en combinant le préfixe défini au niveau de la classe avec le chemin "
     "de chaque méthode. Il détermine ensuite le niveau de contrôle d'accès de chaque point d'entrée, "
     "puis croise ce niveau avec l'atteignabilité."),
    ("Publique, sans authentification",
     "Deux situations conduisent à ce niveau. Soit une règle de sécurité Spring autorise explicitement "
     "l'accès libre au chemin concerné. Soit, à l'inverse, aucun contrôle d'accès n'a été trouvé, ni "
     "dans la configuration de sécurité ni dans le code du contrôleur. Un chemin d'administration laissé "
     "sans contrôle est signalé comme une anomalie. C'est le niveau d'exposition le plus élevé."),
    ("Authentifiée",
     "Une règle de sécurité Spring exige que le chemin ne soit accessible qu'à un utilisateur connecté, "
     "sans condition de rôle particulier."),
    ("Restreinte par rôle",
     "Une règle de sécurité Spring réserve l'accès aux utilisateurs disposant d'un rôle ou d'une autorité "
     "donnée. La surface d'attaque est plus étroite qu'une simple authentification."),
    ("Protégée par session",
     "Aucune règle de framework ne couvre le chemin, mais le code du contrôleur contient un contrôle "
     "d'accès écrit à la main, par exemple la lecture d'une session, la vérification d'un attribut "
     "d'utilisateur ou de rôle, ou une annotation de sécurité sur la méthode. Comme ce contrôle n'est pas "
     "appliqué de façon uniforme, il est signalé comme étant à vérifier au cas par cas."),
    ("Interne",
     "Le code vulnérable est atteint, mais aucun point d'entrée web ne mène à lui ; il n'est sollicité "
     "que par des chemins internes, comme des tâches planifiées ou des services appelés en interne. Il "
     "échappe donc à la couche web et n'est pas directement joignable par un attaquant externe. C'est le "
     "niveau d'exposition le plus faible parmi les cas atteints."),
    ("Indéterminée",
     "Aucun point d'entrée n'a pu être associé, ou le contexte d'accès n'a pas pu être établi. Le "
     "composant est alors traité avec une prudence médiane."),
]

_REACH_METH_IDX = {"REACHABLE": 1, "NOT_REACHED": 2, "INCOMPLETE": 3, "UNKNOWN": 4}
_EXPO_METH_IDX = {"PUBLIC_UNAUTHENTICATED": 1, "AUTHENTICATED": 2, "ROLE_RESTRICTED": 3,
                  "SESSION_GUARDED": 4, "INTERNAL": 5, "UNKNOWN": 6}

class _PDF(FPDF):
    def footer(self):
        self.set_y(-14)
        self.set_font("Times", "I", 8)
        self.set_text_color(*_GREY)
        self.cell(0, 6, _san("Analyse des dépendances. Document confidentiel."), align="L")
        self.cell(0, 6, _san(f"Page {self.page_no()} sur ") + "{nb}", align="R")

def _rule(pdf: _PDF, rgb=_RULE, width=0.2, span=174):
    pdf.set_draw_color(*rgb)
    pdf.set_line_width(width)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + span, pdf.get_y())

def _h1(pdf: _PDF, text: str):
    if pdf.get_y() > 250:
        pdf.add_page()
    pdf.ln(2)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Times", "B", 16)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(pdf.epw, 8, _san(text), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    _rule(pdf, _RULE, 0.3)
    pdf.ln(3)

def _h2(pdf: _PDF, text: str):
    if pdf.get_y() > 255:
        pdf.add_page()
    pdf.ln(1)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Times", "B", 11.5)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(pdf.epw, 6, _san(text), new_x="LMARGIN", new_y="NEXT")

def _para(pdf: _PDF, text: str, size: float = 10.5):
    pdf.set_font("Times", "", size)
    pdf.set_text_color(40, 40, 40)
    for block in text.split("\n\n"):
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5.2, _san(block), align="J", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.8)

def _field(pdf: _PDF, label: str, value: str):
    if pdf.get_y() > 262:
        pdf.add_page()
    x0 = pdf.l_margin
    y0 = pdf.get_y()
    pdf.set_xy(x0, y0)
    pdf.set_font("Times", "I", 9.5)
    pdf.set_text_color(*_GREY)
    pdf.multi_cell(34, 5.2, _san(label), align="L", new_x="RIGHT", new_y="TOP")
    pdf.set_xy(x0 + 36, y0)
    pdf.set_font("Times", "", 10.5)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(138, 5.2, _san(value), align="L", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(x0)

def _finding_heading(pdf: _PDF, f: Finding):
    if pdf.get_y() > 248:
        pdf.add_page()
    pdf.ln(4)
    rgb = _PRIO_RGB.get(f.priority, _GREY)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Times", "B", 12.5)
    pdf.set_text_color(*_INK)
    pdf.cell(128, 6, _san(f"{f.cve}   {_fmt_comp(f.component)}"))
    pdf.set_font("Times", "B", 11)
    pdf.set_text_color(*rgb)
    kev = ", au catalogue CISA" if f.in_kev else ""
    pdf.cell(0, 6, _san(f"{_PRIO_FR.get(f.priority, f.priority)}, {f.score} sur 100{kev}"),
             align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    _rule(pdf, rgb, 0.4)
    pdf.ln(2.5)

def _finding_block(pdf: _PDF, f: Finding):
    _finding_heading(pdf, f)
    _para(pdf, narrative(f), size=10.5)
    pdf.ln(0.5)
    if f.sink:
        _field(pdf, "Méthode vulnérable", _tail(f.sink, 2))
    if f.call_path:
        _field(pdf, "Chemin d'appel", " puis ".join(_tail(n, 2) for n in f.call_path))
    _field(pdf, "Atteignabilité", _REACH_FR.get(f.reachability, f.reachability or "Indéterminée"))
    expo = _EXPO_FR.get(f.access_control, f.access_control or "Indéterminée")
    if f.path and f.path.startswith("/"):
        expo += f", à l'adresse {(f.http_method or '').strip()} {f.path}".rstrip()
    _field(pdf, "Exposition", expo)
    _field(pdf, "Calcul du score", _score_sentence(f))
    _field(pdf, "Correction", f"Mettre à jour {_fmt_comp(f.component)} vers une version corrigée.")
    pdf.ln(3)

def _cover(pdf: _PDF, title: str, subtitle: str, line3: str):
    pdf.ln(4)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Times", "B", 22)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(pdf.epw, 10, _san(title), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    pdf.set_font("Times", "I", 11)
    pdf.set_text_color(*_GREY)
    pdf.multi_cell(pdf.epw, 6, _san(subtitle), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)
    pdf.set_font("Times", "", 10.5)
    pdf.set_text_color(*_INK)
    pdf.multi_cell(pdf.epw, 5.5, _san(line3), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    _rule(pdf, _INK, 0.4)
    pdf.ln(4)

def render_finding_pdf(app_name: str, f: Finding, out_path: str) -> str:
    pdf = _PDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.alias_nb_pages()
    pdf.set_margins(18, 18, 18)
    pdf.add_page()
    gen = datetime.now(timezone.utc).strftime("%d/%m/%Y à %H:%M UTC")
    _cover(pdf, f"Fiche de risque {f.cve}",
           "Analyse fondée sur le SBOM, l'atteignabilité et l'exposition",
           f"Application analysée : {app_name}. Généré le {gen}.")
    _finding_block(pdf, f)
    _h1(pdf, "Comment lire ce verdict")
    _para(pdf,
          "Le score sur cent combine la gravité de la vulnérabilité, l'atteignabilité réelle du code "
          "vulnérable et l'exposition du point d'entrée, ajustés par la probabilité d'exploitation et "
          "par le catalogue des failles activement exploitées. Voici ce qui fonde précisément le verdict "
          "de cette vulnérabilité.")
    _h2(pdf, _METHODO_REACH[0][0]); _para(pdf, _METHODO_REACH[0][1])
    ridx = _REACH_METH_IDX.get(f.reachability or "")
    if ridx:
        _h2(pdf, _METHODO_REACH[ridx][0]); _para(pdf, _METHODO_REACH[ridx][1])
    _h2(pdf, _METHODO_EXPO[0][0]); _para(pdf, _METHODO_EXPO[0][1])
    eidx = _EXPO_METH_IDX.get(f.access_control or "")
    if eidx:
        _h2(pdf, _METHODO_EXPO[eidx][0]); _para(pdf, _METHODO_EXPO[eidx][1])
    pdf.output(out_path)
    return out_path

def render_pdf(model: ReportModel, out_path: str) -> str:
    pdf = _PDF(format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.alias_nb_pages()
    pdf.set_margins(18, 18, 18)
    pdf.add_page()
    gen = model.generated_at.strftime("%d/%m/%Y à %H:%M UTC")
    _cover(pdf, "Rapport d'analyse des dépendances",
           "Analyse fondée sur le SBOM, l'atteignabilité et l'exposition",
           f"Application analysée : {model.application}. Généré le {gen}.")

    _h1(pdf, "Résumé exécutif")
    c = model.counts()
    total_v = len(model.findings)
    _para(pdf,
          f"Cette analyse couvre {model.total_components} composants, dont {model.vulnerable_components} "
          f"porteurs d'au moins une vulnérabilité connue, pour un total de {total_v} vulnérabilités "
          f"évaluées. Chaque vulnérabilité est priorisée non pas sur sa seule gravité théorique, mais en "
          f"croisant trois dimensions : la gravité, l'atteignabilité réelle du code vulnérable et son "
          f"exposition à un attaquant.")
    _para(pdf,
          f"Elles se répartissent en {c['CRITICAL']} critiques, {c['HIGH']} élevées, {c['MEDIUM']} "
          f"moyennes et {c['LOW']} faibles. La priorité est critique à partir de quatre-vingts sur cent, "
          f"élevée à partir de soixante, moyenne à partir de trente-cinq. Le détail du calcul et des "
          f"critères figure dans la section Méthodologie ; le détail de chaque vulnérabilité suit en "
          f"dernière partie.")

    pdf.add_page()
    _h1(pdf, "Méthodologie")
    _para(pdf,
          "Le score sur cent combine trois parts : la gravité de la vulnérabilité jusqu'à quarante "
          "points, l'atteignabilité du code vulnérable jusqu'à trente, et l'exposition du point d'entrée "
          "jusqu'à trente. Deux ajustements interviennent ensuite : une probabilité d'exploitation élevée "
          "ajoute dix points, et une faille activement exploitée relève la priorité au moins au niveau "
          "élevé. L'idée directrice est qu'une faille grave mais jamais atteinte et non exposée est bien "
          "moins urgente qu'une faille moyenne réellement atteignable depuis un point d'entrée public.")
    for title, body in _METHODO_REACH:
        _h2(pdf, title); _para(pdf, body)
    pdf.ln(1)
    for title, body in _METHODO_EXPO:
        _h2(pdf, title); _para(pdf, body)

    pdf.add_page()
    _h1(pdf, "Détail des vulnérabilités")
    order = {p: i for i, p in enumerate(_PRIO_ORDER)}
    findings = sorted(model.findings, key=lambda f: (order.get(f.priority, 9), -f.score))
    if not findings:
        _para(pdf, "Aucune vulnérabilité évaluée pour cette analyse.")
    for f in findings:
        _finding_block(pdf, f)

    pdf.output(out_path)
    return out_path

def gather_report(session, sbom_id: str) -> ReportModel:
    from sqlalchemy import select
    from ...db import models
    from ..exposure.exposure_service import correlate_exposure

    sbom = session.get(models.Sbom, sbom_id)
    app_name = "Application"
    spec = getattr(sbom, "spec_version", None) if sbom else None
    if sbom is not None and getattr(sbom, "application_id", None):
        app = session.get(models.Application, sbom.application_id)
        if app is not None and app.name:
            app_name = app.name

    comps = session.scalars(
        select(models.Component).where(models.Component.sbom_id == sbom_id)
    ).all()
    comp_purl = {c.id: c.purl_coordinates for c in comps}

    reach = {r.cve: r for r in session.scalars(
        select(models.ReachabilityResult).where(models.ReachabilityResult.sbom_id == sbom_id)
    ).all()}

    expo: dict[str, object] = {}
    for fdg in correlate_exposure(session, sbom_id):
        if fdg.cve not in expo:
            expo[fdg.cve] = fdg

    scores = session.scalars(
        select(models.RiskScore).where(models.RiskScore.sbom_id == sbom_id)
    ).all()

    findings: list[Finding] = []
    vuln_components = set()
    for s in scores:
        r = reach.get(s.cve)
        e = expo.get(s.cve)
        cp = []
        if r is not None and r.call_path:
            cp = [x.strip() for x in r.call_path.split("->")]
        sink = None
        if r is not None:
            sink = (r.sink_class + "." + r.sink_method) if r.sink_class and r.sink_method else r.sink_class
        findings.append(Finding(
            cve=s.cve, component=comp_purl.get(s.component_id, "?"),
            priority=s.priority, score=s.total_score, cvss=s.cvss_score,
            cvss_points=s.cvss_points, reachability_points=s.reachability_points,
            exposure_points=s.exposure_points,
            reachability=s.reachability_state, sink=sink,
            entry_point=r.entry_point if r else None, call_path=cp,
            exposure_level=getattr(e, "exposure_level", None),
            access_control=s.access_control,
            http_method=getattr(e, "http_method", None), path=getattr(e, "path", None),
            rationale=s.rationale, modifiers=s.modifiers,
            in_kev=bool(s.in_kev), epss=s.epss,
        ))
        if s.component_id:
            vuln_components.add(s.component_id)

    return ReportModel(
        application=app_name, generated_at=datetime.now(timezone.utc), spec_version=spec,
        total_components=len(comps), vulnerable_components=len(vuln_components), findings=findings,
    )

def export_pdf(session, sbom_id: str, out_path: str) -> str:
    return render_pdf(gather_report(session, sbom_id), out_path)

def export_finding_pdf(session, sbom_id: str, cve: str, out_path: str) -> str:
    model = gather_report(session, sbom_id)
    matches = [f for f in model.findings if f.cve == cve]
    if not matches:
        raise ValueError(f"Vulnérabilité {cve} introuvable pour cette SBOM")
    f = max(matches, key=lambda x: x.score)
    return render_finding_pdf(model.application, f, out_path)
