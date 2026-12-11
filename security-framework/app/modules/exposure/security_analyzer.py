from __future__ import annotations

import re

from .schemas import (
    PUBLIC_UNAUTHENTICATED,
    ROLE_RESTRICTED,
    SESSION_GUARDED,
    Endpoint,
)

_GUARD_RE = re.compile(
    r"getSession|HttpSession|getAttribute\(\s*\"(user|role|admin|auth)|"
    r"\brole\b|isAdmin|SecurityContext|@PreAuthorize|@Secured",
    re.IGNORECASE,
)

_SPRING_RULE_RE = re.compile(
    r'(?:requestMatchers|antMatchers)\s*\(\s*"([^"]+)"\s*\)\s*\.\s*'
    r'(permitAll|authenticated|hasRole|hasAnyRole|hasAuthority|denyAll)'
)

def detect_controller_guard(controller_text: str) -> bool:
    return bool(_GUARD_RE.search(controller_text))

def classify_access_control(ep: Endpoint, controller_guarded: bool) -> tuple[str, str | None]:
    if controller_guarded:
        return (
            SESSION_GUARDED,
            "Contrôle de session « maison » détecté dans le contrôleur "
            "(non appliqué par un framework : à vérifier endpoint par endpoint).",
        )
    note = None
    if ep.admin_path:
        note = ("Chemin /admin sans contrôle d'accès détecté : exposé alors qu'il "
                "semble réservé à l'administration.")
    return PUBLIC_UNAUTHENTICATED, note

def parse_spring_security(config_text: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in _SPRING_RULE_RE.finditer(config_text)]

def access_for_path(path: str, rules: list[tuple[str, str]]) -> str | None:
    for pattern, decision in rules:
        regex = "^" + re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$"
        if re.match(regex, path):
            if decision == "permitAll":
                return PUBLIC_UNAUTHENTICATED
            if decision in ("hasRole", "hasAnyRole", "hasAuthority"):
                return ROLE_RESTRICTED
            if decision == "authenticated":
                return "AUTHENTICATED"
    return None
