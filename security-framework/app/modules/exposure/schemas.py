from __future__ import annotations

from dataclasses import dataclass

PUBLIC_UNAUTHENTICATED = "PUBLIC_UNAUTHENTICATED"
SESSION_GUARDED = "SESSION_GUARDED"
ROLE_RESTRICTED = "ROLE_RESTRICTED"
UNKNOWN = "UNKNOWN"

EXPO_HIGH = "ÉLEVÉE"
EXPO_MEDIUM = "MOYENNE"
EXPO_LOW = "FAIBLE"
EXPO_UNKNOWN = "INDÉTERMINÉE"

@dataclass
class Endpoint:
    http_method: str
    path: str
    handler_class: str
    handler_method: str
    access_control: str = UNKNOWN
    admin_path: bool = False
    note: str | None = None

    @property
    def handler(self) -> str:
        return f"{self.handler_class}.{self.handler_method}"

@dataclass
class ExposureFinding:
    cve: str
    purl_coordinates: str | None
    reachability_state: str
    http_method: str
    path: str
    handler: str
    access_control: str
    exposure_level: str
    rationale: str
