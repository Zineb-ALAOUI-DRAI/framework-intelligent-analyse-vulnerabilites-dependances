from __future__ import annotations

from dataclasses import dataclass, field

REACHABLE = "REACHABLE"
NOT_REACHED = "NOT_REACHED"
UNKNOWN = "UNKNOWN"
INCOMPLETE = "INCOMPLETE"

@dataclass
class ReachabilityResult:
    cve: str
    purl_coordinates: str | None
    state: str
    sink_class: str | None = None
    sink_method: str | None = None
    entry_point: str | None = None
    call_path: list[str] = field(default_factory=list)
    tool: str = "javap-cha"
    note: str | None = None
