from __future__ import annotations

from dataclasses import dataclass, field

@dataclass
class ParsedComponent:
    type: str | None
    name: str
    version: str | None = None
    group: str | None = None
    purl: str | None = None
    bom_ref: str | None = None
    scope: str | None = None
    purl_coordinates: str | None = None
    licenses: list[str] = field(default_factory=list)

@dataclass
class ParsedDependency:
    ref: str
    depends_on: str

@dataclass
class SbomMetadata:
    bom_format: str
    spec_version: str
    serial_number: str | None = None
    target_group: str | None = None
    target_name: str | None = None
    target_version: str | None = None
    target_type: str | None = None
    tool: str | None = None
    generated_at: str | None = None

@dataclass
class ParsedSbom:
    metadata: SbomMetadata
    components: list[ParsedComponent] = field(default_factory=list)
    dependencies: list[ParsedDependency] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def component_count(self) -> int:
        return len(self.components)

    @property
    def dependency_edge_count(self) -> int:
        return len(self.dependencies)

    @property
    def has_dependency_graph(self) -> bool:
        return len(self.dependencies) > 0

    @property
    def scope_breakdown(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.components:
            key = c.scope or "unspecified"
            out[key] = out.get(key, 0) + 1
        return out

    @property
    def components_without_purl(self) -> int:
        return sum(1 for c in self.components if not c.purl)
