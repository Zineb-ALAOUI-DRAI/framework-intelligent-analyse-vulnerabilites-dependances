from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .purl import safe_parse_purl
from .schemas import (
    ParsedComponent,
    ParsedDependency,
    ParsedSbom,
    SbomMetadata,
)

SUPPORTED_SPEC_VERSIONS = {"1.4", "1.5", "1.6"}

def _extract_licenses(raw: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for lic in raw.get("licenses", []) or []:
        if not isinstance(lic, dict):
            continue
        if "license" in lic and isinstance(lic["license"], dict):
            node = lic["license"]
            out.append(node.get("id") or node.get("name") or "unknown")
        elif "expression" in lic:
            out.append(str(lic["expression"]))
    return out

def _flatten_components(raw_components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    stack = list(raw_components or [])
    while stack:
        c = stack.pop()
        if not isinstance(c, dict):
            continue
        flat.append(c)
        nested = c.get("components")
        if isinstance(nested, list):
            stack.extend(nested)
    return flat

def _to_component(raw: dict[str, Any], warnings: list[str]) -> ParsedComponent:
    purl = raw.get("purl")
    parsed_purl = safe_parse_purl(purl)
    group = raw.get("group") or (parsed_purl.namespace if parsed_purl else None)
    coordinates = parsed_purl.coordinates if parsed_purl else None
    name = raw.get("name") or (parsed_purl.name if parsed_purl else None) or "<sans-nom>"
    return ParsedComponent(
        type=raw.get("type"),
        name=name,
        version=raw.get("version") or (parsed_purl.version if parsed_purl else None),
        group=group,
        purl=purl,
        bom_ref=raw.get("bom-ref") or raw.get("bomRef"),
        scope=raw.get("scope"),
        purl_coordinates=coordinates,
        licenses=_extract_licenses(raw),
    )

def parse_cyclonedx(source: str | Path | dict[str, Any]) -> ParsedSbom:
    if isinstance(source, (str, Path)):
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, dict):
        data = source
    else:
        raise ValueError("source doit être un chemin ou un dict JSON")

    warnings: list[str] = []

    bom_format = data.get("bomFormat")
    spec_version = str(data.get("specVersion", ""))
    if bom_format != "CycloneDX":
        raise ValueError(f"Format non géré : bomFormat={bom_format!r} (attendu 'CycloneDX')")
    if spec_version not in SUPPORTED_SPEC_VERSIONS:
        warnings.append(
            f"Version de spec {spec_version!r} non explicitement testée "
            f"(gérées : {sorted(SUPPORTED_SPEC_VERSIONS)}) — parsing tenté quand même."
        )

    md = data.get("metadata", {}) or {}
    target = md.get("component", {}) or {}

    tool = None
    tools = md.get("tools")
    if isinstance(tools, list) and tools:
        t = tools[0]
        tool = f"{t.get('vendor','')} {t.get('name','')} {t.get('version','')}".strip()
    elif isinstance(tools, dict):
        comps = tools.get("components") or []
        if comps:
            t = comps[0]
            tool = f"{t.get('group','')} {t.get('name','')} {t.get('version','')}".strip()

    metadata = SbomMetadata(
        bom_format=bom_format,
        spec_version=spec_version,
        serial_number=data.get("serialNumber"),
        target_group=target.get("group"),
        target_name=target.get("name"),
        target_version=target.get("version"),
        target_type=target.get("type"),
        tool=tool or None,
        generated_at=md.get("timestamp"),
    )

    raw_components = _flatten_components(data.get("components", []))
    components: list[ParsedComponent] = []
    seen_refs: dict[str, int] = {}
    for raw in raw_components:
        comp = _to_component(raw, warnings)
        components.append(comp)
        if comp.bom_ref:
            seen_refs[comp.bom_ref] = seen_refs.get(comp.bom_ref, 0) + 1

    dup_refs = [r for r, n in seen_refs.items() if n > 1]
    if dup_refs:
        warnings.append(f"{len(dup_refs)} bom-ref dupliqué(s) — corrélation ambiguë possible.")

    missing_purl = sum(1 for c in components if not c.purl)
    if missing_purl:
        warnings.append(
            f"{missing_purl}/{len(components)} composant(s) sans PURL — "
            f"corrélation CVE dégradée pour ceux-là."
        )

    dependencies: list[ParsedDependency] = []
    for dep in data.get("dependencies", []) or []:
        ref = dep.get("ref")
        if not ref:
            continue
        for child in dep.get("dependsOn", []) or []:
            dependencies.append(ParsedDependency(ref=ref, depends_on=child))

    if not dependencies:
        warnings.append(
            "Aucune relation `dependencies` dans la SBOM : le graphe de dépendances "
            "est absent. L'inventaire des composants reste exploitable, mais la "
            "Reachability (Phase 4) exigera une SBOM générée par le plugin CycloneDX "
            "officiel (goal makeAggregateBom)."
        )

    return ParsedSbom(
        metadata=metadata,
        components=components,
        dependencies=dependencies,
        warnings=warnings,
    )
