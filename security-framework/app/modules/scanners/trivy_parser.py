from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..sbom.purl import safe_parse_purl
from ..vulnerability.schemas import (
    SOURCE_TRIVY,
    NormalizedVulnerability,
    normalize_severity,
    pick_cve_id,
)

def _coordinates_from_trivy(v: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    name = v.get("PkgName")
    version = v.get("InstalledVersion")
    ident = v.get("PkgIdentifier") or {}
    purl = ident.get("PURL")
    parsed = safe_parse_purl(purl)
    if parsed:
        return parsed.coordinates, name or parsed.name, version or parsed.version

    if name and ":" in name and version:
        group, _, artifact = name.partition(":")
        return f"pkg:maven/{group}/{artifact}@{version}", name, version
    return None, name, version

def _cvss_from_trivy(v: dict[str, Any]) -> tuple[float | None, str | None]:
    cvss = v.get("CVSS") or {}

    for src in ("nvd", "ghsa", "redhat"):
        node = cvss.get(src)
        if node and node.get("V3Score") is not None:
            return float(node["V3Score"]), node.get("V3Vector")
    for node in cvss.values():
        if isinstance(node, dict) and node.get("V3Score") is not None:
            return float(node["V3Score"]), node.get("V3Vector")
    return None, None

def parse_trivy(source: str | Path | dict[str, Any]) -> list[NormalizedVulnerability]:
    if isinstance(source, (str, Path)):
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, dict):
        data = source
    else:
        raise ValueError("source doit être un chemin ou un dict JSON")

    out: list[NormalizedVulnerability] = []
    for result in data.get("Results", []) or []:
        target = result.get("Target")
        for v in result.get("Vulnerabilities", []) or []:
            vid = v.get("VulnerabilityID")
            if not vid:
                continue
            coords, name, version = _coordinates_from_trivy(v)
            score, vector = _cvss_from_trivy(v)
            out.append(
                NormalizedVulnerability(
                    vuln_id=vid,
                    source=SOURCE_TRIVY,
                    component_purl_coordinates=coords,
                    component_name=name,
                    component_version=version,
                    severity=normalize_severity(v.get("Severity")),
                    cvss_score=score,
                    cvss_vector=vector,
                    fixed_version=v.get("FixedVersion"),
                    description=v.get("Title") or v.get("Description"),
                    references=list(v.get("References") or ([v["PrimaryURL"]] if v.get("PrimaryURL") else [])),
                    raw_ref=f"trivy:{target}",
                )
            )
    return out
