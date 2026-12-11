from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..sbom.purl import safe_parse_purl
from ..vulnerability.schemas import (
    SOURCE_DEPENDENCY_CHECK,
    NormalizedVulnerability,
    normalize_severity,
)

def _coordinates_from_dc(dep: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    for pkg in dep.get("packages", []) or []:
        parsed = safe_parse_purl(pkg.get("id"))
        if parsed:
            return parsed.coordinates, parsed.name, parsed.version

    return None, dep.get("fileName"), None

def _cvss_from_dc(v: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    c3 = v.get("cvssv3")
    if isinstance(c3, dict) and c3.get("baseScore") is not None:
        return float(c3["baseScore"]), c3.get("attackVector"), c3.get("baseSeverity")
    c2 = v.get("cvssv2")
    if isinstance(c2, dict) and c2.get("score") is not None:
        return float(c2["score"]), c2.get("accessVector"), c2.get("severity")
    return None, None, None

def parse_dependency_check(source: str | Path | dict[str, Any]) -> list[NormalizedVulnerability]:
    if isinstance(source, (str, Path)):
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, dict):
        data = source
    else:
        raise ValueError("source doit être un chemin ou un dict JSON")

    out: list[NormalizedVulnerability] = []
    for dep in data.get("dependencies", []) or []:
        vulns = dep.get("vulnerabilities") or []
        if not vulns:
            continue
        coords, name, version = _coordinates_from_dc(dep)
        for v in vulns:
            vid = v.get("name")
            if not vid:
                continue
            score, vector, sev = _cvss_from_dc(v)
            refs = [r.get("url") for r in (v.get("references") or []) if r.get("url")]
            out.append(
                NormalizedVulnerability(
                    vuln_id=vid,
                    source=SOURCE_DEPENDENCY_CHECK,
                    component_purl_coordinates=coords,
                    component_name=name,
                    component_version=version,
                    severity=normalize_severity(v.get("severity") or sev),
                    cvss_score=score,
                    cvss_vector=vector,
                    fixed_version=None,
                    description=v.get("description"),
                    references=refs,
                    raw_ref=f"dependency-check:{dep.get('fileName')}",
                )
            )
    return out
