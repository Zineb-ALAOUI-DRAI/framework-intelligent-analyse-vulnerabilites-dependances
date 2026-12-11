from __future__ import annotations

from pathlib import Path

from ..vulnerability.schemas import NormalizedVulnerability
from .dependency_check_parser import parse_dependency_check
from .trivy_parser import parse_trivy

def collect_scanner_findings(
    trivy_report: str | Path | None = None,
    dependency_check_report: str | Path | None = None,
) -> list[NormalizedVulnerability]:
    findings: list[NormalizedVulnerability] = []
    if trivy_report:
        findings.extend(parse_trivy(trivy_report))
    if dependency_check_report:
        findings.extend(parse_dependency_check(dependency_check_report))
    return findings
