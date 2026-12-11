from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.scanners.dependency_check_parser import parse_dependency_check
from app.modules.scanners.trivy_parser import parse_trivy
from app.modules.vulnerability.schemas import SOURCE_DEPENDENCY_CHECK, SOURCE_TRIVY

TRIVY = {
    "Results": [
        {
            "Target": "vulnshop-1.0.0.jar",
            "Class": "lang-pkgs",
            "Type": "jar",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-44228",
                    "PkgName": "org.apache.logging.log4j:log4j-core",
                    "InstalledVersion": "2.14.1",
                    "FixedVersion": "2.15.0",
                    "Severity": "CRITICAL",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44228",
                    "CVSS": {"nvd": {"V3Score": 10.0, "V3Vector": "CVSS:3.1/AV:N/AC:L"}},
                    "PkgIdentifier": {"PURL": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
                }
            ],
        }
    ]
}

DC = {
    "dependencies": [
        {
            "fileName": "log4j-core-2.14.1.jar",
            "packages": [{"id": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}],
            "vulnerabilities": [
                {
                    "source": "NVD",
                    "name": "CVE-2021-44228",
                    "severity": "CRITICAL",
                    "cvssv3": {"baseScore": 10.0, "baseSeverity": "CRITICAL", "attackVector": "NETWORK"},
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}],
                }
            ],
        }
    ]
}

def test_trivy_parser():
    vulns = parse_trivy(TRIVY)
    assert len(vulns) == 1
    v = vulns[0]
    assert v.vuln_id == "CVE-2021-44228"
    assert v.source == SOURCE_TRIVY
    assert v.component_purl_coordinates == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert v.cvss_score == 10.0
    assert v.fixed_version == "2.15.0"
    assert v.severity == "CRITICAL"

def test_trivy_purl_reconstruction():
    sample = {"Results": [{"Target": "t", "Vulnerabilities": [{
        "VulnerabilityID": "CVE-X", "PkgName": "g:a", "InstalledVersion": "1.0", "Severity": "HIGH"}]}]}
    v = parse_trivy(sample)[0]
    assert v.component_purl_coordinates == "pkg:maven/g/a@1.0"

def test_dependency_check_parser():
    vulns = parse_dependency_check(DC)
    assert len(vulns) == 1
    v = vulns[0]
    assert v.vuln_id == "CVE-2021-44228"
    assert v.source == SOURCE_DEPENDENCY_CHECK
    assert v.component_purl_coordinates == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert v.cvss_score == 10.0
    assert v.references and "nvd.nist.gov" in v.references[0]
