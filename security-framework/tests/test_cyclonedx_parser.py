from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.modules.sbom.cyclonedx_parser import parse_cyclonedx
from app.modules.sbom.purl import parse_purl

SAMPLE = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:test",
    "metadata": {
        "timestamp": "2026-12-04T00:00:00Z",
        "component": {"type": "application", "group": "com.vulnshop", "name": "vulnshop", "version": "1.0.0"},
        "tools": [{"vendor": "Test", "name": "gen", "version": "1.0"}],
    },
    "components": [
        {
            "type": "library",
            "group": "org.apache.logging.log4j",
            "name": "log4j-core",
            "version": "2.14.1",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "bom-ref": "ref-log4j",
            "scope": "required",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "library",
            "name": "sans-purl",
            "version": "9.9",
            "bom-ref": "ref-nopurl",
        },
    ],
    "dependencies": [
        {"ref": "ref-app", "dependsOn": ["ref-log4j"]},
        {"ref": "ref-log4j", "dependsOn": []},
    ],
}

def test_metadata_and_counts():
    s = parse_cyclonedx(SAMPLE)
    assert s.metadata.bom_format == "CycloneDX"
    assert s.metadata.spec_version == "1.5"
    assert s.metadata.target_name == "vulnshop"
    assert s.component_count == 2
    assert s.dependency_edge_count == 1

def test_purl_coordinates():
    s = parse_cyclonedx(SAMPLE)
    log4j = next(c for c in s.components if c.name == "log4j-core")
    assert log4j.purl_coordinates == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert log4j.group == "org.apache.logging.log4j"
    assert "Apache-2.0" in log4j.licenses

def test_missing_purl_warning():
    s = parse_cyclonedx(SAMPLE)
    assert s.components_without_purl == 1
    assert any("sans PURL" in w for w in s.warnings)

def test_has_dependency_graph():
    s = parse_cyclonedx(SAMPLE)
    assert s.has_dependency_graph is True

def test_parse_purl_fields():
    p = parse_purl("pkg:maven/org.springframework.boot/spring-boot-starter-web@2.7.5")
    assert p.type == "maven"
    assert p.namespace == "org.springframework.boot"
    assert p.name == "spring-boot-starter-web"
    assert p.version == "2.7.5"

def test_reject_non_cyclonedx():
    import pytest
    with pytest.raises(ValueError):
        parse_cyclonedx({"bomFormat": "SPDX", "specVersion": "2.3"})
