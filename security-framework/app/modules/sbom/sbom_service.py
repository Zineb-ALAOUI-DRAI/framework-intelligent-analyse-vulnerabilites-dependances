from __future__ import annotations

import hashlib
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from .schemas import ParsedSbom

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

@dataclass
class IngestResult:
    sbom_id: str
    application_id: str
    created: bool
    component_count: int
    dependency_edge_count: int
    warnings: list[str]

def ingest_parsed_sbom(
    session: Session,
    parsed: ParsedSbom,
    file_bytes: bytes,
    file_name: str | None = None,
    repository_url: str | None = None,
) -> IngestResult:
    md = parsed.metadata
    file_hash = sha256_bytes(file_bytes)

    app_name = md.target_name or (file_name or "application")
    app = session.scalar(
        select(models.Application).where(
            models.Application.group_name.is_(md.target_group),
            models.Application.name == app_name,
        )
    )
    if app is None:
        app = models.Application(
            group_name=md.target_group,
            name=app_name,
            version=md.target_version,
            repository_url=repository_url,
        )
        session.add(app)
        session.flush()

    existing = session.scalar(
        select(models.Sbom).where(
            models.Sbom.application_id == app.id,
            models.Sbom.file_hash == file_hash,
        )
    )
    if existing is not None:
        return IngestResult(
            sbom_id=existing.id,
            application_id=app.id,
            created=False,
            component_count=existing.component_count,
            dependency_edge_count=existing.dependency_edge_count,
            warnings=parsed.warnings + ["SBOM déjà importée (même hash) — aucun nouvel enregistrement."],
        )

    sbom = models.Sbom(
        application_id=app.id,
        bom_format=md.bom_format,
        spec_version=md.spec_version,
        serial_number=md.serial_number,
        file_name=file_name,
        file_hash=file_hash,
        tool=md.tool,
        component_count=parsed.component_count,
        dependency_edge_count=parsed.dependency_edge_count,
        generated_at=md.generated_at,
    )
    session.add(sbom)
    session.flush()

    for c in parsed.components:
        session.add(
            models.Component(
                sbom_id=sbom.id,
                type=c.type,
                group_name=c.group,
                name=c.name,
                version=c.version,
                purl=c.purl,
                purl_coordinates=c.purl_coordinates,
                bom_ref=c.bom_ref,
                scope=c.scope,
                licenses=";".join(c.licenses) if c.licenses else None,
            )
        )

    for d in parsed.dependencies:
        session.add(models.Dependency(sbom_id=sbom.id, ref=d.ref, depends_on=d.depends_on))

    session.commit()

    return IngestResult(
        sbom_id=sbom.id,
        application_id=app.id,
        created=True,
        component_count=parsed.component_count,
        dependency_edge_count=parsed.dependency_edge_count,
        warnings=parsed.warnings,
    )
