from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db import models
from .analyzer import analyze, analyze_jar_transitive
from .call_graph import (
    build_call_graph_from_classes,
    component_usage_from_jar,
)
from .schemas import ReachabilityResult

@dataclass
class ReachabilityRun:
    results: list[ReachabilityResult] = field(default_factory=list)
    persisted: int = 0
    updated: int = 0

    @property
    def state_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.results:
            out[r.state] = out.get(r.state, 0) + 1
        return out

def _present_coordinates(session: Session, sbom_id: str) -> set[str]:
    rows = session.scalars(
        select(models.Component.purl_coordinates).where(models.Component.sbom_id == sbom_id)
    ).all()
    return {c for c in rows if c}

def _component_id_for(session: Session, sbom_id: str, coordinates: str | None) -> str | None:
    if not coordinates:
        return None
    return session.scalar(
        select(models.Component.id).where(
            models.Component.sbom_id == sbom_id,
            models.Component.purl_coordinates == coordinates,
        )
    )

def _persist(session: Session, sbom_id: str, r: ReachabilityResult, run: ReachabilityRun) -> None:
    existing = session.scalar(
        select(models.ReachabilityResult).where(
            models.ReachabilityResult.sbom_id == sbom_id,
            models.ReachabilityResult.cve == r.cve,
            models.ReachabilityResult.purl_coordinates.is_(r.purl_coordinates),
        )
    )
    payload = dict(
        state=r.state, sink_class=r.sink_class, sink_method=r.sink_method,
        entry_point=r.entry_point, call_path=" -> ".join(r.call_path) if r.call_path else None,
        tool=r.tool, note=r.note,
    )
    if existing is None:
        session.add(models.ReachabilityResult(
            sbom_id=sbom_id, cve=r.cve, purl_coordinates=r.purl_coordinates,
            component_id=_component_id_for(session, sbom_id, r.purl_coordinates), **payload,
        ))
        run.persisted += 1
    else:
        for k, v in payload.items():
            setattr(existing, k, v)
        run.updated += 1

def _update_component_reachability(session: Session, sbom_id: str, jar: str, graph) -> None:
    usage = component_usage_from_jar(jar, graph.external_classes)
    comps = session.scalars(
        select(models.Component).where(models.Component.sbom_id == sbom_id)
    ).all()
    for c in comps:
        if not c.name or not c.version:
            continue
        basename = f"{c.name}-{c.version}.jar"
        if basename in usage:
            c.app_reachable = usage[basename]
    session.commit()

def analyze_sbom(
    session: Session, sbom_id: str, classes_dir: str | None = None, jar: str | None = None,
    package_prefix: str = "com.vulnshop",
) -> ReachabilityRun:
    if not classes_dir and not jar:
        raise ValueError("Fournir classes_dir ou jar")
    present = _present_coordinates(session, sbom_id)
    if jar:
        results, graph = analyze_jar_transitive(jar, present, package_prefix)
    else:
        graph = build_call_graph_from_classes(classes_dir, package_prefix)
        results = analyze(graph, present_coordinates=present)
    run = ReachabilityRun(results=results)
    for r in results:
        _persist(session, sbom_id, r, run)

    if jar:
        _update_component_reachability(session, sbom_id, jar, graph)
    session.commit()
    return run
