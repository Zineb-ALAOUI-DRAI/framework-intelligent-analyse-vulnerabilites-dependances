from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base

def _uuid() -> str:
    return uuid.uuid4().hex

def _now() -> datetime:
    return datetime.now(timezone.utc)

class Application(Base):
    __tablename__ = "applications"
    __table_args__ = (UniqueConstraint("group_name", "name", name="uq_app_group_name"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    group_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    repository_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    sboms: Mapped[list["Sbom"]] = relationship(back_populates="application", cascade="all, delete-orphan")

class Sbom(Base):
    __tablename__ = "sboms"
    __table_args__ = (
        UniqueConstraint("application_id", "file_hash", name="uq_sbom_app_hash"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    application_id: Mapped[str] = mapped_column(ForeignKey("applications.id"), nullable=False)
    bom_format: Mapped[str | None] = mapped_column(String(50), nullable=True)
    spec_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(200), nullable=True)
    file_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    file_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    tool: Mapped[str | None] = mapped_column(String(255), nullable=True)
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    dependency_edge_count: Mapped[int] = mapped_column(Integer, default=0)
    generated_at: Mapped[str | None] = mapped_column(String(50), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    application: Mapped["Application"] = relationship(back_populates="sboms")
    components: Mapped[list["Component"]] = relationship(back_populates="sbom", cascade="all, delete-orphan")
    dependencies: Mapped[list["Dependency"]] = relationship(back_populates="sbom", cascade="all, delete-orphan")

class Component(Base):
    __tablename__ = "components"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    group_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    purl: Mapped[str | None] = mapped_column(Text, nullable=True)
    purl_coordinates: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    bom_ref: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    scope: Mapped[str | None] = mapped_column(String(50), nullable=True)
    licenses: Mapped[str | None] = mapped_column(Text, nullable=True)

    app_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    sbom: Mapped["Sbom"] = relationship(back_populates="components")

class Dependency(Base):
    __tablename__ = "dependencies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    ref: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    depends_on: Mapped[str] = mapped_column(String(500), nullable=False)

    sbom: Mapped["Sbom"] = relationship(back_populates="dependencies")

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("component_id", "vuln_id", "source", name="uq_vuln_component_cve_source"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    component_id: Mapped[str] = mapped_column(ForeignKey("components.id"), nullable=False, index=True)
    vuln_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    aliases: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(30), nullable=False)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(200), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    sbom: Mapped["Sbom"] = relationship()
    component: Mapped["Component"] = relationship()

class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("sbom_id", "dedup_key", name="uq_alert_sbom_dedup"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    component_id: Mapped[str | None] = mapped_column(ForeignKey("components.id"), nullable=True)
    dedup_key: Mapped[str] = mapped_column(String(600), nullable=False, index=True)
    cve: Mapped[str] = mapped_column(String(100), nullable=False)
    component_purl: Mapped[str | None] = mapped_column(String(500), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    priority: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="NEW")
    times_seen: Mapped[int] = mapped_column(Integer, default=1)

    post_deployment: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=_now, onupdate=_now)
    last_notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    sbom: Mapped["Sbom"] = relationship()

class MonitoringRun(Base):
    __tablename__ = "monitoring_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=_now, index=True)
    sboms_scanned: Mapped[int] = mapped_column(Integer, default=0)
    new_alerts: Mapped[int] = mapped_column(Integer, default=0)
    reopened: Mapped[int] = mapped_column(Integer, default=0)
    resolved: Mapped[int] = mapped_column(Integer, default=0)
    notified: Mapped[int] = mapped_column(Integer, default=0)

class ReachabilityResult(Base):
    __tablename__ = "reachability_results"
    __table_args__ = (
        UniqueConstraint("sbom_id", "cve", "purl_coordinates", name="uq_reach_sbom_cve_purl"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    component_id: Mapped[str | None] = mapped_column(ForeignKey("components.id"), nullable=True)
    cve: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    purl_coordinates: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    sink_class: Mapped[str | None] = mapped_column(String(300), nullable=True)
    sink_method: Mapped[str | None] = mapped_column(String(100), nullable=True)
    entry_point: Mapped[str | None] = mapped_column(String(300), nullable=True)
    call_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool: Mapped[str] = mapped_column(String(50), default="javap-cha")
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    sbom: Mapped["Sbom"] = relationship()

class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("sbom_id", "http_method", "path", "handler_method", name="uq_endpoint"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    http_method: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    handler_class: Mapped[str] = mapped_column(String(300), nullable=False)
    handler_method: Mapped[str] = mapped_column(String(100), nullable=False)
    handler: Mapped[str] = mapped_column(String(400), nullable=False, index=True)
    access_control: Mapped[str] = mapped_column(String(30), nullable=False)
    admin_path: Mapped[bool] = mapped_column(Boolean, default=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    sbom: Mapped["Sbom"] = relationship()

class RiskScore(Base):
    __tablename__ = "risk_scores"
    __table_args__ = (
        UniqueConstraint("sbom_id", "component_id", "cve", name="uq_risk_sbom_comp_cve"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    sbom_id: Mapped[str] = mapped_column(ForeignKey("sboms.id"), nullable=False, index=True)
    component_id: Mapped[str | None] = mapped_column(ForeignKey("components.id"), nullable=True)
    cve: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    reachability_state: Mapped[str | None] = mapped_column(String(20), nullable=True)
    access_control: Mapped[str | None] = mapped_column(String(30), nullable=True)
    cvss_points: Mapped[int] = mapped_column(Integer, default=0)
    reachability_points: Mapped[int] = mapped_column(Integer, default=0)
    exposure_points: Mapped[int] = mapped_column(Integer, default=0)
    total_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    priority: Mapped[str] = mapped_column(String(20), nullable=False)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    in_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    modifiers: Mapped[str | None] = mapped_column(Text, nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    computed_at: Mapped[datetime] = mapped_column(DateTime, default=_now)

    sbom: Mapped["Sbom"] = relationship()
    component: Mapped["Component"] = relationship()
