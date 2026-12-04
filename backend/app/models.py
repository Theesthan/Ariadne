"""Typed domain model. Everything downstream speaks these types."""
from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["none", "low", "medium", "high", "critical"]
RiskStatus = Literal["clean", "vulnerable", "transitive_vuln", "license_conflict", "unmaintained"]
Criticality = Literal["low", "medium", "high", "critical"]
VexStatus = Literal["affected", "not_affected", "under_investigation"]


class Application(BaseModel):
    app_id: str
    name: str
    business_criticality: Criticality = "medium"
    owner: str = ""
    distribution: str = "proprietary"


class Dependency(BaseModel):
    app_id: str
    dep_id: str
    library_name: str
    version: str
    ecosystem: str
    purl: str
    license: str = "NOASSERTION"
    dependency_type: Literal["direct", "transitive"] = "direct"
    parent_id: str
    depth: int = 0
    last_updated: date | None = None


class CVE(BaseModel):
    cve_id: str
    library: str
    ecosystem: str = ""
    affected_versions: list[str] = Field(default_factory=list)
    cvss: float = 0.0
    severity: Severity = "medium"
    cwe: str = ""
    patch_available: bool = False
    fixed_version: str | None = None
    epss: float = 0.0
    kev: bool = False
    published: date | None = None
    description: str = ""


class LicenseRule(BaseModel):
    license: str
    category: str
    proprietary_conflict: bool
    risk_level: str
    note: str = ""


class Path(BaseModel):
    """One app -> ... -> dep chain. `nodes` are dep_ids after the app root."""

    app_id: str
    nodes: list[str]
    labels: list[str]  # human-readable "name@version" per node


class Finding(BaseModel):
    app_id: str
    dep_id: str
    library_name: str
    version: str
    purl: str
    dependency_type: str
    depth: int
    status: RiskStatus
    severity: Severity
    risk_score: float  # 0-100, graded (deterministic backbone owns this)
    priority: float  # 0-100, ranking signal (EPSS/KEV boosted) — not graded
    # vulnerability signals
    cve_id: str | None = None
    cvss: float | None = None
    epss: float | None = None
    kev: bool = False
    vex: VexStatus = "affected"
    patch_available: bool = False
    fixed_version: str | None = None
    cwe: str | None = None
    # license / maintenance
    license: str = ""
    license_category: str | None = None
    staleness_days: int | None = None
    paths: list[Path] = Field(default_factory=list)
    explanation: str = ""
    narrative: dict | None = None  # filled by the AI layer (P6), never graded
    # --- conservative VEX policy (PRD v2 A04). Advisory and auditable: none of these is graded. ---
    reachability: str = "UNKNOWN"  # internal vocabulary (policy.Reach), never a VEX status
    vex_conflict: bool = False
    vex_suppressed: bool = False  # de-prioritised to 0 because a trusted statement earned it
    vex_reasons: list[str] = Field(default_factory=list)  # machine-readable policy reason codes


class AppRisk(BaseModel):
    app_id: str
    name: str
    business_criticality: Criticality
    owner: str
    risk_score: float
    priority: float
    counts: dict[str, int]
    top_finding: str | None = None
