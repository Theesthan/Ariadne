"""Evidence records, digests and the exported trace shape.

These are the only pydantic models in the reachability layer, and they are the
contract the integrator and the API read. Three properties matter:

* every positive claim resolves to a file and a line a reviewer can open;
* every record is frozen, so a caller cannot edit evidence after the fact;
* the serialized form carries no timestamp, so identical inputs give identical
  bytes and a run digest means something.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .languages import SourceSpan

ANALYZER_VERSION = "ariadne-ast-reachability/1.1.0"

ReachabilityStatus = Literal["REACHABLE", "POTENTIALLY_REACHABLE", "NOT_OBSERVED", "UNKNOWN"]
EdgeType = Literal["calls", "symbol_affected_by"]
NodeType = Literal["entrypoint", "function", "method", "class", "module", "external_symbol"]
EvidenceCertainty = Literal["resolved", "ambiguous"]

#: The exported trace contract (PRD v2 A05). Asserted by the test suite so a field
#: cannot be added or renamed without someone deciding to change the contract.
TRACE_FIELDS: tuple[str, ...] = (
    "app_id",
    "cve_id",
    "package_occurrence_id",
    "status",
    "paths",
    "mapping_evidence",
    "coverage",
    "unresolved_reasons",
    "truncated",
    "evidence_id",
)

_FROZEN = ConfigDict(frozen=True, extra="forbid")


def content_digest(payload: Any) -> str:
    """SHA-256 over a canonical JSON rendering, so equal content digests equally."""
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class SourceLocation(BaseModel):
    model_config = _FROZEN

    path: str
    start_line: int = Field(ge=1)
    start_col: int = Field(ge=0)
    end_line: int = Field(ge=1)
    end_col: int = Field(ge=0)

    @classmethod
    def from_span(cls, span: SourceSpan) -> SourceLocation:
        return cls(
            path=span.path,
            start_line=max(span.start_line, 1),
            start_col=max(span.start_col, 0),
            end_line=max(span.end_line, span.start_line, 1),
            end_col=max(span.end_col, 0),
        )


class PathNode(BaseModel):
    model_config = _FROZEN

    node_id: str
    node_type: NodeType
    label: str
    location: SourceLocation | None = None


class PathEdge(BaseModel):
    model_config = _FROZEN

    from_node: str
    to_node: str
    edge_type: EdgeType
    certainty: EvidenceCertainty
    resolver_rule: str
    location: SourceLocation | None = None


class TracePath(BaseModel):
    """One call chain from an entrypoint to a vulnerable symbol."""

    model_config = _FROZEN

    path_id: str
    entrypoint: str
    sink_symbol: str
    certainty: EvidenceCertainty
    nodes: tuple[PathNode, ...]
    edges: tuple[PathEdge, ...]
    digest: str

    @classmethod
    def build(
        cls,
        *,
        entrypoint: str,
        sink_symbol: str,
        certainty: EvidenceCertainty,
        nodes: tuple[PathNode, ...] | list[PathNode],
        edges: tuple[PathEdge, ...] | list[PathEdge],
    ) -> TracePath:
        node_tuple, edge_tuple = tuple(nodes), tuple(edges)
        digest = content_digest(
            {
                "entrypoint": entrypoint,
                "sink_symbol": sink_symbol,
                "certainty": certainty,
                "nodes": [n.model_dump(mode="json") for n in node_tuple],
                "edges": [e.model_dump(mode="json") for e in edge_tuple],
            }
        )
        return cls(
            path_id=f"pt_{digest[:16]}",
            entrypoint=entrypoint,
            sink_symbol=sink_symbol,
            certainty=certainty,
            nodes=node_tuple,
            edges=edge_tuple,
            digest=digest,
        )


class MappingEvidence(BaseModel):
    """Why this symbol is believed to belong to this advisory at this version."""

    model_config = _FROZEN

    advisory_id: str
    symbol_fqn: str
    package_purl_base: str
    affected_version_range: str
    observed_version: str
    #: True in range, False out of range, None when the version could not be parsed.
    version_in_range: bool | None
    source_url: str
    source_revision: str
    evidence_type: str
    review_status: str
    catalog_version: str
    synthetic: bool


class Coverage(BaseModel):
    """What the analysis actually saw, so a negative result can be weighed."""

    model_config = _FROZEN

    total_files: int = Field(ge=0)
    parsed_files: int = Field(ge=0)
    skipped_files: int = Field(ge=0)
    total_edges: int = Field(ge=0)
    resolved_edges: int = Field(ge=0)
    unresolved_edges: int = Field(ge=0)
    entrypoints: int = Field(ge=0)
    parse_errors: int = Field(ge=0)
    dynamic_frontier_nodes: int = Field(ge=0)

    @property
    def file_coverage(self) -> float:
        return self.parsed_files / self.total_files if self.total_files else 0.0

    @property
    def edge_resolution(self) -> float:
        return self.resolved_edges / self.total_edges if self.total_edges else 0.0


class DiagnosticRecord(BaseModel):
    model_config = _FROZEN

    code: str
    path: str
    message: str
    location: SourceLocation | None = None


class BudgetRecord(BaseModel):
    """The limits this run was given, so a truncated result is reproducible."""

    model_config = _FROZEN

    max_files: int
    max_file_bytes: int
    max_total_bytes: int
    max_depth: int
    max_paths_per_finding: int
    max_visited_nodes: int
    wall_time_seconds: float


class ReachabilityTrace(BaseModel):
    """One (application, advisory, package occurrence) verdict with its evidence."""

    model_config = _FROZEN

    app_id: str
    cve_id: str
    package_occurrence_id: str | None
    status: ReachabilityStatus
    paths: tuple[TracePath, ...]
    mapping_evidence: tuple[MappingEvidence, ...]
    coverage: Coverage
    unresolved_reasons: tuple[str, ...]
    truncated: bool
    evidence_id: str

    @classmethod
    def build(
        cls,
        *,
        app_id: str,
        cve_id: str,
        package_occurrence_id: str | None,
        status: ReachabilityStatus,
        paths: tuple[TracePath, ...] | list[TracePath],
        mapping_evidence: tuple[MappingEvidence, ...] | list[MappingEvidence],
        coverage: Coverage,
        unresolved_reasons: tuple[str, ...] | list[str],
        truncated: bool,
    ) -> ReachabilityTrace:
        paths_tuple = tuple(paths)
        mapping_tuple = tuple(mapping_evidence)
        reasons = tuple(unresolved_reasons)
        evidence_id = "ev_" + content_digest(
            {
                "app_id": app_id,
                "cve_id": cve_id,
                "package_occurrence_id": package_occurrence_id,
                "status": status,
                "paths": [p.digest for p in paths_tuple],
                "mapping_evidence": [m.model_dump(mode="json") for m in mapping_tuple],
                "unresolved_reasons": list(reasons),
                "truncated": truncated,
            }
        )[:16]
        return cls(
            app_id=app_id,
            cve_id=cve_id,
            package_occurrence_id=package_occurrence_id,
            status=status,
            paths=paths_tuple,
            mapping_evidence=mapping_tuple,
            coverage=coverage,
            unresolved_reasons=reasons,
            truncated=truncated,
            evidence_id=evidence_id,
        )


class ReachabilityReport(BaseModel):
    """Everything one reachability run produced, ready to hand to the integrator."""

    model_config = _FROZEN

    analyzer_version: str = ANALYZER_VERSION
    app_id: str
    source_digest: str
    catalog_versions: tuple[str, ...]
    uses_synthetic_sinks: bool
    truncated: bool
    coverage: Coverage
    traces: tuple[ReachabilityTrace, ...]
    diagnostics: tuple[DiagnosticRecord, ...]
    budget: BudgetRecord

    def trace_for(self, cve_id: str, occurrence_id: str | None) -> ReachabilityTrace | None:
        for trace in self.traces:
            if trace.cve_id == cve_id and trace.package_occurrence_id == occurrence_id:
                return trace
        return None
