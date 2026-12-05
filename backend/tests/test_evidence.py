"""A03/A05: the evidence records, their digests and the exported trace shape.

The export contract matters as much as the analysis: the integrator reads these
models, and the API hands them to a reviewer who has to be able to check every
claim against a file and a line.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.ast_reachability import analyze_reachability
from app.evidence import (
    TRACE_FIELDS,
    Coverage,
    MappingEvidence,
    PathEdge,
    PathNode,
    SourceLocation,
    TracePath,
    content_digest,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "sample_data" / "repos"


def run_family(family: str):
    spec = json.loads((FIXTURES / family / "fixture.json").read_text(encoding="utf-8"))
    source = FIXTURES / family / spec["source_root"]
    return analyze_reachability(
        str(source),
        spec["sbom_occurrences"],
        spec["advisories"],
        app_id=spec["app_id"],
        module_map=spec["module_map"],
    )


def location(line: int = 3) -> SourceLocation:
    return SourceLocation(
        path="app/api.py", start_line=line, start_col=4, end_line=line, end_col=20
    )


def sample_path(digest_line: int = 3) -> TracePath:
    nodes = [
        PathNode(
            node_id="app.api:handler",
            node_type="function",
            label="handler",
            location=location(digest_line),
        ),
        PathNode(
            node_id="yaml.full_load",
            node_type="external_symbol",
            label="yaml.full_load",
            location=None,
        ),
    ]
    edges = [
        PathEdge(
            from_node="app.api:handler",
            to_node="yaml.full_load",
            edge_type="calls",
            certainty="resolved",
            resolver_rule="import_binding",
            location=location(digest_line),
        )
    ]
    return TracePath.build(
        entrypoint="app.api:handler",
        sink_symbol="yaml.full_load",
        certainty="resolved",
        nodes=nodes,
        edges=edges,
    )


# --------------------------------------------------------------------------
# digests
# --------------------------------------------------------------------------

def test_content_digest_is_stable_for_equal_content():
    assert content_digest({"b": 1, "a": [2, 3]}) == content_digest({"a": [2, 3], "b": 1})


def test_content_digest_changes_with_content():
    assert content_digest({"a": 1}) != content_digest({"a": 2})


def test_path_digest_covers_source_locations():
    assert sample_path(3).digest != sample_path(9).digest


def test_path_digest_is_reproducible():
    assert sample_path().digest == sample_path().digest


def test_path_id_is_derived_from_the_digest():
    path = sample_path()
    assert path.path_id.startswith("pt_")
    assert path.digest.startswith(path.path_id.removeprefix("pt_"))


# --------------------------------------------------------------------------
# exported trace shape
# --------------------------------------------------------------------------

def test_trace_exposes_exactly_the_contract_fields():
    report = run_family("aliasing")
    exported = report.traces[0].model_dump(mode="json")
    assert set(exported) == set(TRACE_FIELDS)


def test_trace_field_contract_matches_the_prd():
    assert TRACE_FIELDS == (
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


def test_report_round_trips_through_json():
    from app.evidence import ReachabilityReport

    report = run_family("relative_imports")
    blob = report.model_dump_json()
    assert ReachabilityReport.model_validate_json(blob).model_dump_json() == blob


def test_every_positive_trace_resolves_to_a_file_and_line():
    report = run_family("multi_entrypoint")
    positives = [t for t in report.traces if t.status == "REACHABLE"]
    assert positives
    for trace in positives:
        for path in trace.paths:
            assert path.nodes[0].location is not None
            assert path.nodes[0].location.path.endswith(".py")
            assert path.nodes[0].location.start_line > 0
            for edge in path.edges:
                assert edge.location is not None
                assert edge.location.start_line > 0


def test_evidence_ids_are_unique_and_prefixed():
    report = run_family("two_versions")
    ids = [t.evidence_id for t in report.traces]
    assert len(ids) == len(set(ids))
    assert all(i.startswith("ev_") for i in ids)


def test_mapping_evidence_carries_catalog_provenance():
    report = run_family("aliasing")
    evidence = report.traces[0].mapping_evidence[0]
    assert isinstance(evidence, MappingEvidence)
    assert evidence.advisory_id == "CVE-2020-1747"
    assert evidence.symbol_fqn == "yaml.full_load"
    assert evidence.package_purl_base == "pkg:pypi/pyyaml"
    assert evidence.source_url.startswith("https://")
    assert evidence.evidence_type == "advisory_affected_symbol"
    assert evidence.catalog_version == "2026.12.04"


def test_report_declares_analyzer_and_catalog_versions():
    """The report must declare the catalog it used, not a date frozen into this test.

    This asserted `("2026.12.04",)` and broke the moment real entries were added for the
    real-repository evaluation. A hardcoded date tests the calendar; what matters is that the
    report declares exactly the versions the catalog on disk actually holds.
    """
    from app.sink_catalog import SinkCatalog

    report = run_family("aliasing")
    assert report.analyzer_version
    assert report.catalog_versions == SinkCatalog.load().catalog_versions
    assert report.catalog_versions, "a report with no declared catalog version cites nothing"
    assert report.source_digest


# --------------------------------------------------------------------------
# coverage
# --------------------------------------------------------------------------

def test_coverage_exposes_both_required_ratios():
    coverage = Coverage(
        total_files=4,
        parsed_files=3,
        skipped_files=1,
        total_edges=10,
        resolved_edges=8,
        unresolved_edges=2,
        entrypoints=2,
        parse_errors=1,
        dynamic_frontier_nodes=0,
    )
    assert coverage.file_coverage == pytest.approx(0.75)
    assert coverage.edge_resolution == pytest.approx(0.8)


def test_coverage_ratios_are_zero_not_undefined_when_empty():
    coverage = Coverage(
        total_files=0,
        parsed_files=0,
        skipped_files=0,
        total_edges=0,
        resolved_edges=0,
        unresolved_edges=0,
        entrypoints=0,
        parse_errors=0,
        dynamic_frontier_nodes=0,
    )
    assert coverage.file_coverage == 0.0
    assert coverage.edge_resolution == 0.0


# --------------------------------------------------------------------------
# immutability
# --------------------------------------------------------------------------

def test_evidence_models_are_frozen():
    path = sample_path()
    with pytest.raises(ValidationError):
        path.entrypoint = "other"


def test_source_location_rejects_a_negative_line():
    with pytest.raises(ValidationError):
        SourceLocation(path="a.py", start_line=0, start_col=0, end_line=1, end_col=1)
