"""A03: reachability states, bounded traversal and conservative policy.

Every assertion here is about what the engine is allowed to claim. The two rules
that must never bend: NOT_OBSERVED suppresses nothing, and a path is REACHABLE
only when it crosses real call edges and lands on a verified versioned symbol.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ast_reachability import (
    REACHABILITY_STATES,
    ReachabilityBudget,
    analyze_reachability,
)
from app.sink_catalog import CatalogError, SinkCatalog, version_in_range

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "sample_data" / "repos"


def fixture_spec(family: str) -> dict:
    return json.loads((FIXTURES / family / "fixture.json").read_text(encoding="utf-8"))


def run_family(family: str, **kwargs):
    spec = fixture_spec(family)
    source = FIXTURES / family / spec["source_root"]
    return analyze_reachability(
        str(source),
        spec["sbom_occurrences"],
        spec["advisories"],
        app_id=spec["app_id"],
        module_map=spec["module_map"],
        **kwargs,
    )


def trace_for(report, cve_id: str, occurrence_id: str):
    for trace in report.traces:
        if trace.cve_id == cve_id and trace.package_occurrence_id == occurrence_id:
            return trace
    raise AssertionError(
        f"no trace for {cve_id}/{occurrence_id}; got "
        f"{[(t.cve_id, t.package_occurrence_id, t.status) for t in report.traces]}"
    )


def only_case(family: str, **kwargs):
    spec = fixture_spec(family)
    case = spec["cases"][0]
    report = run_family(family, **kwargs)
    return report, trace_for(report, case["cve_id"], case["occurrence_id"])


# --------------------------------------------------------------------------
# the state vocabulary
# --------------------------------------------------------------------------

def test_state_vocabulary_is_exactly_four_values():
    assert REACHABILITY_STATES == (
        "REACHABLE",
        "POTENTIALLY_REACHABLE",
        "NOT_OBSERVED",
        "UNKNOWN",
    )


# --------------------------------------------------------------------------
# positive evidence
# --------------------------------------------------------------------------

def test_aliased_call_from_route_is_reachable():
    _, trace = only_case("aliasing")
    assert trace.status == "REACHABLE"
    assert trace.paths
    path = trace.paths[0]
    assert path.entrypoint == "app.api:upload_config"
    assert path.sink_symbol == "yaml.full_load"
    assert path.nodes[0].node_id == "app.api:upload_config"
    assert path.nodes[-1].node_id == "yaml.full_load"
    assert path.nodes[0].location is not None
    assert path.nodes[0].location.path == "app/api.py"


def test_cross_file_relative_chain_is_reachable_with_full_path():
    _, trace = only_case("relative_imports")
    assert trace.status == "REACHABLE"
    node_ids = [n.node_id for n in trace.paths[0].nodes]
    assert node_ids == [
        "pkg.entry:read_doc",
        "pkg.service:handle",
        "pkg.renderers:render_template",
        "jinja2.sandbox.SandboxedEnvironment",
    ]
    assert len(trace.paths[0].edges) == 3


def test_recursive_cycle_terminates_and_still_reports_the_path():
    _, trace = only_case("recursion")
    assert trace.status == "REACHABLE"
    assert trace.paths[0].nodes[-1].node_id == "yaml.full_load"


def test_two_independent_entrypoints_yield_two_paths():
    _, trace = only_case("multi_entrypoint")
    assert trace.status == "REACHABLE"
    entrypoints = {p.entrypoint for p in trace.paths}
    assert entrypoints == {"app.web:evaluate_expression", "app.web:__main__"}


def test_every_reachable_path_edge_carries_provenance():
    _, trace = only_case("relative_imports")
    for edge in trace.paths[0].edges:
        assert edge.edge_type in {"calls", "symbol_affected_by"}
        assert edge.certainty == "resolved"
        assert edge.resolver_rule
        assert edge.location is not None


# --------------------------------------------------------------------------
# negative and unknown evidence
# --------------------------------------------------------------------------

def test_dead_code_call_is_not_observed_and_is_still_reported():
    report, trace = only_case("unreachable_known_call")
    assert trace.status == "NOT_OBSERVED"
    assert trace.paths == ()
    assert trace in report.traces, "NOT_OBSERVED must never remove a finding"
    assert "no_resolved_path_from_entrypoint" in trace.unresolved_reasons


def test_shadowed_call_is_not_observed():
    _, trace = only_case("shadowing")
    assert trace.status == "NOT_OBSERVED"
    assert trace.paths == ()


def test_dynamic_frontier_is_unknown_not_not_observed():
    _, trace = only_case("dynamic_dispatch")
    assert trace.status == "UNKNOWN"
    assert "dynamic_frontier_reachable" in trace.unresolved_reasons


def test_missing_sink_mapping_is_unknown_with_a_reason():
    spec = fixture_spec("aliasing")
    source = FIXTURES / "aliasing" / spec["source_root"]
    report = analyze_reachability(
        str(source),
        spec["sbom_occurrences"],
        [{"advisory_id": "CVE-9999-0001", "package_purl_base": "pkg:pypi/pyyaml"}],
        app_id=spec["app_id"],
        module_map=spec["module_map"],
    )
    trace = trace_for(report, "CVE-9999-0001", "fx-aliasing-pyyaml")
    assert trace.status == "UNKNOWN"
    assert "no_sink_mapping" in trace.unresolved_reasons
    assert trace.paths == ()


def test_repo_without_entrypoints_is_unknown_not_not_observed(tmp_path):
    (tmp_path / "lib.py").write_text(
        "import yaml\n\n\ndef parse(raw):\n    return yaml.full_load(raw)\n",
        encoding="utf-8",
    )
    report = analyze_reachability(
        str(tmp_path),
        [{"occurrence_id": "o1", "purl": "pkg:pypi/pyyaml@5.3", "version": "5.3"}],
        [{"advisory_id": "CVE-2020-1747"}],
        app_id="app-x",
        module_map={"yaml": "PyYAML"},
    )
    trace = trace_for(report, "CVE-2020-1747", "o1")
    assert trace.status == "UNKNOWN"
    assert "no_entrypoints_detected" in trace.unresolved_reasons


# --------------------------------------------------------------------------
# version awareness
# --------------------------------------------------------------------------

def test_only_the_in_range_occurrence_is_reachable():
    report = run_family("two_versions")
    affected = trace_for(report, "CVE-2020-1747", "fx-two-versions-pyyaml-affected")
    patched = trace_for(report, "CVE-2020-1747", "fx-two-versions-pyyaml-patched")
    assert affected.status == "REACHABLE"
    assert patched.status == "NOT_OBSERVED"
    assert "version_outside_affected_range" in patched.unresolved_reasons
    assert patched.paths == ()


def test_mapping_evidence_records_the_range_check():
    report = run_family("two_versions")
    affected = trace_for(report, "CVE-2020-1747", "fx-two-versions-pyyaml-affected")
    evidence = affected.mapping_evidence[0]
    assert evidence.affected_version_range == ">=5.1,<5.3.1"
    assert evidence.observed_version == "5.3"
    assert evidence.version_in_range is True
    assert evidence.source_revision
    assert evidence.review_status == "reviewed"


def test_unparseable_version_is_unknown_never_assumed_safe(tmp_path):
    (tmp_path / "svc.py").write_text(
        "import yaml\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        '@app.get("/x")\ndef handler(raw):\n    return yaml.full_load(raw)\n',
        encoding="utf-8",
    )
    report = analyze_reachability(
        str(tmp_path),
        [{"occurrence_id": "o1", "purl": "pkg:pypi/pyyaml@not-a-version", "version": "not-a-version"}],
        [{"advisory_id": "CVE-2020-1747"}],
        app_id="app-x",
        module_map={"yaml": "PyYAML"},
    )
    trace = trace_for(report, "CVE-2020-1747", "o1")
    assert trace.status == "UNKNOWN"
    assert "version_unparseable" in trace.unresolved_reasons


# --------------------------------------------------------------------------
# package membership is never a call edge
# --------------------------------------------------------------------------

def test_package_presence_alone_never_produces_a_path(tmp_path):
    (tmp_path / "svc.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        '@app.get("/x")\ndef handler():\n    return {"ok": True}\n',
        encoding="utf-8",
    )
    report = analyze_reachability(
        str(tmp_path),
        [{"occurrence_id": "o1", "purl": "pkg:pypi/pyyaml@5.3", "version": "5.3"}],
        [{"advisory_id": "CVE-2020-1747"}],
        app_id="app-x",
        module_map={"yaml": "PyYAML"},
    )
    trace = trace_for(report, "CVE-2020-1747", "o1")
    assert trace.status == "NOT_OBSERVED"
    assert trace.paths == ()


# --------------------------------------------------------------------------
# synthetic sinks stay labelled
# --------------------------------------------------------------------------

def test_synthetic_sink_is_reachable_but_clearly_labelled():
    report, trace = only_case("synthetic_sink")
    assert trace.status == "REACHABLE"
    assert trace.mapping_evidence[0].synthetic is True
    assert trace.mapping_evidence[0].review_status == "synthetic"
    assert report.uses_synthetic_sinks is True


def test_real_mappings_are_not_flagged_synthetic():
    report, trace = only_case("aliasing")
    assert trace.mapping_evidence[0].synthetic is False
    assert report.uses_synthetic_sinks is False


# --------------------------------------------------------------------------
# budgets and truncation
# --------------------------------------------------------------------------

def test_path_budget_truncation_is_explicit():
    _, trace = only_case(
        "multi_entrypoint", budget=ReachabilityBudget(max_paths_per_finding=1)
    )
    assert len(trace.paths) == 1
    assert trace.truncated is True
    assert "path_budget_exhausted" in trace.unresolved_reasons


def test_depth_budget_truncation_is_explicit_and_not_a_negative_claim():
    _, trace = only_case("relative_imports", budget=ReachabilityBudget(max_depth=1))
    assert trace.status == "UNKNOWN"
    assert trace.truncated is True
    assert "depth_budget_exhausted" in trace.unresolved_reasons


def test_visited_node_budget_truncation_is_explicit():
    _, trace = only_case("relative_imports", budget=ReachabilityBudget(max_visited_nodes=1))
    assert trace.truncated is True
    assert "node_budget_exhausted" in trace.unresolved_reasons


def test_report_level_truncation_flag_follows_the_traces():
    report, _ = only_case("relative_imports", budget=ReachabilityBudget(max_depth=1))
    assert report.truncated is True


# --------------------------------------------------------------------------
# coverage diagnostics
# --------------------------------------------------------------------------

def test_coverage_reports_parsed_files_and_resolved_edges():
    report, trace = only_case("relative_imports")
    assert report.coverage.total_files == 4
    assert report.coverage.parsed_files == 4
    assert report.coverage.total_edges > 0
    assert report.coverage.resolved_edges > 0
    assert (
        report.coverage.resolved_edges + report.coverage.unresolved_edges
        == report.coverage.total_edges
    )
    assert trace.coverage == report.coverage


def test_coverage_counts_unresolved_edges_on_the_dynamic_fixture():
    report, _ = only_case("dynamic_dispatch")
    assert report.coverage.unresolved_edges > 0
    assert report.coverage.dynamic_frontier_nodes > 0


# --------------------------------------------------------------------------
# determinism
# --------------------------------------------------------------------------

def test_identical_inputs_produce_byte_identical_output():
    first = run_family("multi_entrypoint").model_dump_json()
    second = run_family("multi_entrypoint").model_dump_json()
    assert first == second


def test_output_carries_no_timestamp():
    blob = run_family("aliasing").model_dump_json().lower()
    for banned in ("timestamp", "generated_at", "created_at"):
        assert banned not in blob


# --------------------------------------------------------------------------
# boundary validation
# --------------------------------------------------------------------------

def test_missing_repo_path_fails_explicitly():
    with pytest.raises(ValueError, match="does not exist"):
        analyze_reachability(str(FIXTURES / "nope"), [], [{"advisory_id": "CVE-1"}])


def test_advisory_without_identifier_fails_explicitly():
    spec = fixture_spec("aliasing")
    source = FIXTURES / "aliasing" / spec["source_root"]
    with pytest.raises(ValueError, match="advisory_id"):
        analyze_reachability(str(source), spec["sbom_occurrences"], [{"aliases": []}])


def test_inputs_are_never_mutated():
    spec = fixture_spec("aliasing")
    source = FIXTURES / "aliasing" / spec["source_root"]
    occurrences = spec["sbom_occurrences"]
    advisories = spec["advisories"]
    before = json.dumps([occurrences, advisories], sort_keys=True)
    analyze_reachability(
        str(source), occurrences, advisories, app_id=spec["app_id"], module_map=spec["module_map"]
    )
    assert json.dumps([occurrences, advisories], sort_keys=True) == before


# --------------------------------------------------------------------------
# the catalog itself
# --------------------------------------------------------------------------

def test_catalog_loads_and_indexes_by_advisory_and_alias():
    catalog = SinkCatalog.load()
    by_cve = catalog.for_advisory("CVE-2020-1747")
    by_alias = catalog.for_advisory("GHSA-6757-jp84-gxfx")
    assert {e.symbol_fqn for e in by_cve} == {"yaml.full_load", "yaml.load"}
    assert by_alias == by_cve


def test_catalog_entries_declare_full_provenance():
    for entry in SinkCatalog.load().entries:
        assert entry.advisory_id and entry.package_purl_base and entry.symbol_fqn
        assert entry.affected_version_range
        assert entry.source_url and entry.source_revision
        assert entry.evidence_type in {
            "advisory_affected_symbol",
            "maintainer_patch",
            "manual_review",
            "synthetic_fixture",
        }
        assert entry.review_status in {"reviewed", "unreviewed", "synthetic"}
        assert entry.catalog_version


def test_synthetic_entries_are_distinguishable_from_reviewed_ones():
    catalog = SinkCatalog.load()
    assert [e.advisory_id for e in catalog.entries if e.synthetic] == ["ARIADNE-SYNTH-0001"]
    assert all(not e.synthetic for e in catalog.for_advisory("CVE-2022-22817"))


def test_catalog_rejects_a_malformed_entry(tmp_path):
    bad = tmp_path / "manifest.jsonl"
    bad.write_text('{"advisory_id": "CVE-1"}\n', encoding="utf-8")
    with pytest.raises(CatalogError, match="missing"):
        SinkCatalog.load(bad)


def test_catalog_rejects_an_unknown_field(tmp_path):
    entry = {
        "advisory_id": "CVE-1",
        "aliases": [],
        "package_purl_base": "pkg:pypi/x",
        "affected_version_range": "<1",
        "symbol_fqn": "x.y",
        "source_url": "https://example.invalid/a",
        "source_revision": "r1",
        "evidence_type": "manual_review",
        "review_status": "unreviewed",
        "catalog_version": "1",
        "surprise": True,
    }
    bad = tmp_path / "manifest.jsonl"
    bad.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    with pytest.raises(CatalogError, match="unknown field"):
        SinkCatalog.load(bad)


def test_version_range_matching_uses_packaging_semantics():
    assert version_in_range("5.3", ">=5.1,<5.3.1") is True
    assert version_in_range("5.3.1", ">=5.1,<5.3.1") is False
    assert version_in_range("5.0", ">=5.1,<5.3.1") is False
    assert version_in_range("8.4.0", "<9.0.1") is True
    assert version_in_range("9.0.1", "<9.0.1") is False
    assert version_in_range("not-a-version", "<9.0.1") is None
