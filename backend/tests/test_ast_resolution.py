"""A02: source extraction, symbol resolution and boundary validation.

The fixtures under sample_data/repos are parsed, never executed. Every test here
reads one of them off disk and asserts what the resolver was able to prove, and
just as importantly what it refused to claim.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ast_graph import SourceScanLimits, build_source_graph
from app.symbol_resolution import (
    DistributionResolver,
    normalize_distribution_name,
    normalize_purl_base,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = REPO_ROOT / "sample_data" / "repos"


def fixture_spec(family: str) -> dict:
    return json.loads((FIXTURES / family / "fixture.json").read_text(encoding="utf-8"))


def fixture_source(family: str) -> Path:
    return FIXTURES / family / fixture_spec(family)["source_root"]


def graph_for(family: str, **kwargs):
    return build_source_graph(fixture_source(family), **kwargs)


def external_fqns(graph, caller: str | None = None) -> set[str]:
    return {
        call.symbol_fqn
        for call in graph.external_calls
        if caller is None or call.caller_symbol_id == caller
    }


# --------------------------------------------------------------------------
# extraction and canonical identity
# --------------------------------------------------------------------------

def test_symbols_carry_canonical_ids_paths_and_spans():
    graph = graph_for("aliasing")
    handler = graph.symbols["app.api:upload_config"]
    assert handler.kind == "function"
    assert handler.module == "app.api"
    assert handler.qualname == "upload_config"
    assert handler.span.path == "app/api.py"
    assert handler.span.start_line > 0
    assert handler.span.end_line >= handler.span.start_line
    assert handler.span.start_col >= 0


def test_alias_import_resolves_to_library_symbol():
    graph = graph_for("aliasing")
    assert "yaml.full_load" in external_fqns(graph, "app.api:upload_config")


def test_module_qualified_call_resolves_to_library_symbol():
    graph = graph_for("recursion")
    assert "yaml.full_load" in external_fqns(graph, "app.main:_finish")


def test_direct_local_call_becomes_internal_edge():
    graph = graph_for("recursion")
    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in graph.call_edges}
    assert ("app.main:walk", "app.main:_descend") in edges
    assert ("app.main:_descend", "app.main:_finish") in edges


def test_recursive_self_call_is_kept_as_a_cycle():
    graph = graph_for("recursion")
    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in graph.call_edges}
    assert ("app.main:_descend", "app.main:_descend") in edges


def test_relative_imports_resolve_across_files():
    graph = graph_for("relative_imports")
    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in graph.call_edges}
    assert ("pkg.entry:read_doc", "pkg.service:handle") in edges
    assert ("pkg.service:handle", "pkg.renderers:render_template") in edges
    assert "jinja2.sandbox.SandboxedEnvironment" in external_fqns(
        graph, "pkg.renderers:render_template"
    )


def test_class_instantiation_counts_as_a_call_edge():
    graph = graph_for("relative_imports")
    calls = [
        c
        for c in graph.external_calls
        if c.symbol_fqn == "jinja2.sandbox.SandboxedEnvironment"
    ]
    assert calls, "instantiating an imported class must produce a call edge"
    assert calls[0].span.path == "pkg/renderers.py"


# --------------------------------------------------------------------------
# lexical scope: shadowing must not be mistaken for a library call
# --------------------------------------------------------------------------

def test_local_definition_shadows_imported_name():
    graph = graph_for("shadowing")
    assert "yaml.full_load" not in external_fqns(graph, "app.api:render")
    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in graph.call_edges}
    assert ("app.api:render", "app.api:full_load") in edges
    assert any(d.code == "shadowed_import" for d in graph.diagnostics)


def test_parameter_shadowing_an_import_stays_unresolved():
    graph = graph_for("shadowing")
    assert "yaml.full_load" not in external_fqns(graph, "app.api:_render")
    reasons = {
        u.reason for u in graph.unresolved_calls if u.caller_symbol_id == "app.api:_render"
    }
    assert "shadowed_parameter" in reasons


def test_attribute_call_on_unknown_receiver_stays_ambiguous():
    graph = graph_for("relative_imports")
    unresolved = [
        u
        for u in graph.unresolved_calls
        if u.caller_symbol_id == "pkg.renderers:render_template"
    ]
    assert any(u.reason == "unresolved_receiver_type" for u in unresolved)


# --------------------------------------------------------------------------
# entrypoints
# --------------------------------------------------------------------------

def test_fastapi_route_is_recognised_as_an_entrypoint():
    graph = graph_for("aliasing")
    entry = {e.symbol_id: e for e in graph.entrypoints}
    assert "app.api:upload_config" in entry
    assert entry["app.api:upload_config"].kind == "fastapi_route"
    assert entry["app.api:upload_config"].authenticated == "unknown"


def test_flask_routes_and_main_guard_are_recognised():
    graph = graph_for("multi_entrypoint")
    kinds = {e.symbol_id: e.kind for e in graph.entrypoints}
    assert kinds.get("app.web:evaluate_expression") == "flask_route"
    assert kinds.get("app.web:health") == "flask_route"
    assert kinds.get("app.web:__main__") == "main_guard"


def test_declared_entrypoints_are_accepted():
    graph = graph_for("unreachable_known_call", declared_entrypoints=("app.api:_legacy_import",))
    kinds = {e.symbol_id: e.kind for e in graph.entrypoints}
    assert kinds.get("app.api:_legacy_import") == "declared"


def test_unknown_declared_entrypoint_is_rejected():
    with pytest.raises(ValueError, match="declared entrypoint"):
        graph_for("aliasing", declared_entrypoints=("app.api:does_not_exist",))


# --------------------------------------------------------------------------
# honest unknowns
# --------------------------------------------------------------------------

def test_dynamic_import_and_reflection_are_reported_not_skipped():
    graph = graph_for("dynamic_dispatch")
    codes = {d.code for d in graph.diagnostics}
    assert "dynamic_import" in codes
    assert "reflection" in codes
    reasons = {u.reason for u in graph.unresolved_calls}
    assert "reflection" in reasons


def test_unparseable_file_is_reported_and_siblings_still_parse(tmp_path):
    (tmp_path / "good.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def nope(:\n", encoding="utf-8")
    graph = build_source_graph(tmp_path)
    assert "good:ok" in graph.symbols
    errors = [d for d in graph.diagnostics if d.code == "parse_error"]
    assert [d.path for d in errors] == ["broken.py"]
    assert graph.stats.parsed_files == 1
    assert graph.stats.total_files == 2


def test_oversized_file_is_skipped_explicitly(tmp_path):
    (tmp_path / "big.py").write_text("x = 1\n" * 400, encoding="utf-8")
    graph = build_source_graph(tmp_path, limits=SourceScanLimits(max_file_bytes=64))
    assert any(d.code == "file_too_large" for d in graph.diagnostics)
    assert graph.stats.skipped_files == 1


def test_file_count_cap_is_explicit(tmp_path):
    for i in range(4):
        (tmp_path / f"m{i}.py").write_text("y = 1\n", encoding="utf-8")
    graph = build_source_graph(tmp_path, limits=SourceScanLimits(max_files=2))
    assert graph.stats.truncated is True
    assert any(d.code == "file_budget_exhausted" for d in graph.diagnostics)


def test_total_byte_cap_is_explicit(tmp_path):
    for i in range(4):
        (tmp_path / f"m{i}.py").write_text("z = 1\n" * 10, encoding="utf-8")
    graph = build_source_graph(tmp_path, limits=SourceScanLimits(max_total_bytes=30))
    assert graph.stats.truncated is True
    assert any(d.code == "total_byte_budget_exhausted" for d in graph.diagnostics)


# --------------------------------------------------------------------------
# boundary validation
# --------------------------------------------------------------------------

def test_missing_repo_root_fails_explicitly(tmp_path):
    with pytest.raises(ValueError, match="does not exist"):
        build_source_graph(tmp_path / "nope")


def test_file_instead_of_directory_fails_explicitly(tmp_path):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        build_source_graph(target)


def test_symlinked_entry_is_refused(tmp_path):
    real = tmp_path / "outside"
    real.mkdir()
    (real / "secret.py").write_text("x = 1\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    try:
        (repo / "link").symlink_to(real, target_is_directory=True)
    except (OSError, NotImplementedError):  # pragma: no cover - needs privileges
        pytest.skip("symlink creation not permitted in this environment")
    graph = build_source_graph(repo)
    assert "outside/secret.py" not in {m.path for m in graph.modules}
    assert any(d.code == "symlink_refused" for d in graph.diagnostics)


# --------------------------------------------------------------------------
# determinism
# --------------------------------------------------------------------------

def test_repeated_runs_produce_identical_extraction():
    first, second = graph_for("relative_imports"), graph_for("relative_imports")
    assert first.source_digest == second.source_digest
    assert [(e.caller_symbol_id, e.callee_symbol_id) for e in first.call_edges] == [
        (e.caller_symbol_id, e.callee_symbol_id) for e in second.call_edges
    ]
    assert [d.code for d in first.diagnostics] == [d.code for d in second.diagnostics]


# --------------------------------------------------------------------------
# module to distribution to purl to occurrence
# --------------------------------------------------------------------------

def test_distribution_names_normalize_per_pep503():
    assert normalize_distribution_name("PyYAML") == "pyyaml"
    assert normalize_distribution_name("ariadne_fixture.lib") == "ariadne-fixture-lib"


def test_purl_base_strips_version_and_lowercases():
    assert normalize_purl_base("pkg:pypi/PyYAML@5.3") == "pkg:pypi/pyyaml"
    assert normalize_purl_base("pkg:pypi/pyyaml") == "pkg:pypi/pyyaml"


def test_explicit_mapping_resolves_module_to_occurrence():
    spec = fixture_spec("aliasing")
    resolver = DistributionResolver(
        module_map=spec["module_map"], occurrences=spec["sbom_occurrences"]
    )
    out = resolver.resolve("yaml")
    assert out.distribution == "PyYAML"
    assert out.purl_base == "pkg:pypi/pyyaml"
    assert out.occurrence_ids == ("fx-aliasing-pyyaml",)
    assert out.certainty == "declared_mapping"


def test_name_match_is_reported_as_weaker_certainty():
    resolver = DistributionResolver(
        occurrences=[{"occurrence_id": "o1", "purl": "pkg:pypi/requests@2.31.0", "version": "2.31.0"}]
    )
    out = resolver.resolve("requests")
    assert out.purl_base == "pkg:pypi/requests"
    assert out.certainty == "name_match"


def test_missing_metadata_is_reported_never_guessed():
    resolver = DistributionResolver(occurrences=[])
    out = resolver.resolve("some_unmapped_module")
    assert out.purl_base is None
    assert out.certainty == "unresolved"
    assert out.reason == "no_distribution_metadata"


def test_ambiguous_mapping_is_reported_never_picked():
    resolver = DistributionResolver(
        module_map={"shared": ["dist-a", "dist-b"]},
        occurrences=[
            {"occurrence_id": "a", "purl": "pkg:pypi/dist-a@1.0", "version": "1.0"},
            {"occurrence_id": "b", "purl": "pkg:pypi/dist-b@2.0", "version": "2.0"},
        ],
    )
    out = resolver.resolve("shared")
    assert out.certainty == "ambiguous"
    assert out.purl_base is None
    assert out.candidates == ("pkg:pypi/dist-a", "pkg:pypi/dist-b")


def test_submodule_resolves_through_its_top_level_package():
    spec = fixture_spec("relative_imports")
    resolver = DistributionResolver(
        module_map=spec["module_map"], occurrences=spec["sbom_occurrences"]
    )
    out = resolver.resolve("jinja2.sandbox")
    assert out.purl_base == "pkg:pypi/jinja2"
    assert out.occurrence_ids == ("fx-relative-jinja2",)


def test_two_occurrences_of_one_distribution_are_both_returned():
    spec = fixture_spec("two_versions")
    resolver = DistributionResolver(
        module_map=spec["module_map"], occurrences=spec["sbom_occurrences"]
    )
    out = resolver.resolve("yaml")
    assert out.occurrence_ids == (
        "fx-two-versions-pyyaml-affected",
        "fx-two-versions-pyyaml-patched",
    )


def test_malformed_occurrence_fails_explicitly():
    with pytest.raises(ValueError, match="purl"):
        DistributionResolver(occurrences=[{"occurrence_id": "o1"}])
