"""The eighth read-only MCP tool: trace_ast_reachability.

The agent's only window onto the data is this tool surface, so the tool has to carry the same
honesty the API does. A trace it cannot produce must come back as UNKNOWN with a reason, never as
an empty success that a model could read as "nothing to worry about".

PRD v3: B06 (eight tools, reported honestly), G2 (no fabrication), B05 (scope control).
"""
from __future__ import annotations

import mcp_server


def test_tool_is_published_and_the_count_is_eight() -> None:
    assert "trace_ast_reachability" in mcp_server.TOOL_NAMES
    assert len(mcp_server.TOOLS) == 8, "the PRD reports eight tools; keep the count honest"


def test_tool_schema_takes_identifiers_never_paths() -> None:
    tool = next(t for t in mcp_server.TOOLS if t["name"] == "trace_ast_reachability")
    properties = tool["inputSchema"]["properties"]
    assert set(properties) <= {"app_id", "cve_id", "occurrence_id", "run_id"}
    for name in properties:
        assert "path" not in name and "url" not in name and "file" not in name


def test_bound_snapshot_returns_a_real_trace() -> None:
    result = mcp_server.call(
        "trace_ast_reachability", {"app_id": "fx-aliasing", "cve_id": "CVE-2020-1747"}
    )
    assert result["status"] == "REACHABLE"
    assert result["paths"], "a REACHABLE verdict must carry its path"
    located = [n for p in result["paths"] for n in p["nodes"] if n.get("location")]
    assert located, "the agent must be able to cite file and line"


def test_application_without_source_is_unknown_with_a_reason() -> None:
    result = mcp_server.call(
        "trace_ast_reachability", {"app_id": "app-01", "cve_id": "CVE-2021-44228"}
    )
    assert result["status"] == "UNKNOWN"
    assert "no_source_snapshot_bound" in result["unresolved_reasons"]
    assert result["status"] != "NOT_OBSERVED"


def test_unknown_application_is_refused_not_invented() -> None:
    result = mcp_server.call(
        "trace_ast_reachability", {"app_id": "../../etc/passwd", "cve_id": "CVE-2021-44228"}
    )
    assert "error" in result or result.get("status") == "UNKNOWN"
    assert "passwd" not in str(result.get("paths", ""))


def test_missing_app_id_is_an_explicit_error() -> None:
    result = mcp_server.call("trace_ast_reachability", {})
    assert "error" in result
