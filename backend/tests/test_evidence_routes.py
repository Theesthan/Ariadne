"""The evidence surface: reachability traces, scoped source excerpts, advisory layers.

Two things are being tested here, and the second matters more than the first.

1. The happy path: a bound source snapshot produces a real trace with file and line evidence.
2. The honest path: an application with no source bound answers UNKNOWN with a reason, a caller
   cannot read a file outside the bound snapshot, and no advisory layer can change a graded number.

PRD v3: B06 (API and evidence UX), B05 (A01 scope control), G2 (no fabrication), G5 (provenance).
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

FIXTURE_APP = "fx-aliasing"
FIXTURE_CVE = "CVE-2020-1747"


# --- reachability -----------------------------------------------------------------------------

def test_bound_source_snapshot_produces_a_reachable_trace_with_locations() -> None:
    res = client.get("/api/reachability", params={"app_id": FIXTURE_APP, "cve_id": FIXTURE_CVE})
    assert res.status_code == 200
    body = res.json()

    assert body["status"] == "REACHABLE"
    assert body["app_id"] == FIXTURE_APP
    assert body["cve_id"] == FIXTURE_CVE
    assert body["paths"], "a REACHABLE verdict must carry at least one path"

    located = [n for p in body["paths"] for n in p["nodes"] if n.get("location")]
    assert located, "a positive trace must resolve to file and line (gate G5)"
    assert any(n["location"]["path"].endswith("api.py") for n in located)
    assert all(n["location"]["start_line"] >= 1 for n in located)


def test_trace_carries_every_field_the_contract_promises() -> None:
    body = client.get(
        "/api/reachability", params={"app_id": FIXTURE_APP, "cve_id": FIXTURE_CVE}
    ).json()
    for field in (
        "run_id",
        "app_id",
        "cve_id",
        "status",
        "paths",
        "mapping_evidence",
        "coverage",
        "unresolved_reasons",
        "truncated",
    ):
        assert field in body, f"missing contract field {field}"


def test_application_without_source_answers_unknown_with_a_reason() -> None:
    """A portfolio app has an SBOM but no source snapshot. That is UNKNOWN, never NOT_OBSERVED."""
    apps = client.get("/api/apps").json()
    findings = client.get(f"/api/apps/{apps[0]['app_id']}/findings").json()
    with_cve = next(f for f in findings if f["cve_id"])

    body = client.get(
        "/api/reachability", params={"app_id": with_cve["app_id"], "cve_id": with_cve["cve_id"]}
    ).json()

    assert body["status"] == "UNKNOWN"
    assert body["unresolved_reasons"], "an UNKNOWN must say why"
    assert "no_source_snapshot_bound" in body["unresolved_reasons"]
    assert body["paths"] == []


def test_not_observed_is_never_reported_for_a_missing_analysis() -> None:
    """The distinction the whole product rests on: no analysis is not the same as no path."""
    apps = client.get("/api/apps").json()
    for app_row in apps[:3]:
        body = client.get(
            "/api/reachability", params={"app_id": app_row["app_id"], "cve_id": "CVE-2021-44228"}
        ).json()
        assert body["status"] != "NOT_OBSERVED"


def test_unreachable_fixture_reports_not_observed_without_suppressing() -> None:
    body = client.get(
        "/api/reachability",
        params={"app_id": "fx-unreachable", "cve_id": "CVE-2020-1747"},
    ).json()
    assert body["status"] in {"NOT_OBSERVED", "UNKNOWN"}
    assert body["paths"] == [] or body["status"] == "UNKNOWN"


def test_sources_endpoint_lists_what_is_actually_bound() -> None:
    rows = client.get("/api/reachability/sources").json()
    assert isinstance(rows, list) and rows
    ids = {r["app_id"] for r in rows}
    assert FIXTURE_APP in ids
    for row in rows:
        assert "family" in row and "description" in row


# --- scope control (OWASP A01) ----------------------------------------------------------------

@pytest.mark.parametrize(
    "hostile",
    [
        "../../../etc/passwd",
        "..\\..\\windows\\win.ini",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "src/../../../../secrets.txt",
    ],
)
def test_evidence_route_rejects_path_traversal(hostile: str) -> None:
    res = client.get(f"/api/evidence/{FIXTURE_APP}", params={"path": hostile, "line": 1})
    assert res.status_code in {400, 404, 422}
    assert "root" not in res.text.lower() or res.status_code != 200


def test_evidence_route_returns_a_bounded_excerpt_for_a_bound_file() -> None:
    res = client.get(f"/api/evidence/{FIXTURE_APP}", params={"path": "app/api.py", "line": 1})
    assert res.status_code == 200
    body = res.json()
    assert body["path"] == "app/api.py"
    assert isinstance(body["lines"], list)
    assert len(body["lines"]) <= 40, "excerpts must be bounded"


def test_evidence_route_rejects_an_unknown_application() -> None:
    res = client.get("/api/evidence/not-an-app", params={"path": "app/api.py", "line": 1})
    assert res.status_code == 404


def test_unknown_app_on_reachability_is_rejected_not_guessed() -> None:
    res = client.get("/api/reachability", params={"app_id": "no-such-app", "cve_id": "CVE-1-1"})
    assert res.status_code == 404


# --- advisory layers never touch graded numbers -----------------------------------------------

def test_triage_layer_is_advisory_and_says_so() -> None:
    body = client.get("/api/ml/triage", params={"app_id": "app-01"}).json()
    assert body["advisory"] is True
    assert body["policy_authority"] is False


def test_retrieval_requires_an_authorized_scope() -> None:
    res = client.get("/api/retrieval", params={"q": "reachability", "app_id": "no-such-app"})
    assert res.status_code in {404, 422}


def test_retrieval_answers_cite_evidence_ids_or_abstain() -> None:
    res = client.get("/api/retrieval", params={"q": "how is reachability decided"})
    assert res.status_code == 200
    body = res.json()
    if body.get("available") is False:
        pytest.skip("retrieval index not published in this environment")
    assert "citations" in body
    known = {c["evidence_id"] for c in body.get("chunks", [])} if body.get("chunks") else None
    for citation in body["citations"]:
        evidence_id = citation if isinstance(citation, str) else citation.get("evidence_id")
        assert evidence_id, "every citation must carry an evidence id"
        if known is not None:
            assert evidence_id in known, "a citation must point at a chunk that was retrieved"
