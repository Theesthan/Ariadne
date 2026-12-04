"""The AI surface can be switched off without taking the security product with it.

This is the clearest test of the backbone invariant in CLAUDE.md section 0: with the model layer
paused, findings, scores, paths and severities must be byte-identical, and the UI must be told
plainly why the copilot is quiet rather than being shown a broken request.

PRD v3: B10 (deployment modes), CLAUDE.md prime directive 2.
"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app import deployment
from app.main import app

client = TestClient(app)


@pytest.fixture
def paused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARIADNE_AI_MODE", "paused")


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARIADNE_AI_MODE", "grounded")


def _events(body: str) -> list[dict]:
    out = []
    for block in body.split("\n\n"):
        line = block.replace("data: ", "").strip()
        if line:
            out.append(json.loads(line))
    return out


def test_health_reports_paused_without_failing(paused: None) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["model"] == "paused"
    assert body["posture"]["ai_paused"] is True


def test_ai_status_explains_the_pause_in_words_the_ui_can_show(paused: None) -> None:
    body = client.get("/api/ai/status").json()
    assert body["state"] == "paused"
    assert body["message"] == deployment.PAUSED_MESSAGE
    assert "deterministic" in body["detail"]
    assert body["agent"]["spent_usd"] == 0.0


def test_copilot_question_returns_a_paused_event_not_an_error(paused: None) -> None:
    res = client.post("/api/copilot", json={"question": "What should I patch first?", "mode": "auto"})
    assert res.status_code == 200
    events = _events(res.text)
    kinds = [e["type"] for e in events]
    assert "paused" in kinds
    assert events[0]["message"] == deployment.PAUSED_MESSAGE
    assert events[-1]["paused"] is True
    assert "text" not in kinds, "a paused copilot must not emit an answer"


def test_navigation_intents_still_work_while_paused(paused: None) -> None:
    """Navigation is deterministic intent matching, not AI, so pausing the model keeps it."""
    res = client.post("/api/copilot", json={"question": "take me to the report", "mode": "auto"})
    events = _events(res.text)
    actions = [e for e in events if e["type"] == "action"]
    assert actions, f"expected a navigation action, got {[e['type'] for e in events]}"
    assert actions[0]["href"].startswith("/")


def test_narrative_degrades_to_the_templated_explanation(paused: None) -> None:
    apps = client.get("/api/apps").json()
    findings = client.get(f"/api/apps/{apps[0]['app_id']}/findings").json()
    assert findings, "fixture app should have findings"
    dep_id = findings[0]["dep_id"]

    body = client.get(f"/api/findings/{dep_id}/narrative").json()
    assert body["attack_chain"]
    assert body["fix"]
    assert body["source"] != "llm"


def test_graded_numbers_are_identical_in_both_modes(
    paused: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def graded() -> list[tuple[str, float, str]]:
        apps = client.get("/api/apps").json()
        return sorted((a["app_id"], a["risk_score"], a["top_finding"] or "") for a in apps)

    while_paused = graded()
    monkeypatch.setenv("ARIADNE_AI_MODE", "grounded")
    while_grounded = graded()
    assert while_paused == while_grounded


def test_oversized_question_is_rejected(paused: None) -> None:
    res = client.post("/api/copilot", json={"question": "x" * 5000, "mode": "auto"})
    assert res.status_code == 413


# --- read-only posture (PRD v3 B10, OWASP A08) -------------------------------------------------

@pytest.fixture
def readonly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARIADNE_READONLY", "1")


def test_upload_is_refused_when_the_deployment_is_read_only(readonly: None) -> None:
    """Accepting arbitrary archives into a public function is the integrity risk we named.

    The refusal has to be explicit and legible, not a validation error that happens to reject.
    """
    res = client.post("/api/upload", files={"file": ("bom.json", b"{}", "application/json")})
    assert res.status_code == 503
    assert "read-only" in res.text.lower() or "read only" in res.text.lower()


def test_reanalysis_is_refused_when_the_deployment_is_read_only(readonly: None) -> None:
    res = client.post("/api/analyze")
    assert res.status_code == 503


def test_reads_still_work_when_read_only(readonly: None) -> None:
    assert client.get("/api/apps").status_code == 200
    assert client.get("/api/health").status_code == 200


def test_upload_is_allowed_when_not_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard is posture, not a permanent amputation: locally the feature still exists."""
    monkeypatch.delenv("ARIADNE_READONLY", raising=False)
    res = client.post("/api/upload", files={"file": ("bom.json", b"{}", "application/json")})
    assert res.status_code != 503
