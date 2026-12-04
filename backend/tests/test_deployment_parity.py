"""Deployment parity: the serverless read path must grade identically to the local one.

The deployed bundle deliberately omits the optional EPSS and CISA KEV snapshot files, because the
committed fixture dataset already carries both signals and shipping an 8 MB CSV into a serverless
function buys nothing. That is only safe if their absence cannot move a graded number, so the
claim is a test rather than a comment.

PRD v3: B10 (deployment), G1 (regression), G5 (determinism).
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app import deployment, engine, signals

DATA_DIR = Path(__file__).resolve().parents[2] / "sample_data"


# --- deployment posture -----------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [("paused", "paused"), ("AGENT", "agent"), (" grounded ", "grounded")])
def test_ai_mode_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch, value: str, expected: str) -> None:
    monkeypatch.setenv("ARIADNE_AI_MODE", value)
    assert deployment.ai_mode() == expected


@pytest.mark.parametrize("value", ["", "pausd", "on", "yes-please", "grounded;rm -rf /", "None"])
def test_unknown_ai_mode_falls_back_instead_of_being_trusted(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("ARIADNE_AI_MODE", value)
    assert deployment.ai_mode() == deployment.DEFAULT_AI_MODE


def test_readonly_defaults_to_off_and_only_accepts_affirmative_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ARIADNE_READONLY", raising=False)
    assert deployment.readonly() is False
    for affirmative in ("1", "true", "YES", "on"):
        monkeypatch.setenv("ARIADNE_READONLY", affirmative)
        assert deployment.readonly() is True
    for other in ("0", "false", "maybe", ""):
        monkeypatch.setenv("ARIADNE_READONLY", other)
        assert deployment.readonly() is False


def test_paused_posture_never_claims_authority_over_graded_numbers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARIADNE_AI_MODE", "paused")
    posture = deployment.posture()
    assert posture["ai_paused"] is True
    assert posture["graded_numbers"] == "deterministic"


@pytest.fixture
def without_signal_snapshots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the signal loader at an empty directory, as the deployed bundle does."""
    monkeypatch.setattr(signals, "DATA", tmp_path)
    signals._load_epss.cache_clear()
    signals._load_kev.cache_clear()
    return tmp_path


def _graded(run: engine.Run) -> dict[str, object]:
    return {
        "run_id": run.run_id,
        "apps": {a.app_id: (a.risk_score, a.priority) for a in run.apps},
        "findings": {f.dep_id: (f.status, f.severity, f.risk_score) for f in run.findings},
    }


def test_optional_signal_snapshots_do_not_move_a_graded_number(
    without_signal_snapshots: Path,
) -> None:
    signals._load_epss.cache_clear()
    signals._load_kev.cache_clear()
    deployed = _graded(engine.analyze(str(DATA_DIR)))

    signals.DATA = Path(__file__).resolve().parents[1] / "data"
    signals._load_epss.cache_clear()
    signals._load_kev.cache_clear()
    local = _graded(engine.analyze(str(DATA_DIR)))

    assert deployed["run_id"] == local["run_id"]
    assert deployed["apps"] == local["apps"]
    assert deployed["findings"] == local["findings"]


def test_analysis_is_deterministic_across_processes() -> None:
    """Same inputs, same run ID. The agent answer cache and the published snapshot both rely on it."""
    first = engine.analyze(str(DATA_DIR))
    second = engine.analyze(str(DATA_DIR))
    assert first.run_id == second.run_id
    assert _graded(first) == _graded(second)


def test_fixture_dataset_already_carries_the_signals_we_omit() -> None:
    """The reason the omission is safe, asserted directly rather than assumed."""
    run = engine.analyze(str(DATA_DIR))
    kev_findings = [f for f in run.findings if f.kev]
    epss_findings = [f for f in run.findings if f.epss]
    assert kev_findings, "fixture should contain KEV-listed findings without the KEV snapshot file"
    assert epss_findings, "fixture should carry EPSS scores without the EPSS snapshot file"
