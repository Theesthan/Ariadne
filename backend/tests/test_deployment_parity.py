"""Deployment parity: the serverless read path must grade identically to the local one.

The deployed bundle deliberately omits the optional EPSS and CISA KEV snapshot files, because the
committed fixture dataset already carries both signals and shipping an 8 MB CSV into a serverless
function buys nothing. That is only safe if their absence cannot move a graded number, so the
claim is a test rather than a comment.

PRD v3: B10 (deployment), G1 (regression), G5 (determinism).
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from app import deployment, engine, signals

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "sample_data"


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


#: Omitted from the deployed bundle. Everything else under `backend/data` ships with it.
OMITTED_FROM_BUNDLE = ("epss_snapshot.csv", "kev_snapshot.json")


@pytest.fixture
def without_signal_snapshots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the signal loader at the bundle's own view: everything tracked, minus the snapshots.

    An empty directory would be the wrong comparison and used to be this fixture's: it also hides
    `vex.json`, which the bundle does ship, so it tested a configuration that never exists. It
    nonetheless passed, because the readers bound `DATA` at definition time and ignored the
    reassignment entirely. Both halves are fixed; see `test_run_id_portability.py`.
    """
    view = tmp_path / "data"
    shutil.copytree(
        Path(__file__).resolve().parents[1] / "data",
        view,
        ignore=lambda _dir, names: [n for n in names if n in OMITTED_FROM_BUNDLE],
    )
    monkeypatch.setattr(signals, "DATA", view)
    signals._load_epss.cache_clear()
    signals._load_kev.cache_clear()
    return view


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


# --- the deployed bundle only installs what requirements.txt pins -------------------------------

#: Libraries the serverless bundle deliberately does not install. They belong to offline training
#: and evaluation, and `requirements.txt` says so in a comment. A comment cannot fail a build, so
#: this is the test: any one of these reached at module scope makes every deployed request 500 on
#: ModuleNotFoundError, and nothing in the local suite would notice, because locally they are all
#: installed. Verified by mutation: adding `import sklearn` to app/ml.py turns this red.
NOT_BUNDLED = ("sklearn", "numpy", "scipy", "joblib", "pandas", "torch", "matplotlib")


def test_serving_path_does_not_import_libraries_the_bundle_omits() -> None:
    """Import the API the way the Vercel function does, in a clean interpreter, and look."""
    import json
    import subprocess
    import sys

    backend = Path(__file__).resolve().parents[1]
    probe = (
        "import sys, json;"
        f"sys.path.insert(0, {str(backend)!r});"
        "import app.main;"
        f"print(json.dumps(sorted(m for m in {NOT_BUNDLED!r} if m in sys.modules)))"
    )
    # A subprocess, because this test session has already imported scikit-learn for the ML tests:
    # asking `sys.modules` in-process would pass no matter what the serving path does. The argv is
    # a fixed list built from this file's own paths, shell=False, and the probe source is a literal
    # here: there is no shell and no caller input anywhere in it.
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell, no caller input
        [sys.executable, "-I", "-c", probe],
        capture_output=True,
        text=True,
        timeout=180,
        # Inherit the environment: a stripped one breaks asyncio's Windows proactor loader, which
        # would fail this test for a reason that has nothing to do with what it checks.
        env={**os.environ, "ARIADNE_READONLY": "1", "ARIADNE_AI_MODE": "paused"},
    )
    assert out.returncode == 0, f"importing app.main failed:\n{out.stderr[-2000:]}"
    leaked = json.loads(out.stdout.strip().splitlines()[-1])
    assert leaked == [], (
        f"{leaked} are imported at module scope but are not installed in the deployed bundle "
        "(see requirements.txt): every request on Vercel would fail with ModuleNotFoundError. "
        "Move the import inside the function that needs it."
    )


def test_requirements_pins_every_version_exactly() -> None:
    """A floating pin makes the deployment unreproducible, which voids the B04 provenance claim."""
    lines = [
        line.strip()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines, "requirements.txt must pin the serving dependencies"
    unpinned = [line for line in lines if "==" not in line]
    assert unpinned == [], f"unpinned deployment dependencies: {unpinned}"


def test_tests_run_the_same_runtime_the_deployment_runs() -> None:
    """CI must install the versions Vercel serves, not merely compatible ones.

    `requirements.txt` pins the serverless runtime exactly. `backend/pyproject.toml` is what CI and
    local development install. When the second floats, the suite certifies a framework the
    deployment never runs, and an upstream release turns the build red for a reason that has
    nothing to do with the change under test. That is not hypothetical: fastapi 0.165.1 resolved
    into CI against `fastapi>=0.115` and its OpenTelemetry ASGI path called
    `opentelemetry._logs.get_logger()` with three positional arguments where that function takes
    one, failing 78 tests on a commit that touched none of it.

    uvicorn is exempt: Vercel provides the server, so it is a development dependency only and
    appears in no deployment pin.
    """
    import re
    import tomllib

    def canonical(name: str) -> str:
        return name.strip().lower().replace("_", "-")

    deployed = {}
    for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "==" in line:
            name, version = line.split("==", 1)
            deployed[canonical(name)] = version.strip()

    # tomllib, not a regex: `uvicorn[standard]>=0.32` carries a bracket, and a hand-rolled parser
    # that stops at the first `]` silently checks only the first two dependencies.
    with (REPO_ROOT / "backend" / "pyproject.toml").open("rb") as fh:
        declared = tomllib.load(fh)["project"]["dependencies"]
    assert len(declared) >= 5, f"parsed only {len(declared)} dependencies: the parse is wrong"

    mismatched = []
    for spec in declared:
        name = canonical(re.split(r"[<>=!\[~]", spec, maxsplit=1)[0])
        if name not in deployed:
            continue  # development-only, e.g. uvicorn
        if spec.replace(" ", "") != f"{name}=={deployed[name]}":
            mismatched.append(f"{spec!r} should be '{name}=={deployed[name]}'")

    assert mismatched == [], (
        "the test install and the deployed runtime disagree: " + "; ".join(mismatched)
    )
