"""The PostToolUse hook gives test feedback; it must never block the agent.

It used to run the whole backend suite synchronously after every Edit/Write (12 minutes
on a loaded machine), so a one-line frontend edit froze the session. These tests run the
real hook against a fake `pytest` that sleeps, and assert the hook returns at once.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / ".claude" / "hooks" / "post-edit.sh"
SETTINGS = ROOT / ".claude" / "settings.json"
BASH = shutil.which("bash")
FAKE_SLEEP_S = 20
RETURN_BUDGET_S = 6.0

pytestmark = pytest.mark.skipif(BASH is None or not HOOK.exists(), reason="needs bash and the hook")


def _run_hook(tmp_path: Path, edited: str) -> tuple[float, Path]:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "pytest-ran"
    fake = fake_bin / "pytest"
    fake.write_text(f'#!/usr/bin/env bash\ntouch "{marker.as_posix()}"\nsleep {FAKE_SLEEP_S}\n', encoding="utf-8")
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
        "CLAUDE_PROJECT_DIR": str(ROOT),
        "ARIADNE_HOOK_STATE": str(tmp_path / "state"),
    }
    payload = json.dumps({"tool_name": "Edit", "tool_input": {"file_path": edited, "new_string": "backend .py"}})
    started = time.monotonic()
    subprocess.run([BASH, str(HOOK)], input=payload, text=True, capture_output=True, env=env, cwd=ROOT, timeout=60)
    return time.monotonic() - started, marker


def _wait_for(path: Path, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.2)
    return path.exists()


def test_a_frontend_edit_returns_at_once_and_runs_no_tests(tmp_path: Path) -> None:
    elapsed, marker = _run_hook(tmp_path, str(ROOT / "frontend" / "src" / "app" / "page.tsx"))
    assert elapsed < RETURN_BUDGET_S, f"hook blocked for {elapsed:.1f}s on a frontend edit"
    assert not _wait_for(marker, 2), "a frontend edit started the backend suite"


def test_a_backend_edit_starts_the_suite_in_the_background(tmp_path: Path) -> None:
    elapsed, marker = _run_hook(tmp_path, str(ROOT / "backend" / "app" / "scoring.py"))
    assert elapsed < RETURN_BUDGET_S, f"hook blocked for {elapsed:.1f}s waiting on the suite"
    assert _wait_for(marker, 15), "a backend edit did not start the suite"


def test_the_hook_entry_is_bounded_and_independent_of_cwd() -> None:
    entries = [
        h
        for group in json.loads(SETTINGS.read_text(encoding="utf-8"))["hooks"]["PostToolUse"]
        for h in group["hooks"]
        if "post-edit.sh" in h.get("command", "")
    ]
    assert entries, "post-edit hook missing from settings"
    for h in entries:
        assert 0 < h.get("timeout", 0) <= 30, "the hook needs a short timeout"
        assert "CLAUDE_PROJECT_DIR" in h["command"], "a relative path breaks when the session cwd moves"
