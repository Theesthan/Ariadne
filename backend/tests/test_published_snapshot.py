"""Published snapshot store: immutability, provenance and path-scope tests.

The deployed API is read-only over a published run. These tests encode the three properties
that makes that safe: the run ID is a digest of its inputs, a published run never changes,
and a caller cannot escape the published directory by naming a run.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app import published


def _manifest(seed: int = 1) -> dict:
    return {
        "analyzer_version": "0.2.0",
        "sbom_digest": f"sha256:{seed:064x}",
        "feeds": {"epss": "sha256:aa", "kev": "sha256:bb"},
        "config": {"weights": "frozen"},
    }


def _payload(seed: int = 1) -> dict:
    return {"apps": [{"app_id": f"APP-{seed}", "risk_score": 42.5}], "findings": []}


# --- provenance -------------------------------------------------------------------------------

def test_digest_is_stable_and_key_order_independent() -> None:
    a = published.manifest_digest({"x": 1, "y": {"b": 2, "a": 3}})
    b = published.manifest_digest({"y": {"a": 3, "b": 2}, "x": 1})
    assert a == b
    assert len(a) == 64
    assert a == published.manifest_digest({"x": 1, "y": {"b": 2, "a": 3}})


def test_digest_changes_when_any_input_changes() -> None:
    assert published.manifest_digest(_manifest(1)) != published.manifest_digest(_manifest(2))


def test_run_id_is_the_manifest_digest(tmp_path: Path) -> None:
    run = published.publish(_payload(), _manifest(), directory=tmp_path)
    assert run.run_id == published.manifest_digest(_manifest())


# --- publish and load -------------------------------------------------------------------------

def test_publish_then_load_latest_round_trips(tmp_path: Path) -> None:
    published.publish(_payload(7), _manifest(7), directory=tmp_path)
    loaded = published.load_latest(directory=tmp_path)
    assert loaded is not None
    assert loaded.payload == _payload(7)
    assert loaded.manifest["sbom_digest"] == _manifest(7)["sbom_digest"]
    assert loaded.stale is False


def test_publish_is_idempotent_for_identical_inputs(tmp_path: Path) -> None:
    first = published.publish(_payload(), _manifest(), directory=tmp_path)
    second = published.publish(_payload(), _manifest(), directory=tmp_path)
    assert first.run_id == second.run_id
    runs = sorted(p.name for p in tmp_path.glob("run_*.json"))
    assert len(runs) == 1


def test_previous_run_survives_a_new_publish(tmp_path: Path) -> None:
    old = published.publish(_payload(1), _manifest(1), directory=tmp_path)
    published.publish(_payload(2), _manifest(2), directory=tmp_path)

    still_there = published.load(old.run_id, directory=tmp_path)
    assert still_there is not None
    assert still_there.payload == _payload(1)
    assert published.load_latest(directory=tmp_path).payload == _payload(2)


def test_published_run_file_is_not_rewritten_in_place(tmp_path: Path) -> None:
    run = published.publish(_payload(), _manifest(), directory=tmp_path)
    path = tmp_path / f"run_{run.run_id}.json"
    before = path.read_bytes()
    published.publish(_payload(), _manifest(), directory=tmp_path)
    assert path.read_bytes() == before


def test_load_latest_returns_none_on_empty_directory(tmp_path: Path) -> None:
    assert published.load_latest(directory=tmp_path) is None
    assert published.available(directory=tmp_path) is False


def test_dangling_index_does_not_crash(tmp_path: Path) -> None:
    run = published.publish(_payload(), _manifest(), directory=tmp_path)
    (tmp_path / f"run_{run.run_id}.json").unlink()
    assert published.load_latest(directory=tmp_path) is None


def test_stale_marker_is_carried_from_the_index(tmp_path: Path) -> None:
    published.publish(_payload(), _manifest(), directory=tmp_path, status="stale")
    loaded = published.load_latest(directory=tmp_path)
    assert loaded is not None
    assert loaded.stale is True


# --- path scope (OWASP A01) -------------------------------------------------------------------

@pytest.mark.parametrize(
    "hostile",
    [
        "../../etc/passwd",
        "..\\..\\windows\\system32\\config\\sam",
        "abc/../def",
        "/absolute/path",
        "C:\\Windows\\win.ini",
        "run_" + "a" * 64,
        "A" * 64,
        "",
        "short",
        "a" * 65,
        "a" * 63 + "z",
        "a" * 63 + "\x00",
    ],
)
def test_load_rejects_anything_that_is_not_a_bare_digest(tmp_path: Path, hostile: str) -> None:
    published.publish(_payload(), _manifest(), directory=tmp_path)
    with pytest.raises(ValueError):
        published.load(hostile, directory=tmp_path)


def test_load_of_unknown_but_wellformed_digest_returns_none(tmp_path: Path) -> None:
    published.publish(_payload(), _manifest(), directory=tmp_path)
    assert published.load("b" * 64, directory=tmp_path) is None


def test_payload_must_be_a_json_object(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        published.publish([1, 2, 3], _manifest(), directory=tmp_path)  # type: ignore[arg-type]


def test_corrupt_run_file_is_reported_not_guessed(tmp_path: Path) -> None:
    run = published.publish(_payload(), _manifest(), directory=tmp_path)
    (tmp_path / f"run_{run.run_id}.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(published.SnapshotCorrupt):
        published.load(run.run_id, directory=tmp_path)


def test_index_records_what_a_reviewer_needs(tmp_path: Path) -> None:
    run = published.publish(_payload(), _manifest(), directory=tmp_path)
    index = json.loads((tmp_path / published.INDEX_NAME).read_text(encoding="utf-8"))
    assert index["run_id"] == run.run_id
    assert index["status"] == "ok"
    assert index["schema_version"] == published.SCHEMA_VERSION
    assert "published_at" in index
    assert index["payload_digest"] == published.manifest_digest(_payload())
