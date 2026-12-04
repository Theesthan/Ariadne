"""The serving path has to be as honest as the manifest claims it is.

Three defects this file pins down, each a gap between what the product documents and what the
running code does:

1. The read-only deployment writes a run archive on first touch. On a serverless filesystem that
   write fails, and because the failure is outside the one guarded call it takes down every route,
   not just the archive. A read-only deployment must never need to write to serve a read.
2. `/api/runs/{run_id}/...` accepts a run ID and, when it does not know that run, silently answers
   with the current one. A citation that resolves to the wrong run is worse than a dead citation.
3. Nothing compares the numbers being served against the published manifest. The deployment claims
   its answers trace back to published bytes (PRD v3 B04, gate G5) and never checks the claim, so a
   dataset edited without republishing serves unattributable numbers with no signal at all.

PRD v3: B04 (provenance), B10 (deployment), G5 (determinism and citability).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main, published

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def client() -> TestClient:
    return TestClient(main.app)


# --- 1. a read-only filesystem must not take down the API ---------------------------------------

def test_archive_write_failure_does_not_take_down_the_api(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    """Serverless filesystems are read-only. Serving a read must not depend on writing a file.

    `snapshot.publish` raising is the exact shape of that failure: the deployed bundle lives on a
    read-only mount, so the run archive cannot be written there.
    """
    def read_only(*_args: object, **_kwargs: object) -> None:
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(main.snapshot, "publish", read_only)
    monkeypatch.setitem(main.RUNS, "latest", None)
    main.RUNS.clear()

    response = client.get("/api/apps")

    assert response.status_code == 200, response.text
    assert len(response.json()) > 0, "the engine ran fine; only the archive write failed"


def test_archive_failure_is_reported_rather_than_hidden(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    """Degrading quietly is its own defect: health has to say the archive is unavailable."""
    def read_only(*_args: object, **_kwargs: object) -> None:
        raise OSError(30, "Read-only file system")

    monkeypatch.setattr(main.snapshot, "publish", read_only)
    main.RUNS.clear()

    body = client.get("/api/health").json()

    assert body["checks"]["archive"] is False


# --- 2. a run-scoped read answers for that run, or not at all -----------------------------------

@pytest.mark.parametrize("route", ["apps", "reachability"])
def test_unknown_run_id_is_refused_not_substituted(client: TestClient, route: str) -> None:
    """A citation to a run we do not hold must fail, never resolve to a different run."""
    unknown = "0" * 64
    url = f"/api/runs/{unknown}/{route}"
    params = {"app_id": "fx-aliasing"} if route == "reachability" else None

    response = client.get(url, params=params)

    assert response.status_code == 404, (
        f"{url} answered {response.status_code}: an unknown run must not be served as the current one"
    )
    assert unknown in response.json()["detail"]


def test_known_run_id_still_resolves(client: TestClient) -> None:
    """The refusal above must not break the citable form of a run we do hold."""
    run_id = client.get("/api/summary").json()["run_id"]

    response = client.get(f"/api/runs/{run_id}/apps")

    assert response.status_code == 200, response.text
    assert len(response.json()) > 0


def test_run_scoped_reachability_carries_the_requested_run(client: TestClient) -> None:
    run_id = client.get("/api/summary").json()["run_id"]

    body = client.get(f"/api/runs/{run_id}/reachability", params={"app_id": "fx-aliasing"}).json()

    assert body["run_id"] == run_id


# --- 3. served numbers are checked against the published manifest -------------------------------

def test_health_reports_provenance_against_the_published_run(client: TestClient) -> None:
    """With a published snapshot on disk, health states whether what it serves matches it."""
    record = published.load_latest()
    assert record is not None, "this repo ships a published snapshot; see scripts/publish_snapshot.py"

    body = client.get("/api/health").json()

    assert body["provenance"]["state"] == "verified"
    assert body["provenance"]["published_run"] == record.run_id
    assert body["provenance"]["engine_content_hash"] == record.manifest["engine_content_hash"]


def test_divergence_from_the_published_run_is_detected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, client: TestClient
) -> None:
    """A dataset changed without republishing must withdraw the claim, not serve it silently."""
    record = published.load_latest()
    assert record is not None

    manifest = dict(record.manifest)
    manifest["engine_content_hash"] = "deadbeef" * 8  # as if the inputs had moved on
    published.publish(record.payload, manifest, directory=tmp_path)
    monkeypatch.setattr(main, "PUBLISHED_DIR", tmp_path)

    body = client.get("/api/health").json()

    assert body["provenance"]["state"] == "divergent"
    assert body["status"] != "ok", "serving unattributable numbers is not a healthy state"


def test_missing_published_snapshot_is_unpublished_not_verified(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, client: TestClient
) -> None:
    """No snapshot is a known, nameable state. It is never silently reported as verified."""
    monkeypatch.setattr(main, "PUBLISHED_DIR", tmp_path / "empty")

    body = client.get("/api/health").json()

    assert body["provenance"]["state"] == "unpublished"


def test_provenance_check_reads_only_the_snapshot_index(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, client: TestClient
) -> None:
    """The check must not re-run the engine: it compares a hash the run already carries."""
    record = published.load_latest()
    assert record is not None
    published.publish(record.payload, dict(record.manifest), directory=tmp_path)
    monkeypatch.setattr(main, "PUBLISHED_DIR", tmp_path)
    client.get("/api/health")  # warm the run

    calls: list[str] = []
    monkeypatch.setattr(main.engine, "analyze", lambda *a, **k: calls.append("analyze"))

    client.get("/api/health")

    assert calls == []


def test_published_manifest_names_the_engine_hash_it_pins(tmp_path: Path) -> None:
    """The comparison is only meaningful if the manifest actually carries the engine's own hash."""
    record = published.load_latest()
    assert record is not None
    assert record.manifest["engine_content_hash"] == record.payload["run_id"]
    committed = json.loads((REPO_ROOT / "reports" / "run_manifest.json").read_text(encoding="utf-8"))
    assert committed["manifest"]["engine_content_hash"] == record.manifest["engine_content_hash"]


def test_published_dir_is_environment_configurable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """`ARIADNE_PUBLISHED` points the provenance check at another store.

    Same reason `ARIADNE_DATA` exists: where the evidence lives is a deployment decision. It also
    makes the divergent state reachable without editing the snapshot this repo commits.
    """
    import importlib

    monkeypatch.setenv("ARIADNE_PUBLISHED", str(tmp_path))
    reloaded = importlib.reload(main)
    try:
        assert reloaded.PUBLISHED_DIR == tmp_path
    finally:
        monkeypatch.delenv("ARIADNE_PUBLISHED", raising=False)
        importlib.reload(main)


# --- the provenance check must not cost what it is checking ------------------------------------

def test_health_does_not_reparse_the_snapshot_on_every_request(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    """A published run is immutable, so reading it twice for one field is wasted work.

    The snapshot payload is ~400 KB. Parsing it per request put 12 ms on the cheapest endpoint in
    the product, which the console calls on every page mount.
    """
    client.get("/api/health")  # warm

    reads: list[str] = []
    original = published.load_latest
    monkeypatch.setattr(
        published, "load_latest", lambda **kw: (reads.append("read"), original(**kw))[1]
    )

    for _ in range(5):
        client.get("/api/health")

    assert reads == [], "the published run was re-read after it had already been loaded"


def test_cache_notices_a_republished_snapshot(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Caching an immutable run is safe. Caching the *pointer* to it is not, so re-check that."""
    record = published.load_latest()
    assert record is not None
    published.publish(record.payload, dict(record.manifest), directory=tmp_path)
    monkeypatch.setattr(main, "PUBLISHED_DIR", tmp_path)
    main.reset_provenance_cache()
    assert main.provenance()["state"] == "verified"

    drifted = dict(record.manifest)
    drifted["engine_content_hash"] = "deadbeef" * 8
    published.publish(record.payload, drifted, directory=tmp_path)

    assert main.provenance()["state"] == "divergent", "a republished snapshot must invalidate the cache"


# --- health reports an engine failure rather than becoming one ----------------------------------

def test_health_reports_an_unavailable_engine_instead_of_failing(
    monkeypatch: pytest.MonkeyPatch, client: TestClient
) -> None:
    """The endpoint whose job is to report trouble must not die when there is trouble to report."""
    def unavailable() -> None:
        raise HTTPException(503, "engine unavailable")

    main.RUNS.clear()
    main.reset_provenance_cache()
    monkeypatch.setattr(main, "current", unavailable)

    response = client.get("/api/health")

    assert response.status_code == 200, "health must answer even when the engine cannot"
    body = response.json()
    assert body["status"] == "degraded"
    assert body["engine"] is False
    assert body["provenance"]["state"] == "engine_unavailable"
    assert body["posture"], "posture is static and must survive an engine failure"


def test_health_says_the_engine_is_up_when_it_is(client: TestClient) -> None:
    body = client.get("/api/health").json()
    assert body["engine"] is True


def test_unreadable_snapshot_does_not_leak_a_filesystem_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, client: TestClient
) -> None:
    """An error detail is for the operator's log, not for an unauthenticated API response."""
    store = tmp_path / "broken"
    store.mkdir()
    (store / published.INDEX_NAME).write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(main, "PUBLISHED_DIR", store)
    main.reset_provenance_cache()

    prov = client.get("/api/health").json()["provenance"]

    assert prov["state"] == "unreadable"
    serialised = json.dumps(prov)
    assert str(store) not in serialised
    assert "broken" not in serialised
