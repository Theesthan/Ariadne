"""Run provenance (PRD v2 A04, gate G5): every output traces to the exact inputs that produced it.

The run ID is a SHA-256 over a canonical manifest, so two runs agree if and only if every input
agreed. Snapshot writes are atomic, finished runs are immutable, and a new run is published only
after it has been written successfully.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from app import engine, security, snapshot

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "sample_data"

MANIFEST_KEYS = {
    "schema_version",
    "analyzer_version",
    "catalog_version",
    "seed",
    "config",
    "sbom",
    "feeds",
    "vex_documents",
}


@pytest.fixture(scope="module")
def run():
    return engine.analyze(SAMPLE)


def test_manifest_covers_every_declared_input(run):
    m = run.manifest
    assert MANIFEST_KEYS <= set(m)
    assert len(m["sbom"]["digest"]) == 64
    assert {"applications", "components"} <= set(m["sbom"])
    # The feed FILE digests deliberately moved out of run identity and into the publication
    # record (`signals.feed_sources`, written by scripts/publish_snapshot.py). What a feed can
    # change is a CVE's EPSS or KEV value, and those are inside this digest, so identity still
    # tracks every input that can move an output. Committing to the files as well made the run ID
    # depend on whether an untracked 8 MB snapshot sat on the machine, which meant a published
    # snapshot verified nowhere but the machine that published it.
    assert set(m["feeds"]) == {"vulnerabilities"}
    assert all(len(v) == 64 for v in m["feeds"].values())
    assert "epss" not in m["feeds"] and "kev" not in m["feeds"]
    assert isinstance(m["vex_documents"], list)
    assert "today" in m["config"] and "vex_policy" in m["config"]


def test_run_id_is_sha256_over_the_canonical_manifest(run):
    canonical = json.dumps(run.manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    assert run.run_id == hashlib.sha256(canonical.encode()).hexdigest()[: len(run.run_id)]
    assert engine.run_id(run.manifest) == run.run_id


def test_run_id_is_stable_for_identical_inputs():
    assert engine.analyze(SAMPLE).run_id == engine.analyze(SAMPLE).run_id


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda m: m["sbom"].update(digest="0" * 64), id="sbom-digest"),
        pytest.param(lambda m: m["feeds"].update(epss="1" * 64), id="feed-digest"),
        pytest.param(lambda m: m["feeds"].update(kev="2" * 64), id="kev-digest"),
        pytest.param(lambda m: m["vex_documents"].append({"id": "x", "digest": "3" * 64, "statements": 1}), id="vex-doc"),
        pytest.param(lambda m: m["config"].update(today="1999-01-01"), id="config"),
        pytest.param(lambda m: m.update(catalog_version="99.0.0"), id="catalog"),
        pytest.param(lambda m: m.update(analyzer_version="99.0.0"), id="analyzer"),
        pytest.param(lambda m: m.update(seed=4242), id="seed"),
    ],
)
def test_any_manifest_change_changes_the_run_id(run, mutate):
    altered = json.loads(json.dumps(run.manifest))
    mutate(altered)
    assert engine.run_id(altered) != run.run_id


def test_vex_documents_are_recorded_with_their_digests(run):
    doc_path = ROOT / "backend" / "data" / "vex_example_trusted.json"
    digest = hashlib.sha256(doc_path.read_bytes()).hexdigest()
    with_vex = engine.analyze(SAMPLE, vex_documents=[doc_path])
    recorded = {d["digest"] for d in with_vex.manifest["vex_documents"]}
    assert digest in recorded
    assert with_vex.run_id != run.run_id


# ----------------------------------------------------------------- snapshot durability


def test_manifest_is_recorded_beside_the_snapshot(run, tmp_path):
    published = snapshot.publish(run, root=tmp_path)
    assert published.exists()
    archive = tmp_path / "runs" / run.run_id
    assert json.loads((archive / "manifest.json").read_text(encoding="utf-8")) == run.manifest
    assert json.loads((archive / "snapshot.json").read_text(encoding="utf-8"))["run_id"] == run.run_id
    assert json.loads(published.read_text(encoding="utf-8"))["run_id"] == run.run_id


def test_a_failed_write_leaves_the_previous_snapshot_published(run, tmp_path, monkeypatch):
    snapshot.publish(run, root=tmp_path)
    good = (tmp_path / "latest_run.json").read_text(encoding="utf-8")

    class Boom(engine.Run):
        pass

    broken = Boom(run.ds, run.findings, run.apps, run.graph, "f" * 16, run.manifest)
    monkeypatch.setattr(snapshot, "build_document", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")))
    with pytest.raises(RuntimeError):
        snapshot.publish(broken, root=tmp_path)
    assert (tmp_path / "latest_run.json").read_text(encoding="utf-8") == good
    assert not (tmp_path / "runs" / ("f" * 16)).exists()
    assert not list(tmp_path.glob("*.tmp*"))


def test_finished_runs_are_immutable(run, tmp_path):
    snapshot.publish(run, root=tmp_path)
    archive = tmp_path / "runs" / run.run_id / "snapshot.json"
    first = archive.read_text(encoding="utf-8")
    snapshot.publish(run, root=tmp_path)  # same run_id, same content: a no-op, not a rewrite
    assert archive.read_text(encoding="utf-8") == first

    tampered = engine.Run(run.ds, run.findings[:1], run.apps, run.graph, run.run_id, run.manifest)
    with pytest.raises(snapshot.ImmutableRunError):
        snapshot.publish(tampered, root=tmp_path)
    assert archive.read_text(encoding="utf-8") == first


def test_published_snapshot_is_only_visible_after_success(run, tmp_path, monkeypatch):
    calls: list[str] = []
    real_replace = snapshot.os.replace

    def spy(src, dst):
        calls.append("replace")
        return real_replace(src, dst)

    monkeypatch.setattr(snapshot.os, "replace", spy)
    snapshot.publish(run, root=tmp_path)
    assert calls, "publish must land the snapshot with an atomic replace, not an in-place write"


def test_snapshot_read_marks_a_missing_run_as_stale():
    doc = snapshot.read(snapshot.DATA_DIR / "no_such_run.json")
    assert doc["stale"] is True
    assert doc["run_id"] is None
    assert doc["findings"] == []


def test_snapshot_read_is_scope_checked(tmp_path):
    with pytest.raises(security.ScopeError):
        snapshot.read(Path("/etc/passwd"))


def test_every_finding_traces_to_the_run_that_produced_it(run, tmp_path):
    published = snapshot.publish(run, root=tmp_path)
    doc = json.loads(published.read_text(encoding="utf-8"))
    assert doc["run_id"] == run.run_id
    assert doc["manifest_digest"] == hashlib.sha256(
        json.dumps(run.manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    assert doc["analyzer_version"] == engine.ANALYZER_VERSION
