"""Publish an immutable, hash-pinned run snapshot.

Analysis happens here, offline, not in a request handler. This script runs the deterministic
engine over a dataset, records a manifest of every input that could change a graded number, and
publishes the result under a run ID that is the SHA-256 of that manifest.

What the manifest buys (PRD v3 B04, gate G5): any number anyone ever reads can be traced back to
the exact bytes that produced it, and two runs with the same ID are the same run by construction.

Usage:
    python scripts/publish_snapshot.py                       # sample_data -> backend/data/published
    python scripts/publish_snapshot.py --data sample_data --out backend/data/published
    python scripts/publish_snapshot.py --check               # verify the committed snapshot still reproduces
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app import engine, published, signals, snapshot  # noqa: E402

ANALYZER_VERSION = "0.3.0"

# Every file whose bytes can change a graded number. Anything not listed here must not be able to.
GRADED_INPUTS = (
    "sbom_dependencies.csv",
    "vulnerability_db.json",
    "applications.json",
    "license_rules.json",
)


def file_digest(path: Path) -> str:
    if not path.is_file():
        return "absent"
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def build_manifest(data_dir: Path) -> dict[str, object]:
    """The canonical record of what went into a run.

    Timestamps are deliberately excluded: a manifest is an input fingerprint, so adding the clock
    would give the same inputs a different run ID on every invocation.
    """
    backend_data = REPO_ROOT / "backend" / "data"
    return {
        "analyzer_version": ANALYZER_VERSION,
        "schema_version": published.SCHEMA_VERSION,
        "dataset": {
            "name": data_dir.name,
            "inputs": {name: file_digest(data_dir / name) for name in GRADED_INPUTS},
        },
        # Which feed files this publication saw. Audit metadata, deliberately outside the run's
        # identity: the engine commits to the signal values it scored against, not to their source,
        # so an untracked 8 MB snapshot on one machine cannot change the run ID. See
        # `signals.feed_sources`.
        "signals": {
            **signals.feed_sources(backend_data),
            "vex": file_digest(backend_data / "vex.json"),
        },
        "runtime": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
        },
        "policy": {
            "scoring": "frozen",
            "vex_suppression": "conservative",
        },
        "engine_content_hash": None,  # filled in after analysis, see publish()
    }


def run_document(data_dir: Path) -> dict[str, object]:
    """The served payload, produced by the existing snapshot serialiser.

    ponytail: written through a temporary file instead of refactoring snapshot.py, which another
    workstream owns this sprint. One extra write, zero merge conflicts.
    """
    run = engine.analyze(str(data_dir))
    with tempfile.TemporaryDirectory() as tmp:
        path = snapshot.write(run, Path(tmp) / "run.json")
        return json.loads(path.read_text(encoding="utf-8"))


def publish(data_dir: Path, out_dir: Path) -> published.PublishedRun:
    document = run_document(data_dir)
    manifest = build_manifest(data_dir)
    manifest["engine_content_hash"] = document.get("run_id")
    record = published.publish(document, manifest, directory=out_dir)

    reports = REPO_ROOT / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "run_manifest.json").write_text(
        json.dumps({"run_id": record.run_id, "manifest": record.manifest}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return record


def check(data_dir: Path, out_dir: Path) -> int:
    """Re-derive the run ID and compare it with what is published. Nonzero on drift."""
    current = published.load_latest(directory=out_dir)
    if current is None:
        print("FAIL: nothing published in", out_dir)
        return 1

    manifest = build_manifest(data_dir)
    manifest["engine_content_hash"] = run_document(data_dir).get("run_id")
    expected = published.manifest_digest(manifest)

    if expected == current.run_id:
        print(f"OK: published run {current.run_id[:12]} reproduces from {data_dir.name}")
        return 0

    print("FAIL: published snapshot does not reproduce")
    print(f"  published: {current.run_id}")
    print(f"  recomputed: {expected}")
    print("  re-run scripts/publish_snapshot.py and commit the result")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish an immutable Ariadne run snapshot")
    parser.add_argument("--data", default=str(REPO_ROOT / "sample_data"), help="dataset directory")
    parser.add_argument("--out", default=str(published.DEFAULT_DIR), help="published snapshot directory")
    parser.add_argument("--check", action="store_true", help="verify reproduction instead of publishing")
    args = parser.parse_args(argv)

    data_dir = Path(args.data).resolve()
    out_dir = Path(args.out).resolve()
    if not data_dir.is_dir():
        print(f"FAIL: dataset directory not found: {data_dir}")
        return 2

    if args.check:
        return check(data_dir, out_dir)

    record = publish(data_dir, out_dir)
    apps = len(record.payload.get("apps", []))
    findings = len(record.payload.get("findings", []))
    print(f"published run {record.run_id}")
    print(f"  engine content hash : {record.manifest['engine_content_hash']}")
    print(f"  apps                : {apps}")
    print(f"  findings            : {findings}")
    print(f"  file                : {record.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
