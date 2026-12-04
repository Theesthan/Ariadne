"""Read-only store of published, content-addressed run snapshots.

Ariadne is an analyzer, not a request-time service. The engine runs offline (locally or in CI),
and publishes an immutable snapshot. The deployed API serves that snapshot and never recomputes,
which is why the serverless read path needs no engine, no model and no credentials.

Three properties make serving a snapshot safe, and each one has a test in
`tests/test_published_snapshot.py`:

1. Provenance: the run ID is a SHA-256 over the canonical input manifest, so any served number
   can be traced back to the exact inputs that produced it.
2. Immutability: a published run is never rewritten. A new analysis publishes a new run, and the
   index pointer moves only after the new run is safely on disk.
3. Scope: a run is addressed by a bare 64-character digest and nothing else, so a caller cannot
   escape the published directory by naming a run (OWASP A01).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger("ariadne.published")

SCHEMA_VERSION = 1
INDEX_NAME = "index.json"
RUN_PREFIX = "run_"
DIGEST_RE = re.compile(r"\A[0-9a-f]{64}\Z")

DEFAULT_DIR = Path(__file__).resolve().parents[1] / "data" / "published"


class SnapshotCorrupt(RuntimeError):
    """A run file exists but cannot be parsed. Reported, never guessed around."""


@dataclass(frozen=True)
class PublishedRun:
    """An immutable published run. Frozen because a published run cannot change."""

    run_id: str
    manifest: dict[str, Any]
    payload: dict[str, Any]
    published_at: str
    stale: bool
    path: Path


def _canonical(obj: Any) -> bytes:
    """Canonical JSON: sorted keys, no insignificant whitespace, UTF-8.

    Key order must not change a digest, otherwise the same inputs would produce two run IDs.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def manifest_digest(manifest: Mapping[str, Any] | Any) -> str:
    """SHA-256 over the canonical form of the manifest. This is the run ID."""
    return hashlib.sha256(_canonical(manifest)).hexdigest()


def _validate_run_id(run_id: str) -> str:
    """A run ID is a bare lowercase SHA-256 hex digest. Anything else is rejected.

    This is the only place a caller-supplied string becomes part of a file path, so the check
    is strict rather than sanitising: no stripping, no normalising, no prefix tolerance.
    """
    if not isinstance(run_id, str) or not DIGEST_RE.match(run_id):
        raise ValueError("run_id must be a bare lowercase 64-character SHA-256 hex digest")
    return run_id


def _run_path(run_id: str, directory: Path) -> Path:
    return directory / f"{RUN_PREFIX}{run_id}.json"


def _write_atomic(path: Path, data: bytes) -> None:
    """Write via a temporary file in the same directory, then replace.

    A reader must never observe a half-written run or index.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".json")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _read_json(path: Path) -> dict[str, Any]:
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SnapshotCorrupt(f"{path.name} is not readable JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise SnapshotCorrupt(f"{path.name} does not contain a JSON object")
    return parsed


def publish(
    payload: Mapping[str, Any],
    manifest: Mapping[str, Any],
    *,
    directory: Path | str = DEFAULT_DIR,
    status: str = "ok",
) -> PublishedRun:
    """Publish a run snapshot and move the index pointer to it.

    Returns the published run. Publishing identical inputs twice is a no-op: the run ID is the
    manifest digest, so the second call finds its own file already on disk and leaves it alone.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a JSON object")
    if not isinstance(manifest, Mapping):
        raise TypeError("manifest must be a JSON object")

    directory = Path(directory)
    run_id = manifest_digest(manifest)
    path = _run_path(run_id, directory)
    published_at = datetime.now(UTC).isoformat(timespec="seconds")

    record = {
        "schema_version": SCHEMA_VERSION,
        "run_id": run_id,
        "manifest": dict(manifest),
        "payload": dict(payload),
    }

    if path.exists():
        # Immutable: same digest means same inputs, so the file on disk is already correct.
        log.info("run %s already published, leaving it untouched", run_id[:12])
    else:
        _write_atomic(path, _canonical(record))
        log.info("published run %s to %s", run_id[:12], path.name)

    # The index moves last, so a failed publish leaves the previous run serving.
    _write_atomic(
        directory / INDEX_NAME,
        _canonical(
            {
                "schema_version": SCHEMA_VERSION,
                "run_id": run_id,
                "status": status,
                "published_at": published_at,
                "payload_digest": manifest_digest(payload),
                "file": path.name,
            }
        ),
    )

    return PublishedRun(
        run_id=run_id,
        manifest=dict(manifest),
        payload=dict(payload),
        published_at=published_at,
        stale=status != "ok",
        path=path,
    )


def load(run_id: str, *, directory: Path | str = DEFAULT_DIR, stale: bool = False) -> PublishedRun | None:
    """Load one published run by ID. Returns None when that run is not published here."""
    run_id = _validate_run_id(run_id)
    directory = Path(directory)
    path = _run_path(run_id, directory)
    if not path.is_file():
        return None

    record = _read_json(path)
    if record.get("run_id") != run_id:
        raise SnapshotCorrupt(f"{path.name} declares a different run_id than its filename")

    manifest = record.get("manifest")
    payload = record.get("payload")
    if not isinstance(manifest, dict) or not isinstance(payload, dict):
        raise SnapshotCorrupt(f"{path.name} is missing its manifest or payload object")

    return PublishedRun(
        run_id=run_id,
        manifest=manifest,
        payload=payload,
        published_at=str(record.get("published_at", "")),
        stale=stale,
        path=path,
    )


def load_latest(*, directory: Path | str = DEFAULT_DIR) -> PublishedRun | None:
    """Load the run the index points at, or None when nothing is published.

    A dangling index (pointer present, file gone) is a missing snapshot, not an error: the API
    degrades to an explicit empty state rather than inventing one.
    """
    directory = Path(directory)
    index_path = directory / INDEX_NAME
    if not index_path.is_file():
        return None

    index = _read_json(index_path)
    run_id = index.get("run_id")
    if not isinstance(run_id, str) or not DIGEST_RE.match(run_id):
        log.warning("published index has no usable run_id")
        return None

    stale = index.get("status") != "ok"
    run = load(run_id, directory=directory, stale=stale)
    if run is None:
        log.warning("published index points at missing run %s", run_id[:12])
    return run


def available(*, directory: Path | str = DEFAULT_DIR) -> bool:
    """True when a published run can be served from this directory."""
    try:
        return load_latest(directory=directory) is not None
    except SnapshotCorrupt:
        return False
