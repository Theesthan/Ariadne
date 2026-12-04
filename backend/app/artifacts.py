"""Checksummed JSON artifacts for the serverless serving path (standard library only).

Renamed from published.py during the worktree merge: app.published owns immutable run snapshots,
this module owns the derived artifacts (retrieval index, triage scores) that sit beside them.

An artifact is a plain JSON object with a `checksum` field: sha256 of the canonical JSON of every
other field. No pickle, no code execution: loading is `json.loads` plus a hash check.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path as FsPath

PUBLISHED_DIR = FsPath(__file__).resolve().parent.parent / "data" / "published"


class ArtifactError(Exception):
    """Artifact missing, malformed, wrong kind, or failing its checksum."""


def compute_checksum(payload: dict) -> str:
    body = {k: v for k, v in payload.items() if k != "checksum"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def seal(payload: dict) -> dict:
    """Return a new dict with the checksum added; the input is not modified."""
    return {**{k: v for k, v in payload.items() if k != "checksum"}, "checksum": compute_checksum(payload)}


def write_artifact(path: str | FsPath, payload: dict) -> dict:
    sealed = seal(payload)
    dest = FsPath(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_text(json.dumps(sealed, sort_keys=True, separators=(",", ":"), allow_nan=False), encoding="utf-8")
    os.replace(tmp, dest)  # atomic
    return sealed


def read_artifact(path: str | FsPath, *, kind: str, schema_version: int) -> dict:
    p = FsPath(path)
    if not p.exists():
        raise ArtifactError(f"artifact missing: {p.name}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ArtifactError(f"artifact unreadable: {p.name}: {exc}") from exc
    if not isinstance(data, dict) or data.get("checksum") != compute_checksum(data):
        raise ArtifactError(f"artifact checksum mismatch: {p.name}")
    if data.get("kind") != kind or data.get("schema_version") != schema_version:
        raise ArtifactError(f"artifact kind/schema mismatch: {p.name}")
    return data
