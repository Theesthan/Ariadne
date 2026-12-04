"""The current run, flattened to one JSON file, plus the archive that makes it auditable.

The agent runs as a separate process (the Claude CLI drives an MCP server), so it cannot reach the
API's in-memory run. Writing a snapshot on every analyse/upload keeps the two in step without
standing up a database, and it keeps the agent's tools pure reads over settled facts.

Durability rules (PRD v2 A04):
  * every write is atomic: a temp file in the same directory, then `os.replace`;
  * a finished run is immutable: re-publishing the same run ID with different content is an error;
  * the published pointer moves only after the archive write succeeded, so a crash mid-publish
    leaves the previous successful snapshot exactly where it was.
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path as FsPath

from . import engine, security
from .engine import Run
from .remediation import plan
from .reporting import build as build_report

DATA_DIR = FsPath(__file__).resolve().parent.parent / "data"
PATH = DATA_DIR / "latest_run.json"
RUNS_DIRNAME = "runs"

EMPTY: dict = {
    "run_id": None,
    "apps": [],
    "findings": [],
    "remediation": [],
    "report": {},
    "manifest": {},
    "stale": True,
}


class ImmutableRunError(RuntimeError):
    """A finished run was asked to change. Runs are evidence; evidence does not get edited."""


def build_document(run: Run) -> dict:
    """Pure: the whole snapshot as plain JSON types. Raises before anything is written on disk."""
    findings = [
        {
            "dep_id": f.dep_id,
            "app_id": f.app_id,
            "component": f"{f.library_name}@{f.version}",
            "library": f.library_name,
            "version": f.version,
            "purl": f.purl,
            "type": f.dependency_type,
            "depth": f.depth,
            "status": f.status,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "priority": f.priority,
            "cve": f.cve_id,
            "cvss": f.cvss,
            "epss": f.epss,
            "kev": f.kev,
            "vex": f.vex,
            "vex_conflict": f.vex_conflict,
            "vex_suppressed": f.vex_suppressed,
            "vex_reasons": list(f.vex_reasons),
            "reachability": f.reachability,
            "patch_available": f.patch_available,
            "fixed_version": f.fixed_version,
            "cwe": f.cwe,
            "license": f.license,
            "license_category": f.license_category,
            "staleness_days": f.staleness_days,
            "path": [f.app_id, *(f.paths[0].labels if f.paths else [])],
            "explanation": f.explanation,
        }
        for f in run.findings
    ]
    return {
        "run_id": run.run_id,
        "analyzer_version": engine.ANALYZER_VERSION,
        "manifest_digest": engine.manifest_digest(run.manifest),
        "manifest": run.manifest,
        "apps": [a.model_dump() for a in run.apps],
        "findings": findings,
        "remediation": [a.model_dump() for a in plan(run)],
        "report": build_report(run),
        "stale": False,
    }


def _write_atomic(path: FsPath, text: str) -> FsPath:
    """Same-directory temp file then `os.replace`: a reader sees the old file or the new one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        # os.replace, not Path.replace: same syscall, and the module-level name is the seam the
        # provenance test patches to prove the publish really is one atomic rename.
        os.replace(tmp, path)  # noqa: PTH105
    except BaseException:
        FsPath(tmp).unlink(missing_ok=True)
        raise
    return path


def evidence_core(doc: dict) -> str:
    """The part of a snapshot that *is* the evidence, canonicalised.

    Presentation fields (the report's render date) are deliberately excluded: two publishes of one
    run on either side of midnight are the same evidence, and immutability is about evidence.
    """
    core = {k: doc.get(k) for k in ("run_id", "manifest_digest", "manifest", "apps", "findings", "remediation")}
    return json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def archive(run: Run, doc: dict, *, root: FsPath) -> FsPath:
    """Write runs/<run_id>/{snapshot,manifest}.json once. Identical evidence re-published is a no-op."""
    body = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    folder = root / RUNS_DIRNAME / security.safe_component(run.run_id, field="run_id")
    existing = folder / "snapshot.json"
    if existing.exists():
        if evidence_core(json.loads(existing.read_text(encoding="utf-8"))) != evidence_core(doc):
            raise ImmutableRunError(
                f"run {run.run_id} is already published with different content: "
                "a run ID is a digest of its inputs, so this means the manifest is incomplete"
            )
        return folder
    _write_atomic(existing, body)
    _write_atomic(folder / "manifest.json", json.dumps(run.manifest, indent=2, sort_keys=True))
    return folder


def publish(run: Run, *, root: FsPath | None = None) -> FsPath:
    """Archive the run, then move the published pointer. Nothing is visible until both succeed."""
    base = DATA_DIR if root is None else FsPath(root)
    doc = build_document(run)  # may raise: then nothing at all has been written
    archive(run, doc, root=base)
    return _write_atomic(base / PATH.name, json.dumps(doc))


def write(run: Run, path: FsPath = PATH) -> FsPath:
    """v1 entry point, kept so existing callers keep working."""
    return publish(run, root=FsPath(path).parent)


def read(path: FsPath = PATH) -> dict:
    """Read the published snapshot. Scope-checked, and a missing run reads as explicitly stale."""
    target = security.ensure_within(DATA_DIR, path)
    if not target.exists():
        return dict(EMPTY)
    doc = json.loads(target.read_text(encoding="utf-8"))
    return {**EMPTY, **doc, "stale": bool(doc.get("stale", False))}


def read_run(run_id: str, *, root: FsPath | None = None) -> dict:
    """One archived run by ID. Immutable, so this is the citable form of any past answer."""
    base = DATA_DIR if root is None else FsPath(root)
    safe = security.safe_component(run_id, field="run_id")
    target = security.ensure_within(base, base / RUNS_DIRNAME / safe / "snapshot.json")
    if not target.exists():
        return dict(EMPTY)
    return {**EMPTY, **json.loads(target.read_text(encoding="utf-8"))}
