"""The evidence surface: reachability traces, scoped source excerpts, advisory layers.

Kept in its own router rather than in `main.py` so the deterministic portfolio API and the
code-evidence API stay separable, and so the three advisory layers (reachability, retrieval,
triage) are wired in exactly one place.

The honesty rules of PRD v3 B03 are enforced here, not just documented:

* An application with an SBOM but no bound source snapshot is `UNKNOWN` with a reason. It is
  never `NOT_OBSERVED`, because "we did not look" is not "we looked and found nothing".
* The advisory layers announce that they are advisory. Nothing on this router can change a
  graded number: every one of them reads, none of them scores.
* A caller names an application, never a path. The only user-supplied path is the excerpt path,
  and it is resolved inside the bound snapshot or rejected (OWASP A01).
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query

log = logging.getLogger("ariadne.evidence")

router = APIRouter()

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ROOT = REPO_ROOT / "sample_data" / "repos"

#: An excerpt is context for a trace, not a file viewer.
EXCERPT_RADIUS = 12
EXCERPT_MAX_LINES = 40
EXCERPT_MAX_BYTES = 256_000
ALLOWED_SUFFIXES = frozenset({".py"})


# ---------------------------------------------------------------------------------------------
# bound source snapshots
# ---------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _bindings() -> dict[str, dict[str, Any]]:
    """Applications whose source is bound for analysis, keyed by app_id.

    These are the authored fixture families. They carry real advisories with real affected
    version ranges, over source trees written to exercise one resolver behaviour each, and they
    are parsed, never executed.
    """
    found: dict[str, dict[str, Any]] = {}
    if not FIXTURE_ROOT.is_dir():
        return found
    for manifest in sorted(FIXTURE_ROOT.glob("*/fixture.json")):
        try:
            spec = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("skipping unreadable fixture manifest %s: %s", manifest.name, exc)
            continue
        app_id = spec.get("app_id")
        source = manifest.parent / str(spec.get("source_root", "src"))
        if not app_id or not source.is_dir():
            continue
        found[app_id] = {"spec": spec, "source": source.resolve(), "family": manifest.parent.name}
    return found


@lru_cache(maxsize=32)
def _report_for(app_id: str):
    """Run the reachability engine once per bound application and keep the report.

    Analysis is deterministic over a fixed source tree, so caching changes nothing except how
    often the work happens.
    """
    from .ast_reachability import analyze_reachability

    binding = _bindings()[app_id]
    spec = binding["spec"]
    return analyze_reachability(
        str(binding["source"]),
        spec.get("sbom_occurrences") or [],
        spec.get("advisories") or [],
        app_id=app_id,
        module_map=spec.get("module_map") or {},
        declared_entrypoints=tuple(spec.get("entrypoints") or ()),
    )


def _known_portfolio_app(app_id: str) -> bool:
    from .main import current

    return any(a.app_id == app_id for a in current().apps)


def _current_run_id() -> str:
    from .main import current

    return current().run_id


def _resolve_run(run_id: str) -> str:
    """A run-scoped trace answers for that run or 404s. It never substitutes the current one.

    Reachability is deterministic over a fixed source tree, so a held run's trace is the same
    trace. What must not happen is a citation to a run this instance does not hold quietly
    resolving to today's evidence under today's ID.
    """
    from .main import _run_or_404, current

    current()  # ensure the first run exists before deciding this one is unknown
    return _run_or_404(run_id).run_id


def _unknown_trace(app_id: str, cve_id: str | None, reason: str) -> dict[str, Any]:
    """The shape a caller gets when there is nothing to show, with the reason why."""
    return {
        "run_id": _current_run_id(),
        "app_id": app_id,
        "cve_id": cve_id,
        "package_occurrence_id": None,
        "status": "UNKNOWN",
        "paths": [],
        "mapping_evidence": [],
        "coverage": None,
        "unresolved_reasons": [reason],
        "vex_conflict": None,
        "truncated": False,
        "analysis": "not_run" if reason == "no_source_snapshot_bound" else "incomplete",
    }


def _dump(obj: Any) -> Any:
    return obj.model_dump() if hasattr(obj, "model_dump") else obj


def _trace(app_id: str, cve_id: str | None, occurrence_id: str | None) -> dict[str, Any]:
    bindings = _bindings()

    if app_id not in bindings:
        if _known_portfolio_app(app_id):
            # The honest answer: this application's SBOM is analysed, its source is not bound.
            return _unknown_trace(app_id, cve_id, "no_source_snapshot_bound")
        raise HTTPException(404, f"unknown application {app_id}")

    report = _report_for(app_id)
    trace = None
    if cve_id:
        if occurrence_id:
            trace = report.trace_for(cve_id, occurrence_id)
        else:
            for occurrence in bindings[app_id]["spec"].get("sbom_occurrences") or []:
                trace = report.trace_for(cve_id, occurrence.get("occurrence_id"))
                if trace is not None:
                    break
    if trace is None:
        return _unknown_trace(app_id, cve_id, "no_symbol_mapping_for_advisory")

    envelope = _dump(trace)
    envelope.setdefault("unresolved_reasons", [])
    envelope["run_id"] = _current_run_id()
    envelope["coverage"] = _dump(getattr(report, "coverage", None))
    envelope.setdefault("vex_conflict", None)
    envelope.setdefault("truncated", bool(getattr(report, "truncated", False)))
    envelope["analyzer_version"] = getattr(report, "analyzer_version", None)
    return envelope


# ---------------------------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------------------------

@router.get("/api/reachability/sources")
def reachability_sources() -> list[dict[str, Any]]:
    """Which applications have source bound, and what each family demonstrates."""
    return [
        {
            "app_id": app_id,
            "family": binding["family"],
            "description": binding["spec"].get("description", ""),
            "notice": binding["spec"].get("notice", ""),
            "advisories": [a.get("advisory_id") for a in binding["spec"].get("advisories") or []],
            "cases": len(binding["spec"].get("cases") or []),
        }
        for app_id, binding in sorted(_bindings().items())
    ]


@router.get("/api/reachability")
def reachability(
    app_id: str = Query(..., min_length=1, max_length=64),
    cve_id: str | None = Query(None, max_length=64),
    occurrence_id: str | None = Query(None, max_length=128),
    run_id: str | None = Query(None, max_length=64),
) -> dict[str, Any]:
    """Code-level reachability evidence for one application and advisory."""
    return _trace(app_id, cve_id, occurrence_id)


@router.get("/api/runs/{run_id}/reachability")
def reachability_for_run(
    run_id: str,
    app_id: str = Query(..., min_length=1, max_length=64),
    cve_id: str | None = Query(None, max_length=64),
    occurrence_id: str | None = Query(None, max_length=128),
) -> dict[str, Any]:
    """The run-scoped form from the PRD. Published runs are immutable, so this is a pure read."""
    held = _resolve_run(run_id)
    return {**_trace(app_id, cve_id, occurrence_id), "run_id": held}


@router.get("/api/evidence/{app_id}")
def evidence_excerpt(
    app_id: str,
    path: str = Query(..., max_length=256),
    line: int = Query(1, ge=1, le=1_000_000),
) -> dict[str, Any]:
    """A bounded source excerpt from a bound snapshot.

    The path is the one piece of caller-supplied filesystem input in the product, so it is
    resolved and then checked to still be inside the snapshot. Rejection is the default:
    traversal, absolute paths, symlinks, unexpected suffixes and oversize files all fail.
    """
    binding = _bindings().get(app_id)
    if binding is None:
        raise HTTPException(404, f"no source snapshot bound for {app_id}")

    root: Path = binding["source"]
    candidate = Path(path)
    if candidate.is_absolute() or ".." in candidate.parts or candidate.drive:
        raise HTTPException(400, "path must be relative to the bound snapshot")

    # Reject a symlink before resolving. Path.resolve() follows links, so a check on the resolved
    # path would always be False and would read as a control while doing nothing.
    target = root / candidate
    if target.is_symlink():
        raise HTTPException(400, "symlinks are not served from the bound snapshot")

    # This is the control that actually holds: a link or a component that points outside the
    # snapshot resolves outside it, and is rejected here.
    resolved = target.resolve()
    if not resolved.is_relative_to(root):
        raise HTTPException(400, "path escapes the bound snapshot")
    if not resolved.is_file():
        raise HTTPException(404, "no such file in the bound snapshot")
    if resolved.suffix not in ALLOWED_SUFFIXES:
        raise HTTPException(400, f"unsupported file type {resolved.suffix}")
    if resolved.stat().st_size > EXCERPT_MAX_BYTES:
        raise HTTPException(413, "file too large to excerpt")

    text = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, line - EXCERPT_RADIUS)
    end = min(len(text), start + EXCERPT_MAX_LINES - 1)
    return {
        "app_id": app_id,
        "path": candidate.as_posix(),
        "start_line": start,
        "end_line": end,
        "focus_line": line,
        "lines": [{"n": n, "text": text[n - 1]} for n in range(start, end + 1)],
        "truncated": end < len(text),
    }


@router.get("/api/ml/triage")
def triage(
    app_id: str = Query(..., min_length=1, max_length=64),
    dep_id: str | None = Query(None, max_length=128),
) -> dict[str, Any]:
    """Structural triage proxy. Advisory only, and it says so in its own response.

    This is not an exploitability probability. The label it was built against is a triage proxy,
    and when the evidence does not support a trained-model claim it serves no scores at all.
    """
    from . import ml_exploitability

    payload = ml_exploitability.advisory_for(app_id, dep_id or "", path=ml_exploitability.DEFAULT_ARTIFACT)
    return {
        "advisory": True,
        "policy_authority": False,
        "output": "triage_score",
        "graded_numbers": "deterministic",
        **(payload if isinstance(payload, dict) else {"available": False}),
    }


@router.get("/api/retrieval")
def retrieval(
    q: str = Query(..., min_length=2, max_length=400),
    app_id: str | None = Query(None, max_length=64),
) -> dict[str, Any]:
    """Hybrid lexical and statistical retrieval over the code corpus. Advisory only.

    Authorisation is applied before retrieval, not after: an unknown scope is refused rather
    than silently widened to everything.
    """
    from . import code_rag

    status = code_rag.load_index_or_status()
    if not status.get("available"):
        return {"available": False, "reason": status.get("reason", "index not published")}

    index = status["index"]
    scopes = sorted(index.get("apps") or [])
    if app_id is not None:
        if app_id not in scopes:
            raise HTTPException(404, f"unknown retrieval scope {app_id}")
        allowed = [app_id]
    else:
        allowed = scopes

    retriever = code_rag.Retriever(index)
    answer = code_rag.answer(retriever, q, app_ids=allowed, run_id=_current_run_id())
    return {
        "available": True,
        "advisory": True,
        "graded_numbers": "deterministic",
        "run_id": _current_run_id(),
        **(answer if isinstance(answer, dict) else {}),
    }
