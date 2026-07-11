"""The current run, flattened to one JSON file.

The agent runs as a separate process (the Claude CLI drives an MCP server), so it cannot reach the
API's in-memory run. Writing a snapshot on every analyse/upload keeps the two in step without
standing up a database — and it keeps the agent's tools pure reads over settled facts.
"""
from __future__ import annotations

import json
from pathlib import Path as FsPath

from .engine import Run
from .remediation import plan
from .reporting import build as build_report

PATH = FsPath(__file__).resolve().parent.parent / "data" / "latest_run.json"


def write(run: Run, path: FsPath = PATH) -> FsPath:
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
    doc = {
        "run_id": run.run_id,
        "apps": [a.model_dump() for a in run.apps],
        "findings": findings,
        "remediation": [a.model_dump() for a in plan(run)],
        "report": build_report(run),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def read(path: FsPath = PATH) -> dict:
    if not path.exists():
        return {"run_id": None, "apps": [], "findings": [], "remediation": [], "report": {}}
    return json.loads(path.read_text(encoding="utf-8"))
