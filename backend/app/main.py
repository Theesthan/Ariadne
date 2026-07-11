"""FastAPI surface. Contract frozen in PRD §16 — the frontend depends on it."""
from __future__ import annotations

import os
from pathlib import Path as FsPath

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from . import engine, remediation
from .models import AppRisk, Finding

DATA_DIR = os.environ.get("ARIADNE_DATA", str(FsPath(__file__).resolve().parents[2] / "sample_data"))

app = FastAPI(title="Ariadne", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

RUNS: dict[str, engine.Run] = {}  # ponytail: in-memory. One demo user, one dataset — SQLite buys nothing here.


def current() -> engine.Run:
    """The latest run; analyze on first touch so the dashboard never sees an empty state."""
    if not RUNS:
        run = engine.analyze(DATA_DIR)
        RUNS[run.run_id] = run
        RUNS["latest"] = run
    return RUNS["latest"]


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "model": "templated", "data": FsPath(DATA_DIR).name}


@app.post("/api/analyze")
def analyze() -> dict:
    run = engine.analyze(DATA_DIR)
    RUNS[run.run_id] = run
    RUNS["latest"] = run
    engine.write_predictions(run)
    return {
        "run_id": run.run_id,
        "apps": len(run.apps),
        "dependencies": len(run.findings),
        "findings": len(run.risky()),
    }


@app.get("/api/runs/{run_id}/apps", response_model=list[AppRisk])
def run_apps(run_id: str) -> list[AppRisk]:
    run = RUNS.get(run_id) or current()
    return run.apps


@app.get("/api/apps", response_model=list[AppRisk])
def apps() -> list[AppRisk]:
    return current().apps


@app.get("/api/apps/{app_id}/findings", response_model=list[Finding])
def app_findings(app_id: str, risky_only: bool = True) -> list[Finding]:
    run = current()
    found = run.by_app.get(app_id)
    if found is None:
        raise HTTPException(404, f"unknown app {app_id}")
    items = [f for f in found if f.status != "clean"] if risky_only else found
    return sorted(items, key=lambda f: f.priority, reverse=True)


@app.get("/api/apps/{app_id}/graph")
def app_graph(app_id: str) -> dict:
    run = current()
    if app_id not in run.ds.apps_by_id:
        raise HTTPException(404, f"unknown app {app_id}")
    by_dep = {f.dep_id: f for f in run.by_app.get(app_id, [])}
    sub = engine.graph_mod.app_subgraph(run.graph, app_id)
    nodes = []
    for n, attrs in sub.nodes(data=True):
        f = by_dep.get(n)
        nodes.append(
            {
                "id": n,
                "kind": attrs.get("kind"),
                "name": attrs.get("name"),
                "version": attrs.get("version"),
                "depth": attrs.get("depth", -1),
                "severity": f.severity if f else "none",
                "status": f.status if f else "app",
                "kev": bool(f and f.kev),
                "epss": (f.epss if f else None),
                "risk_score": f.risk_score if f else None,
            }
        )
    return {"app_id": app_id, "nodes": nodes, "edges": [{"source": u, "target": v} for u, v in sub.edges()]}


@app.get("/api/remediation")
def remediation_queue(limit: int = 20) -> list[dict]:
    return [a.model_dump() for a in remediation.plan(current())[:limit]]


@app.get("/api/contagion/{cve_id}")
def contagion(cve_id: str) -> dict:
    """Blast radius of one CVE across the portfolio — the demo hero."""
    run = current()
    hits = [f for f in run.findings if f.cve_id == cve_id and f.status != "clean"]
    if not hits:
        raise HTTPException(404, f"no exposure to {cve_id}")
    return {
        "cve_id": cve_id,
        "apps": sorted({f.app_id for f in hits}),
        "findings": [f.model_dump() for f in hits],
        "worst_severity": max(hits, key=lambda f: f.risk_score).severity,
    }


@app.get("/api/predictions.csv")
def predictions_csv() -> Response:
    path = engine.write_predictions(current())
    return Response(path.read_text(), media_type="text/csv")
