"""FastAPI surface. Contract frozen in PRD §16: the frontend depends on it.

Every route here treats its caller as hostile: path and query parameters go through
`security.safe_component`, page sizes are bounded, the upload path validates before the engine ever
sees a byte, and the edge middleware adds CORS to named origins, a per-client rate limit, a body
size cap, security headers and a structured access log. See docs/THREAT_MODEL.md.
"""
from __future__ import annotations

import json
import os
from pathlib import Path as FsPath

from fastapi import Body, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, Response, StreamingResponse

from . import (
    agent,
    copilot,
    cyclonedx,
    deployment,
    engine,
    ml,
    narrative,
    policy,
    remediation,
    reporting,
    security,
    snapshot,
)
from .models import AppRisk, Finding

DATA_DIR = os.environ.get("ARIADNE_DATA", str(FsPath(__file__).resolve().parents[2] / "sample_data"))

app = FastAPI(title="Ariadne", version="0.2.0")
security.install(app)

from .routes_evidence import router as evidence_router  # noqa: E402  (after app construction)

app.include_router(evidence_router)

RUNS: dict[str, engine.Run] = {}  # ponytail: in-memory. One demo user, one dataset: SQLite buys nothing here.
STALE = False  # true when we are serving the previous successful run because a re-analysis failed

security.set_run_id_provider(lambda: RUNS["latest"].run_id if "latest" in RUNS else None)


def _ident(value: str, field: str) -> str:
    """Path and query identifiers are allowlisted, so no route can be pointed at the filesystem."""
    try:
        return security.safe_component(value, field=field)
    except security.ScopeError as e:
        raise HTTPException(400, str(e)) from e


def refresh() -> engine.Run:
    """Re-analyse. On failure keep serving the previous successful run, explicitly marked stale."""
    global STALE  # noqa: PLW0603 - one process-wide service state flag
    try:
        run = engine.analyze(DATA_DIR)
    except Exception as e:  # fail closed: a stale truth beats a fresh invention
        if "latest" in RUNS:
            STALE = True
            return RUNS["latest"]
        raise HTTPException(503, "engine unavailable: no previous successful snapshot to serve (stale)") from e
    STALE = False
    return _publish(run)


def current() -> engine.Run:
    """The latest run; analyze on first touch so the dashboard never sees an empty state."""
    return RUNS.get("latest") or refresh()


def _publish(run: engine.Run) -> engine.Run:
    """One place where a run becomes 'current': and where the agent's snapshot is refreshed."""
    snapshot.publish(run)  # archive first: the pointer only moves once the evidence is on disk
    RUNS[run.run_id] = run
    RUNS["latest"] = run
    return run


@app.get("/api/health")
def health() -> dict:
    if deployment.ai_paused():
        model = "paused"
    elif agent.available():
        model = f"agent · claude/{agent.MODEL}"
    elif narrative.ollama_available():
        model = f"ollama:{narrative.MODEL}"
    else:
        model = "grounded"
    return {
        "status": "ok",
        "model": model,
        "data": FsPath(DATA_DIR).name,
        "posture": deployment.posture(),
    }


@app.get("/api/health/live")
def health_live() -> dict:
    """Process liveness only. No engine work, no disk, no model."""
    return {"status": "live", "analyzer_version": engine.ANALYZER_VERSION}


@app.get("/api/health/ready")
def health_ready() -> JSONResponse:
    """Readiness: can we serve deterministic answers? An LLM is never part of that question."""
    checks = {"data": FsPath(DATA_DIR).is_dir(), "vex_policy": False, "snapshot": False}
    try:
        checks["vex_policy"] = bool(policy.load_policy().policy_version)
    except Exception:
        checks["vex_policy"] = False
    try:
        checks["snapshot"] = bool(current().run_id)
    except Exception:
        checks["snapshot"] = False
    ready = all(checks.values())
    return JSONResponse(
        {"ready": ready, "stale": STALE, "checks": checks, "analyzer_version": engine.ANALYZER_VERSION},
        status_code=200 if ready else 503,
    )


def _reject_if_readonly(action: str) -> None:
    """Writes are a posture decision, not a code decision.

    On the public deployment `ARIADNE_READONLY=1`, so re-analysis and SBOM upload answer with an
    explicit 503 rather than failing somewhere deeper in the parser. Accepting arbitrary archives
    into a function anyone can reach is the integrity risk the threat model names, and the demo
    does not need it. Locally the feature is untouched.
    """
    if deployment.readonly():
        raise HTTPException(
            503,
            f"{action} is disabled: this deployment is read-only over a published run snapshot. "
            "Run Ariadne locally to analyse your own SBOM.",
        )


@app.post("/api/analyze")
def analyze() -> dict:
    _reject_if_readonly("re-analysis")
    run = refresh()
    engine.write_predictions(run)
    return {
        "run_id": run.run_id,
        "stale": STALE,
        "apps": len(run.apps),
        "dependencies": len(run.findings),
        "findings": len(run.risky()),
    }


@app.get("/api/runs/{run_id}/apps", response_model=list[AppRisk])
def run_apps(run_id: str) -> list[AppRisk]:
    run = RUNS.get(_ident(run_id, "run_id")) or current()
    return run.apps


@app.get("/api/apps", response_model=list[AppRisk])
def apps() -> list[AppRisk]:
    return current().apps


@app.get("/api/summary")
def summary() -> dict:
    """Portfolio KPIs for the overview board."""
    run = current()
    risky = run.risky()
    return {
        "run_id": run.run_id,
        "stale": STALE,
        "apps": len(run.apps),
        "dependencies": len(run.findings),
        "findings": len(risky),
        "kev": sum(1 for f in risky if f.kev),
        "critical": sum(1 for f in risky if f.severity == "critical"),
        "transitive": sum(1 for f in risky if f.status == "transitive_vuln"),
        "license_conflicts": sum(1 for f in risky if f.status == "license_conflict"),
        "unmaintained": sum(1 for f in risky if f.status == "unmaintained"),
        "exploitable": sum(1 for f in risky if (f.epss or 0) >= 0.088),
        "vex_conflicts": sum(1 for f in risky if f.vex_conflict),
        "vex_suppressed": sum(1 for f in run.findings if f.vex_suppressed),
        "portfolio_risk": round(sum(a.risk_score for a in run.apps) / max(1, len(run.apps)), 1),
        "max_depth": max((f.depth for f in risky), default=0),
    }


@app.get("/api/apps/{app_id}/findings", response_model=list[Finding])
def app_findings(app_id: str, risky_only: bool = True) -> list[Finding]:
    run = current()
    found = run.by_app.get(_ident(app_id, "app_id"))
    if found is None:
        raise HTTPException(404, f"unknown app {app_id}")
    items = [f for f in found if f.status != "clean"] if risky_only else found
    return sorted(items, key=engine.scoring.finding_order, reverse=True)


@app.get("/api/findings/{dep_id}/narrative")
def finding_narrative(dep_id: str, llm: bool = True) -> dict:
    """Grounded narrative for one finding. Never a graded number: the model may only phrase facts.

    With the AI surface paused, this does not fail. It drops to the templated explanation, which
    needs no model and states the same facts, because the narrative was never the source of them.
    """
    run = current()
    f = next((x for x in run.findings if x.dep_id == dep_id), None)
    if f is None:
        raise HTTPException(404, f"unknown dependency {dep_id}")
    use_llm = llm and not deployment.ai_paused()
    return narrative.explain(f, use_llm=use_llm).model_dump()


def _sse(event: dict) -> str:
    return f"data: {json.dumps(event)}\n\n"


@app.post("/api/copilot")
def copilot_stream(question: str = Body(..., embed=True), mode: str = Body("auto", embed=True)) -> StreamingResponse:
    """Streaming analyst Q&A.

    mode=agent      → the Claude CLI tool-calling agent (your subscription; it queries the engine's
                      MCP tools and can answer anything).
    mode=grounded   → deterministic retrieval, instant, no model.
    mode=auto       → agent when the CLI is available, otherwise grounded.
    Either way the numbers come from the deterministic engine; the model never computes one.
    """
    run = current()
    if len(question) > 600:
        raise HTTPException(413, "question too long")
    paused = deployment.ai_paused()
    use_agent = not paused and (mode == "agent" or (mode == "auto" and agent.available()))

    # UI intents ("take me to…", "detonate log4j-core") resolve deterministically and instantly:
    # the dock executes the action; no model round-trip for navigation.
    act = copilot.detect_action(run, question)
    if act:
        def act_gen():
            yield _sse({"type": "text", "text": act["say"]})
            yield _sse({"type": "action", "name": act["action"], "href": act["href"]})
            yield _sse({"type": "done", "cached": False, "cost_usd": 0.0, "grounded": True})

        return StreamingResponse(act_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    if paused:
        # A designed state, not an error path: navigation intents above still work, question
        # answering does not, and the deterministic findings are untouched either way.
        def paused_gen():
            yield _sse(
                {
                    "type": "paused",
                    "message": deployment.PAUSED_MESSAGE,
                    "detail": deployment.PAUSED_DETAIL,
                }
            )
            yield _sse({"type": "done", "cached": False, "cost_usd": 0.0, "grounded": True, "paused": True})

        return StreamingResponse(paused_gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    def gen():
        if use_agent:
            try:
                for ev in agent.stream(question, run_id=run.run_id):
                    yield _sse(ev)
                return
            except Exception as e:  # CLI missing, unauthenticated, timed out: the demo must not die
                yield _sse({"type": "tool", "name": "fallback", "args": {"reason": str(e)[:120]}})
        for chunk in copilot.stream(run, question):
            yield _sse({"type": "text", "text": chunk})
        yield _sse({"type": "done", "cached": False, "cost_usd": 0.0, "grounded": True})

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.get("/api/ai/status")
def ai_status() -> dict:
    """Which brain is answering, and what it costs."""
    if deployment.ai_paused():
        return {
            "state": "paused",
            "message": deployment.PAUSED_MESSAGE,
            "detail": deployment.PAUSED_DETAIL,
            "agent": {"available": False, "model": None, "tools": [], "cached_answers": 0, "spent_usd": 0.0},
            "ollama": {"available": False, "model": None},
            "fallback": "deterministic engine (graded numbers are unaffected)",
            "posture": deployment.posture(),
        }
    cache = agent._load_cache()
    return {
        "state": "live",
        "agent": {
            "available": agent.available(),
            "model": agent.MODEL,
            "tools": list(agent.TOOL_NAMES),
            "cached_answers": len(cache),
            "spent_usd": round(sum(v.get("cost_usd", 0.0) for v in cache.values()), 4),
        },
        "ollama": {"available": narrative.ollama_available(), "model": narrative.MODEL},
        "fallback": "grounded retrieval (deterministic, no model)",
    }


@app.get("/api/apps/{app_id}/graph")
def app_graph(app_id: str) -> dict:
    run = current()
    app_id = _ident(app_id, "app_id")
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
def remediation_queue(limit: int = Query(20, ge=1, le=200)) -> list[dict]:
    return [a.model_dump() for a in remediation.plan(current())[:limit]]


@app.get("/api/contagion/{target}")
def contagion(target: str) -> dict:
    """Blast radius of one CVE *or* one library across the portfolio: the demo hero.

    Library scope matters: a portfolio shares *components*, and different apps often pin
    different vulnerable versions of the same library (each with its own CVE).
    """
    run = current()
    key = _ident(target.strip(), "target")
    hits = [f for f in run.risky() if f.cve_id == key]
    scope = "cve"
    if not hits:
        hits = [f for f in run.risky() if f.library_name.lower() == key.lower()]
        scope = "library"
    if not hits:
        raise HTTPException(404, f"no exposure to {key}")
    return {
        "target": key,
        "scope": scope,
        "apps": sorted({f.app_id for f in hits}),
        "cves": sorted({f.cve_id for f in hits if f.cve_id}),
        "findings": [f.model_dump() for f in hits],
        "worst_severity": max(hits, key=lambda f: f.risk_score).severity,
        "total_risk": round(sum(f.risk_score for f in hits), 1),
    }


@app.get("/api/contagion")
def contagion_targets(limit: int = Query(10, ge=1, le=200)) -> list[dict]:
    """Ranked blast-radius candidates: what the Contagion view offers to detonate."""
    run = current()
    by_lib: dict[str, list] = {}
    for f in run.risky():
        if f.status in ("vulnerable", "transitive_vuln"):
            by_lib.setdefault(f.library_name, []).append(f)
    out = [
        {
            "target": lib,
            "scope": "library",
            "apps": sorted({f.app_id for f in fs}),
            "cves": sorted({f.cve_id for f in fs if f.cve_id}),
            "kev": any(f.kev for f in fs),
            "total_risk": round(sum(f.risk_score for f in fs), 1),
        }
        for lib, fs in by_lib.items()
    ]
    out.sort(key=lambda r: (r["kev"], len(r["apps"]), r["total_risk"]), reverse=True)
    return out[:limit]


@app.post("/api/upload")
async def upload_sbom(file: UploadFile = File(...)) -> dict:
    """Ingest a real CycloneDX/SPDX SBOM, fold it into the portfolio, and re-analyse.

    The file is hostile data until proven otherwise: size, content type, archive magic bytes,
    encoding, nesting depth, component count and every embedded file path are checked *before* the
    parser runs. Same graph, same matcher, same deterministic score once it is through.
    """
    _reject_if_readonly("SBOM upload")
    cfg = security.CONFIG
    raw = await file.read(cfg.max_upload_bytes + 1)
    try:
        doc = security.validate_sbom_bytes(raw, filename=file.filename, content_type=file.content_type, config=cfg)
    except security.UploadRejected as e:
        raise HTTPException(e.status_code, e.detail) from e

    app_id = security.safe_app_slug(file.filename)
    name = app_id.removeprefix("sbom-") or "uploaded"
    try:
        application, deps = cyclonedx.parse(doc, app_id, name)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not deps:
        raise HTTPException(400, "SBOM contained no components")
    if len(deps) > cfg.max_components:
        raise HTTPException(413, f"SBOM resolved {len(deps)} components: limit is {cfg.max_components}")

    run = current()
    run.ds.apps = [a for a in run.ds.apps if a.app_id != app_id] + [application]
    run.ds.deps = [d for d in run.ds.deps if d.app_id != app_id] + deps
    run.ds.apps_by_id = {a.app_id: a for a in run.ds.apps}
    run.ds.deps_by_id = {d.dep_id: d for d in run.ds.deps}

    fresh = _publish(engine.analyze_dataset(run.ds))
    uploaded = [f for f in fresh.risky() if f.app_id == app_id]
    return {
        "run_id": fresh.run_id,
        "app_id": app_id,
        "format": cyclonedx.detect(doc),
        "components": len(deps),
        "max_depth": max((d.depth for d in deps), default=0),
        "findings": len(uploaded),
        "kev": sum(1 for f in uploaded if f.kev),
    }


@app.get("/api/vex/export")
def vex_export() -> dict:
    """This run's position in OpenVEX terms: `under_investigation` unless evidence says otherwise.

    `not_affected` needs a trusted, in-date, version-matched statement *and* a recorded review;
    `affected` needs a verified path plus an action. Automated absence alone exports as unknown.
    """
    run = current()
    doc = policy.to_openvex(engine.vex_exports(run), run_id=run.run_id)
    errors = policy.validate_openvex(doc)
    if errors:  # never publish a document we would reject on the way in
        raise HTTPException(500, f"refusing to emit a non-conformant OpenVEX document: {errors[0]}")
    return doc


@app.get("/api/vex/policy")
def vex_policy() -> dict:
    """The trust model in force, so a reviewer can see why a statement was or was not acted on."""
    run = current()
    return {
        "run_id": run.run_id,
        "policy": policy.load_policy().fingerprint(),
        "reason_codes": sorted(v for k, v in vars(policy.R).items() if not k.startswith("_") and isinstance(v, str)),
        "conflicts": [
            {"dep_id": f.dep_id, "cve": f.cve_id, "purl": f.purl, "reasons": f.vex_reasons}
            for f in run.findings
            if f.vex_conflict
        ],
        "suppressed": [
            {"dep_id": f.dep_id, "cve": f.cve_id, "purl": f.purl, "reasons": f.vex_reasons}
            for f in run.findings
            if f.vex_suppressed
        ],
    }


@app.get("/api/ml/insight")
def ml_insight() -> dict:
    """The classifier's held-out score, what it learned, and the components it suspects.
    Advisory only: `predictions.csv` stays deterministic (PRD §0)."""
    i = ml.train(current(), DATA_DIR)
    return {
        "trained": i.trained,
        "holdout_accuracy": round(i.accuracy, 3),
        "auc": round(i.auc, 3),
        "n_train": i.n_train,
        "n_test": i.n_test,
        "importances": [{"feature": k, "importance": round(v, 4)} for k, v in i.importances],
        "suspicious": i.suspicious,
        "note": (
            "The model is blinded to the CVE/EPSS/KEV columns on purpose: with them it would merely "
            "relearn the backbone's lookup table. It predicts risk from structure alone (depth, licence, "
            "staleness, breadth), so it can flag components no CVE database has heard of yet."
        ),
    }


@app.get("/api/report")
def report() -> dict:
    """DORA/CRA evidence pack. Rendered at /report; the browser's print dialog is the PDF exporter."""
    return reporting.build(current())


@app.get("/api/predictions.csv")
def predictions_csv() -> Response:
    path = engine.write_predictions(current())
    return Response(path.read_text(), media_type="text/csv")
