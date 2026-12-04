#!/usr/bin/env python
"""Ariadne MCP server (stdio): the engine's findings, exposed as tools the agent can call.

Pure reads over the snapshot written by the API. No LLM here, no scoring here: the agent decides
*which* questions to ask; the numbers it gets back are the deterministic engine's.

This is a window, not a door (PRD v2 A05/G6):
  * the tool registry is a static frozen set; nothing a document or a caller says can grow it;
  * no tool takes a path, a URL or a shell argument, and every identifier is allowlisted;
  * the only data source is the published snapshot, scope-checked inside `data/`;
  * every string leaving a tool is scrubbed and held to the identifiers the run established, so
    injected prose cannot hand the agent a CVE ID the engine never produced.

Tool descriptions are deliberately terse: every word is a token on every single agent call.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path as FsPath

sys.path.insert(0, str(FsPath(__file__).resolve().parent))

from fastapi import HTTPException

from app import security, snapshot

RISKY = ("vulnerable", "transitive_vuln", "license_conflict", "unmaintained")

MAX_LIMIT = 100
MAX_LINE_BYTES = 256 * 1024
MAX_RESPONSE_BYTES = 256 * 1024

TOOLS = [
    {
        "name": "stats",
        "description": "Portfolio totals: apps, components, findings, KEV count, mean risk, max depth.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_apps",
        "description": "All applications with risk score, criticality, owner and finding counts, ranked.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "query_findings",
        "description": (
            "Search findings. Filters: app_id, library (substring), cve, status "
            "(vulnerable|transitive_vuln|license_conflict|unmaintained|clean), severity, kev (bool), "
            "min_epss, min_depth, no_patch (bool). Returns highest-priority first."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app_id": {"type": "string"},
                "library": {"type": "string"},
                "cve": {"type": "string"},
                "status": {"type": "string"},
                "severity": {"type": "string"},
                "kev": {"type": "boolean"},
                "min_epss": {"type": "number"},
                "min_depth": {"type": "integer"},
                "no_patch": {"type": "boolean"},
                "limit": {"type": "integer", "default": 10, "maximum": MAX_LIMIT},
            },
        },
    },
    {
        "name": "get_finding",
        "description": "One finding in full by dep_id, including its traced dependency path.",
        "inputSchema": {
            "type": "object",
            "properties": {"dep_id": {"type": "string"}},
            "required": ["dep_id"],
        },
    },
    {
        "name": "remediation_plan",
        "description": "Fix actions ranked by risk removed per action; each lists what it clears and which apps.",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5, "maximum": MAX_LIMIT}}},
    },
    {
        "name": "contagion",
        "description": "Blast radius of one library or CVE: every app carrying it, the paths, total risk.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "compliance_report",
        "description": "DORA/EU-CRA control mapping and the Art.14 list reportable within 24h.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "trace_ast_reachability",
        "description": (
            "Code-level reachability evidence for one application and advisory: the resolved call "
            "path from an entrypoint to the affected symbol, with file and line. Status is one of "
            "REACHABLE, POTENTIALLY_REACHABLE, NOT_OBSERVED or UNKNOWN. REACHABLE is positive "
            "evidence of a static path, never a proof of exploitability, and NOT_OBSERVED means no "
            "path was resolved inside the analysis scope, never that the finding is safe. An "
            "application with no bound source snapshot returns UNKNOWN with a reason."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "app_id": {"type": "string"},
                "cve_id": {"type": "string"},
                "occurrence_id": {"type": "string"},
                "run_id": {"type": "string"},
            },
            "required": ["app_id"],
        },
    },
]
TOOL_NAMES = frozenset(t["name"] for t in TOOLS)


def _findings(doc: dict) -> list[dict]:
    return doc.get("findings", [])


def established_ids(doc: dict) -> frozenset[str]:
    """Every identifier this run actually produced. Nothing else may leave in a tool result."""
    ids: set[str] = set()
    for f in _findings(doc):
        ids.update(str(v) for v in (f.get("cve"), f.get("purl"), f.get("cwe"), f.get("dep_id")) if v)
    ids.update(str(a.get("app_id")) for a in doc.get("apps", []) if a.get("app_id"))
    return frozenset(ids)


def _bounded(payload: object) -> object:
    """Keep one tool result inside its byte budget, trimming the findings list rather than lying."""
    if len(json.dumps(payload, default=str)) <= MAX_RESPONSE_BYTES:
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("findings"), list):
        trimmed = dict(payload)
        rows = list(trimmed["findings"])
        while rows and len(json.dumps({**trimmed, "findings": rows}, default=str)) > MAX_RESPONSE_BYTES:
            rows = rows[: max(1, len(rows) // 2)] if len(rows) > 1 else []
        return {**trimmed, "findings": rows, "truncated": True}
    if isinstance(payload, list):
        rows = list(payload)
        while rows and len(json.dumps(rows, default=str)) > MAX_RESPONSE_BYTES:
            rows = rows[: max(1, len(rows) // 2)] if len(rows) > 1 else []
        return rows
    return {"error": "result too large to return"}


def _text(value: object) -> str:
    """A free-text filter is never an identifier, so it is scrubbed rather than refused."""
    return security.scrub_untrusted(value, max_chars=128)


def _limit(value: object, default: int) -> int:
    """This surface has its own, tighter page cap than the HTTP API: tokens cost money."""
    return min(MAX_LIMIT, security.clamp_page_size(value, default=default))


def _dispatch(name: str, args: dict, doc: dict) -> object:
    risky = [f for f in _findings(doc) if f["status"] != "clean"]

    if name == "stats":
        return {
            "applications": len(doc["apps"]),
            "components": len(_findings(doc)),
            "findings": len(risky),
            "kev": sum(1 for f in risky if f["kev"]),
            "critical": sum(1 for f in risky if f["severity"] == "critical"),
            "transitive": sum(1 for f in risky if f["status"] == "transitive_vuln"),
            "license_conflicts": sum(1 for f in risky if f["status"] == "license_conflict"),
            "unmaintained": sum(1 for f in risky if f["status"] == "unmaintained"),
            "above_epss_threshold": sum(1 for f in risky if (f["epss"] or 0) >= 0.088),
            "vex_conflicts": sum(1 for f in risky if f.get("vex_conflict")),
            "max_depth": max((f["depth"] for f in risky), default=0),
            "mean_app_risk": round(sum(a["risk_score"] for a in doc["apps"]) / max(1, len(doc["apps"])), 1),
            "stale": bool(doc.get("stale")),
        }

    if name == "list_apps":
        return doc["apps"]

    if name == "query_findings":
        out = risky if args.get("status") != "clean" else _findings(doc)
        if args.get("status"):
            out = [f for f in _findings(doc) if f["status"] == _text(args["status"])]
        if args.get("app_id"):
            app_id = security.safe_component(args["app_id"], field="app_id")
            out = [f for f in out if f["app_id"] == app_id]
        if args.get("library"):
            q = _text(args["library"]).lower()
            out = [f for f in out if q in f["library"].lower()]
        if args.get("cve"):
            cve = security.safe_component(args["cve"], field="cve")
            out = [f for f in out if (f["cve"] or "").upper() == cve.upper()]
        if args.get("severity"):
            out = [f for f in out if f["severity"] == _text(args["severity"])]
        if args.get("kev") is not None:
            out = [f for f in out if f["kev"] == bool(args["kev"])]
        if args.get("min_epss") is not None:
            out = [f for f in out if (f["epss"] or 0) >= float(args["min_epss"])]
        if args.get("min_depth") is not None:
            out = [f for f in out if f["depth"] >= int(args["min_depth"])]
        if args.get("no_patch"):
            out = [f for f in out if f["cve"] and not f["patch_available"]]
        out = sorted(out, key=lambda f: (f["kev"], f["priority"]), reverse=True)
        limit = _limit(args.get("limit", 10), 10)
        return {"total": len(out), "showing": min(limit, len(out)), "findings": out[:limit]}

    if name == "get_finding":
        dep_id = security.safe_component(args.get("dep_id"), field="dep_id")
        f = next((x for x in _findings(doc) if x["dep_id"] == dep_id), None)
        return f or {"error": f"no finding {dep_id}"}

    if name == "remediation_plan":
        return doc["remediation"][: _limit(args.get("limit", 5), 5)]

    if name == "contagion":
        key = security.safe_component(str(args.get("target") or "").strip(), field="target")
        hits = [f for f in risky if (f["cve"] or "").upper() == key.upper()]
        scope = "cve"
        if not hits:
            hits = [f for f in risky if f["library"].lower() == key.lower()]
            scope = "library"
        if not hits:
            return {"error": f"no exposure to {key}"}
        return {
            "target": key,
            "scope": scope,
            "apps": sorted({f["app_id"] for f in hits}),
            "cves": sorted({f["cve"] for f in hits if f["cve"]}),
            "total_risk": round(sum(f["risk_score"] for f in hits), 1),
            "max_depth": max(f["depth"] for f in hits),
            "paths": [f["path"] for f in hits],
        }

    if name == "trace_ast_reachability":
        # The agent names an application and an advisory. It never names a path, so there is no
        # filesystem input on this surface at all: routes_evidence resolves the bound snapshot.
        from app.routes_evidence import _trace

        app_id = _text(args.get("app_id"))
        if not app_id:
            raise ValueError("app_id is required")
        cve_id = _text(args.get("cve_id")) or None
        occurrence_id = _text(args.get("occurrence_id")) or None
        try:
            return _trace(app_id, cve_id, occurrence_id)
        except HTTPException as exc:
            return {"error": security.scrub_untrusted(str(exc.detail), max_chars=200)}

    r = doc.get("report", {})
    return {"portfolio": r.get("portfolio"), "controls": r.get("controls"), "reportable_24h": r.get("reportable_24h")}


def call(name: str, args: dict | None = None) -> object:
    """The whole tool surface. Unknown names, bad identifiers and oversize results all fail safely."""
    if name not in TOOL_NAMES:
        return {"error": f"unknown tool {security.scrub_untrusted(name, max_chars=64)!r}", "tools": sorted(TOOL_NAMES)}
    doc = snapshot.read()
    try:
        result = _dispatch(name, args or {}, doc)
    except security.ScopeError as e:
        return {"error": f"rejected argument: {e}"}
    except (TypeError, ValueError) as e:
        return {"error": f"bad argument: {security.scrub_untrusted(str(e), max_chars=200)}"}
    return _bounded(security.sanitize_tool_payload(result, established_ids(doc)))


def decode_line(line: str) -> dict | None:
    """One JSON-RPC frame, or None. Oversize and malformed lines are dropped, never half-parsed."""
    text = line.strip()
    if not text or len(text.encode("utf-8", "ignore")) > MAX_LINE_BYTES:
        return None
    try:
        msg = json.loads(text)
    except json.JSONDecodeError:
        return None
    return msg if isinstance(msg, dict) else None


def respond(msg_id, result=None, error=None) -> None:
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error:
        out["error"] = error
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        msg = decode_line(line)
        if msg is None:
            continue
        method, msg_id = msg.get("method"), msg.get("id")

        if method == "initialize":
            respond(msg_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ariadne", "version": "0.2.0"},
            })
        elif method == "tools/list":
            respond(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = msg.get("params") or {}
            try:
                result = call(str(params.get("name", "")), params.get("arguments") or {})
                respond(msg_id, {"content": [{"type": "text", "text": json.dumps(result)}]})
            except Exception as e:  # a tool crash must not kill the agent mid-answer
                respond(msg_id, {"content": [{"type": "text", "text": json.dumps({"error": str(e)})}], "isError": True})
        elif msg_id is not None:
            respond(msg_id, {})  # ping / anything else


if __name__ == "__main__":
    main()
