#!/usr/bin/env python
"""Ariadne MCP server (stdio) — the engine's findings, exposed as tools the agent can call.

Pure reads over the snapshot written by the API. No LLM here, no scoring here: the agent decides
*which* questions to ask; the numbers it gets back are the deterministic engine's.

Tool descriptions are deliberately terse — every word is a token on every single agent call.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path as FsPath

sys.path.insert(0, str(FsPath(__file__).resolve().parent))

from app import snapshot  # noqa: E402

RISKY = ("vulnerable", "transitive_vuln", "license_conflict", "unmaintained")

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
                "limit": {"type": "integer", "default": 10},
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
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "default": 5}}},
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
]


def _findings(doc: dict) -> list[dict]:
    return doc.get("findings", [])


def call(name: str, args: dict) -> object:
    doc = snapshot.read()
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
            "max_depth": max((f["depth"] for f in risky), default=0),
            "mean_app_risk": round(sum(a["risk_score"] for a in doc["apps"]) / max(1, len(doc["apps"])), 1),
        }

    if name == "list_apps":
        return doc["apps"]

    if name == "query_findings":
        out = risky if args.get("status") != "clean" else _findings(doc)
        if args.get("status"):
            out = [f for f in _findings(doc) if f["status"] == args["status"]]
        if args.get("app_id"):
            out = [f for f in out if f["app_id"] == args["app_id"]]
        if args.get("library"):
            q = args["library"].lower()
            out = [f for f in out if q in f["library"].lower()]
        if args.get("cve"):
            out = [f for f in out if (f["cve"] or "").upper() == args["cve"].upper()]
        if args.get("severity"):
            out = [f for f in out if f["severity"] == args["severity"]]
        if args.get("kev") is not None:
            out = [f for f in out if f["kev"] == args["kev"]]
        if args.get("min_epss") is not None:
            out = [f for f in out if (f["epss"] or 0) >= args["min_epss"]]
        if args.get("min_depth") is not None:
            out = [f for f in out if f["depth"] >= args["min_depth"]]
        if args.get("no_patch"):
            out = [f for f in out if f["cve"] and not f["patch_available"]]
        out = sorted(out, key=lambda f: (f["kev"], f["priority"]), reverse=True)
        limit = int(args.get("limit", 10))
        return {"total": len(out), "showing": min(limit, len(out)), "findings": out[:limit]}

    if name == "get_finding":
        f = next((x for x in _findings(doc) if x["dep_id"] == args.get("dep_id")), None)
        return f or {"error": f"no finding {args.get('dep_id')}"}

    if name == "remediation_plan":
        return doc["remediation"][: int(args.get("limit", 5))]

    if name == "contagion":
        key = (args.get("target") or "").strip()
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

    if name == "compliance_report":
        r = doc.get("report", {})
        return {"portfolio": r.get("portfolio"), "controls": r.get("controls"), "reportable_24h": r.get("reportable_24h")}

    return {"error": f"unknown tool {name}"}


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
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method, msg_id = msg.get("method"), msg.get("id")

        if method == "initialize":
            respond(msg_id, {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ariadne", "version": "0.1.0"},
            })
        elif method == "tools/list":
            respond(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            params = msg.get("params") or {}
            try:
                result = call(params.get("name", ""), params.get("arguments") or {})
                respond(msg_id, {"content": [{"type": "text", "text": json.dumps(result)}]})
            except Exception as e:  # a tool crash must not kill the agent mid-answer
                respond(msg_id, {"content": [{"type": "text", "text": json.dumps({"error": str(e)})}], "isError": True})
        elif msg_id is not None:
            respond(msg_id, {})  # ping / anything else


if __name__ == "__main__":
    main()
