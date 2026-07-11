"""The tool-calling agent, driven by the local Claude Code CLI — your subscription, no API key.

Why the CLI and not the API: it authenticates with the user's existing Claude subscription, so the
whole product stays key-free. Cost is the catch — the CLI ships a large system prompt on every call,
so the entire design here is about *not paying it more than once per question*:

  · empty working directory      → no CLAUDE.md, no project skills, no repo context loaded
  · --strict-mcp-config          → only Ariadne's 7 tools, none of the user's other MCP servers
  · --model haiku (override)     → the tools do the reasoning; the model just routes and phrases
  · disk cache keyed by question → a repeated question costs nothing (and demos are repetitive)
  · --max-turns                  → a bounded tool loop, never a runaway

If the CLI is missing, unauthenticated, or slow, `available()` says no and the copilot falls back to
deterministic retrieval, which answers correctly with no model at all.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path as FsPath

BACKEND = FsPath(__file__).resolve().parent.parent
MCP_SERVER = BACKEND / "mcp_server.py"
CACHE_PATH = BACKEND / "data" / "agent_cache.json"

MODEL = os.environ.get("ARIADNE_CLAUDE_MODEL", "haiku")
MAX_TURNS = int(os.environ.get("ARIADNE_AGENT_MAX_TURNS", "8"))
TIMEOUT = float(os.environ.get("ARIADNE_AGENT_TIMEOUT", "120"))

SYSTEM = (
    "You are Ariadne, a software supply-chain security analyst for a bank. "
    "The user message carries a BRIEFING from a deterministic scanner. It is authoritative but PARTIAL: "
    "its TOTALS and APPS lines are complete, its TOP FINDINGS list is only a preview of a much larger set.\n"
    "HARD RULE: if the question asks you to list, count, enumerate, or filter findings, you MUST call "
    "mcp__ariadne__query_findings and answer from its output. Listing findings from the preview is a "
    "reporting error - a missed vulnerability is the one thing this tool must never do. "
    "Use the briefing alone ONLY for headline totals and the app table.\n"
    "State only what the briefing and tools say: never infer, extrapolate, or add a fact they do not "
    "contain. If they do not cover it, say so plainly. "
    "Answer in at most 8 short lines of plain ASCII prose - no preamble, no markdown headers, no em-dashes. "
    "Always name the concrete components, apps and numbers."
)


def briefing() -> str:
    """A compact digest of the run, inlined into every question.

    ~2 kB against the CLI's ~44 kB fixed overhead, and it collapses the common question from three
    tool round-trips (~25 s) to zero (~8 s). The tools remain for anything it does not cover.
    """
    from . import snapshot

    doc = snapshot.read()
    risky = [f for f in doc.get("findings", []) if f["status"] != "clean"]
    if not risky:
        return "No analysis has been run yet."

    top = sorted(risky, key=lambda f: (f["kev"], f["priority"]), reverse=True)[:12]
    # Totals are exhaustive so counting questions never need a tool call. Enumeration always does.
    lines = [
        "TOTALS (exhaustive): "
        f"apps={len(doc['apps'])} components={len(doc['findings'])} findings={len(risky)} "
        f"vulnerable={sum(1 for f in risky if f['status'] == 'vulnerable')} "
        f"transitive_vuln={sum(1 for f in risky if f['status'] == 'transitive_vuln')} "
        f"license_conflict={sum(1 for f in risky if f['status'] == 'license_conflict')} "
        f"unmaintained={sum(1 for f in risky if f['status'] == 'unmaintained')} "
        f"kev={sum(1 for f in risky if f['kev'])} "
        f"critical={sum(1 for f in risky if f['severity'] == 'critical')} "
        f"no_patch={sum(1 for f in risky if f['cve'] and not f['patch_available'])} "
        f"above_epss_0.088={sum(1 for f in risky if (f['epss'] or 0) >= 0.088)} "
        f"max_depth={max(f['depth'] for f in risky)}",
        "PER-APP finding counts (exhaustive): "
        + "; ".join(
            f"{a['app_id']}/{a['name']} risk={a['risk_score']:.0f} crit={a['business_criticality']} "
            + ",".join(f"{k}={v}" for k, v in sorted(a["counts"].items()) if k != "clean")
            for a in doc["apps"]
        ),
        f"TOP FINDINGS - PREVIEW ONLY, {len(top)} of {len(risky)}. Do NOT list or count from this; "
        "call query_findings for any enumeration:",
    ]
    for f in top:
        bits = [f"{f['app_id']} {f['component']} {f['status']} {f['severity']} depth={f['depth']}"]
        if f["cve"]:
            bits.append(f"{f['cve']} cvss={f['cvss']} epss={f['epss']}{' KEV' if f['kev'] else ''}")
            bits.append(f"fix={f['fixed_version'] or 'none available'}")
        if f["status"] == "license_conflict":
            bits.append(f"licence={f['license']}")
        if len(f["path"]) > 1:
            bits.append("path=" + ">".join(f["path"]))
        lines.append("- " + " ".join(bits))
    for a in doc.get("remediation", [])[:3]:
        lines.append(
            f"- FIX: {a['action']} clears={len(a['clears'])} apps={','.join(a['apps'])} risk_removed={a['delta_risk']:.0f}"
        )
    return "\n".join(lines)


def _python() -> str:
    venv = BACKEND / ".venv" / "Scripts" / "python.exe"
    return str(venv) if venv.exists() else "python"


def mcp_config() -> str:
    return json.dumps(
        {"mcpServers": {"ariadne": {"command": _python(), "args": [str(MCP_SERVER)]}}}
    )


def available() -> bool:
    return shutil.which("claude") is not None


# ---------- cache: a demo asks the same five questions over and over ----------

def _load_cache() -> dict:
    if CACHE_PATH.exists():
        try:
            return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def _key(question: str, run_id: str) -> str:
    return hashlib.sha256(f"{run_id}::{question.strip().lower()}".encode()).hexdigest()[:16]


def cached(question: str, run_id: str) -> str | None:
    return _load_cache().get(_key(question, run_id), {}).get("answer")


def remember(question: str, run_id: str, answer: str, cost: float, turns: int) -> None:
    cache = _load_cache()
    cache[_key(question, run_id)] = {"question": question, "answer": answer, "cost_usd": cost, "turns": turns}
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=1), encoding="utf-8")


# ---------- the run ----------

def compose(question: str) -> str:
    return f"BRIEFING (current run, authoritative):\n{briefing()}\n\nQUESTION: {question}"


TOOL_NAMES = (
    "stats", "list_apps", "query_findings", "get_finding", "remediation_plan", "contagion", "compliance_report",
)


def _argv(prompt: str, stream: bool) -> list[str]:
    return [
        "claude",
        "-p",
        compose(prompt),
        "--model",
        MODEL,
        "--output-format",
        "stream-json" if stream else "json",
        *(["--include-partial-messages", "--verbose"] if stream else []),
        # --system-prompt REPLACES Claude Code's default prompt, and --tools "" drops every built-in
        # (Bash, Read, WebSearch, ToolSearch...). Together they halve the per-call overhead
        # (44k -> 22k tokens) and stop the model burning turns on ToolSearch to find our MCP tools.
        "--system-prompt",
        SYSTEM,
        "--tools",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        mcp_config(),
        "--allowed-tools",
        ",".join(f"mcp__ariadne__{t}" for t in TOOL_NAMES),
        "--max-turns",
        str(MAX_TURNS),
    ]


def raw(prompt: str, system: str, *, timeout: float | None = None) -> str:
    """One-shot completion, no tools, no MCP, no project context. The cheapest call we can make
    through the CLI (~12k tokens) — used for per-finding narratives, where the facts are already
    in the prompt and there is nothing to look up."""
    with tempfile.TemporaryDirectory() as clean:
        proc = subprocess.run(
            [
                "claude", "-p", prompt,
                "--model", MODEL,
                "--system-prompt", system,
                "--tools", "",
                "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}',
                "--output-format", "json",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=clean, timeout=timeout or TIMEOUT,
        )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip()[:200] or "claude CLI failed")
    result = (json.loads(proc.stdout).get("result") or "").strip()
    if not result or result.lstrip().startswith(("API Error", "Error:")):
        raise RuntimeError(result[:200] or "empty response")
    return result


def ask(question: str, run_id: str = "", *, use_cache: bool = True) -> dict:
    """Blocking call. Returns {answer, tools_used, cost_usd, turns, cached}."""
    if use_cache:
        hit = cached(question, run_id)
        if hit:
            return {"answer": hit, "tools_used": [], "cost_usd": 0.0, "turns": 0, "cached": True}

    # An empty cwd is the single biggest cost lever: it stops the CLI loading the project's
    # CLAUDE.md, skills and settings into every request.
    with tempfile.TemporaryDirectory() as clean:
        proc = subprocess.run(
            _argv(question, stream=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=clean,
            timeout=TIMEOUT,
        )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip()[:300] or "claude CLI failed")

    payload = json.loads(proc.stdout)
    answer = (payload.get("result") or "").strip()
    if not answer or answer.lstrip().startswith(("API Error", "Error:", "Execution error")):
        raise RuntimeError(answer[:200] or "agent returned nothing")
    remember(question, run_id, answer, payload.get("total_cost_usd", 0.0), payload.get("num_turns", 0))
    return {
        "answer": answer,
        "tools_used": [],
        "cost_usd": payload.get("total_cost_usd", 0.0),
        "turns": payload.get("num_turns", 0),
        "cached": False,
    }


def stream(question: str, run_id: str = "") -> Iterator[dict]:
    """Yields {'type': 'tool'|'text'|'done', ...} as the agent works, so the UI can show its reasoning."""
    hit = cached(question, run_id)
    if hit:
        yield {"type": "text", "text": hit}
        yield {"type": "done", "cached": True, "cost_usd": 0.0}
        return

    clean = tempfile.mkdtemp()
    answer_parts: list[str] = []
    tools: list[str] = []
    cost = 0.0
    try:
        proc = subprocess.Popen(
            _argv(question, stream=True),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=clean,
            bufsize=1,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue

            kind = ev.get("type")
            if kind == "assistant":
                for block in (ev.get("message") or {}).get("content") or []:
                    if block.get("type") == "tool_use":
                        name = str(block.get("name", "")).replace("mcp__ariadne__", "")
                        args = block.get("input") or {}
                        tools.append(name)
                        yield {"type": "tool", "name": name, "args": args}
                    elif block.get("type") == "text" and block.get("text"):
                        answer_parts.append(block["text"])
                        yield {"type": "text", "text": block["text"]}
            elif kind == "result":
                cost = ev.get("total_cost_usd", 0.0)
                if not answer_parts and ev.get("result"):
                    answer_parts.append(ev["result"])
                    yield {"type": "text", "text": ev["result"]}
        proc.wait(timeout=TIMEOUT)
    finally:
        shutil.rmtree(clean, ignore_errors=True)

    answer = "".join(answer_parts).strip()
    # The CLI reports upstream failures as ordinary text ("API Error: ..."), so an unchecked stream
    # would happily present an outage as an answer. Raise instead, and let the caller fall back to
    # deterministic retrieval — which is always right and always instant.
    if not answer or answer.lstrip().startswith(("API Error", "Error:", "Execution error")):
        raise RuntimeError(answer[:200] or "agent returned nothing")
    remember(question, run_id, answer, cost, len(tools))
    yield {"type": "done", "cached": False, "cost_usd": cost, "tools_used": tools}
