"""Grounded analyst copilot.

Retrieval is deterministic: the question routes to a query over the engine's own findings, and the
answer is built from those rows. The LLM (if present) may only *phrase* the retrieved facts — it never
counts, ranks, or scores. With no model at all the copilot still answers correctly, just plainly.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Iterator

from . import narrative, remediation, scoring
from .engine import Run
from .models import Finding

STOP = {"the", "a", "an", "is", "are", "what", "which", "how", "do", "i", "we", "my", "our", "to", "in", "on", "of",
        "and", "or", "for", "should", "first", "me", "show", "tell", "about", "that", "this", "it", "any", "most"}

PAGES = {
    "/dashboard": ("dashboard", "console", "portfolio", "overview", "home"),
    "/contagion": ("contagion", "blast", "detonate", "graph view"),
    "/remediation": ("remediation", "fixes", "queue", "patch list"),
    "/report": ("report", "compliance", "dora", "cra", "audit", "export", "pdf"),
}

NAV_VERBS = ("go to", "take me", "open", "navigate", "show me", "bring up", "jump to", "switch to")


def detect_action(run: Run, question: str) -> dict | None:
    """Deterministic UI intents — the agent can *do* things, not just answer.
    Navigation and detonation never need a model; they need to be instant."""
    q = question.lower().strip()
    wants_nav = any(v in q for v in NAV_VERBS) or q.startswith(("detonate", "trace", "upload"))

    # detonate <component> — straight into the contagion view with the wave armed
    m = re.search(r"detonate\s+([a-z0-9@._-]+)", q)
    if m:
        lib = m.group(1).split("@")[0]
        hit = next((f for f in run.risky() if lib in f.library_name.lower()), None)
        if hit:
            return {
                "action": "navigate",
                "href": f"/contagion?target={hit.library_name}",
                "say": f"Detonating {hit.library_name} — opening the contagion board.",
            }

    # trace / open a specific application
    for app in run.ds.apps:
        if app.name.lower() in q or app.app_id.lower() in q:
            if wants_nav or "trace" in q:
                return {
                    "action": "navigate",
                    "href": f"/apps/{app.app_id}",
                    "say": f"Opening {app.name} — findings and the dependency graph.",
                }

    # a named vulnerable component + navigation intent → contagion
    if wants_nav or "blast" in q:
        for f in run.risky():
            if f.status in ("vulnerable", "transitive_vuln") and f.library_name.lower() in q:
                return {
                    "action": "navigate",
                    "href": f"/contagion?target={f.library_name}",
                    "say": f"Opening the blast radius of {f.library_name}.",
                }

    if wants_nav:
        for href, words in PAGES.items():
            if any(w in q for w in words):
                return {"action": "navigate", "href": href, "say": f"Taking you to {href.lstrip('/')}."}

    if "upload" in q and ("sbom" in q or "bom" in q or "file" in q):
        return {"action": "navigate", "href": "/dashboard", "say": "Upload lives on the dashboard — opening it."}
    return None


def tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9][a-z0-9._-]+", text.lower()) if t not in STOP}


def retrieve(run: Run, question: str, k: int = 6) -> tuple[str, list[Finding], dict]:
    """(intent, cited findings, extra facts). Pure lookup over the deterministic run.

    ponytail: lexical overlap, not embeddings. The corpus is ~275 one-line findings, so TF-IDF/
    MiniLM would add a dependency tree for no measurable recall gain. Upgrade path: swap this
    function for sklearn TfidfVectorizer + cosine if the real corpus grows past a few thousand rows.
    """
    q = question.lower()
    qt = tokens(question)
    risky = run.risky()

    if any(w in q for w in ("patch first", "fix first", "priorit", "what should i", "where do i start", "remediat")):
        actions = remediation.plan(run)[:3]
        cited = [f for f in risky if f.dep_id in {d for a in actions for d in a.clears}]
        return "remediation", cited[:k], {"actions": [a.model_dump() for a in actions]}

    if any(w in q for w in ("kev", "exploited", "in the wild", "actively")):
        hits = sorted([f for f in risky if f.kev], key=scoring.finding_order, reverse=True)
        return "kev", hits[:k], {"count": len(hits), "apps": sorted({f.app_id for f in hits})}

    if any(w in q for w in ("licen", "gpl", "copyleft", "legal")):
        hits = sorted([f for f in risky if f.status == "license_conflict"], key=scoring.finding_order, reverse=True)
        return "license", hits[:k], {"count": len(hits), "apps": sorted({f.app_id for f in hits})}

    if any(w in q for w in ("transitive", "buried", "deep", "hops", "lockfile")):
        hits = sorted([f for f in risky if f.status == "transitive_vuln"], key=lambda f: (f.depth, f.priority), reverse=True)
        return "transitive", hits[:k], {"count": len(hits), "max_depth": max((f.depth for f in hits), default=0)}

    # Named component / CVE / application anywhere in the question.
    scored = [
        (len(qt & tokens(f"{f.library_name} {f.version} {f.cve_id or ''} {f.app_id} {f.license}")), f)
        for f in risky
    ]
    best = [f for n, f in sorted(scored, key=lambda x: (x[0], x[1].priority), reverse=True) if n > 0]
    if best:
        subject = best[0]
        apps = sorted({f.app_id for f in risky if f.library_name == subject.library_name})
        return "component", best[:k], {"component": subject.library_name, "apps": apps}

    top = sorted(risky, key=scoring.finding_order, reverse=True)[:k]
    return "portfolio", top, {
        "apps": len(run.apps),
        "components": len(run.findings),
        "findings": len(risky),
        "kev": sum(1 for f in risky if f.kev),
    }


def compose(run: Run, question: str) -> tuple[str, list[Finding]]:
    """The grounded answer, assembled from retrieved rows. Every number here came from the engine."""
    intent, cited, extra = retrieve(run, question)
    lines: list[str] = []

    if intent == "remediation":
        lines.append("Fix in this order — ranked by risk removed per action:")
        for i, a in enumerate(extra["actions"], 1):
            lines.append(
                f"{i}. {a['action']} — clears {len(a['clears'])} finding(s) across "
                f"{len(a['apps'])} app(s) ({', '.join(a['apps'])}), removing {a['delta_risk']:.0f} points of risk."
            )
    elif intent == "kev":
        lines.append(
            f"{extra['count']} finding(s) are on the CISA KEV list — confirmed active exploitation, "
            f"affecting {', '.join(extra['apps'])}. These start the CRA 24-hour reporting clock."
        )
        for f in cited:
            lines.append(f"· {f.library_name}@{f.version} ({f.cve_id}, CVSS {f.cvss}) in {f.app_id} at depth {f.depth}.")
    elif intent == "license":
        lines.append(f"{extra['count']} licence conflict(s) across {len(extra['apps'])} app(s) — copyleft or undeclared licences in proprietary code.")
        for f in cited:
            lines.append(f"· {f.library_name}@{f.version} is {f.license} ({f.license_category}) in {f.app_id}.")
    elif intent == "transitive":
        lines.append(
            f"{extra['count']} vulnerabilities arrive transitively — they are not in any lockfile you wrote. "
            f"The deepest sits {extra['max_depth']} hops down."
        )
        for f in cited:
            chain = " → ".join([f.app_id, *(f.paths[0].labels if f.paths else [])])
            lines.append(f"· {f.library_name}@{f.version} ({f.cve_id}) — {chain}")
    elif intent == "component":
        name = extra["component"]
        lines.append(f"{name} is vulnerable in {len(extra['apps'])} application(s): {', '.join(extra['apps'])}.")
        for f in cited:
            n = narrative.templated(f)
            lines.append(f"· {f.app_id}: {n.attack_chain} {n.fix}")
    else:
        lines.append(
            f"{extra['findings']} findings across {extra['components']} components in {extra['apps']} applications; "
            f"{extra['kev']} are actively exploited (KEV). Highest-priority items:"
        )
        for f in cited:
            lines.append(f"· {f.library_name}@{f.version} in {f.app_id} — {f.status}, {f.severity} (risk {f.risk_score:.0f}).")

    return "\n".join(lines), cited


SYSTEM = """You are Ariadne, a supply-chain security analyst. Answer the question using ONLY the
GROUNDED FACTS below — they came from a deterministic scanner and are authoritative. Never invent a
CVE, version, count, or score. Never contradict a number in the facts. Be terse and concrete.
If the facts do not answer the question, say so.

GROUNDED FACTS:
%s

QUESTION: %s
"""


def stream(run: Run, question: str) -> Iterator[str]:
    """Server-sent chunks. Ollama phrases the grounded answer if it is up; otherwise we ship the facts."""
    grounded, cited = compose(run, question)
    if not narrative.ollama_available():
        for chunk in re.findall(r".{1,90}(?:\s|$)", grounded, flags=re.S):
            yield chunk
        yield "\n\n— grounded in the deterministic engine (no model required)."
        return

    body = json.dumps(
        {
            "model": narrative.MODEL,
            "prompt": SYSTEM % (grounded, question),
            "stream": True,
            "options": {"temperature": 0.2},
        }
    ).encode()
    req = urllib.request.Request(
        f"{narrative.OLLAMA}/api/generate", data=body, headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=narrative.TIMEOUT) as r:
            for raw in r:
                if not raw.strip():
                    continue
                piece = json.loads(raw)
                if piece.get("response"):
                    yield piece["response"]
                if piece.get("done"):
                    break
        yield f"\n\n— {len(cited)} finding(s) cited, grounded in the deterministic engine."
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        yield grounded  # the model died mid-demo; the facts still land
