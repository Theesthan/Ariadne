"""Grounded analyst copilot.

Retrieval is deterministic: the question routes to a query over the engine's own findings, and the
answer is built from those rows. The LLM (if present) may only *phrase* the retrieved facts: it never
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

NAV_VERBS = ("go to", "take me", "open", "navigate", "show me", "bring up", "jump to", "switch to", "visit")


def _resolve_app(run: Run, q: str):
    """'open app 1', 'app01', 'payments', 'the payments api', a typo'd name: all should land.
    A navigation intent that misses feels broken; be generous, and prefer exactness first."""
    import difflib

    # numeric forms: app 1 / app-1 / app01 → app-01
    m = re.search(r"app[\s\-_]?0*(\d+)", q)
    if m:
        candidate = f"app-{int(m.group(1)):02d}"
        hit = run.ds.apps_by_id.get(candidate)
        if hit:
            return hit
    # exact id or full name anywhere in the question
    for app in run.ds.apps:
        if app.app_id.lower() in q or app.name.lower() in q:
            return app
    # word-level: any meaningful word of the app name appears ("payments" → payments-api)
    q_words = set(re.findall(r"[a-z0-9]{4,}", q))
    for app in run.ds.apps:
        name_words = set(re.findall(r"[a-z0-9]{4,}", app.name.lower()))
        if name_words & q_words:
            return app
    # last resort: fuzzy match query words against name FRAGMENTS too ('paymets' → payments)
    universe = {a.name.lower(): a for a in run.ds.apps} | {a.app_id.lower(): a for a in run.ds.apps}
    for a in run.ds.apps:
        for frag in re.findall(r"[a-z0-9]{4,}", a.name.lower()):
            universe.setdefault(frag, a)
    for word in re.findall(r"[a-z0-9\-]{4,}", q):
        close = difflib.get_close_matches(word, universe.keys(), n=1, cutoff=0.78)
        if close:
            return universe[close[0]]
    return None


def _resolve_component(run: Run, q: str) -> str | None:
    """Same generosity for components: 'log4j' (prefix), 'lognj-core' (typo), 'lib npm 27' (spaces)."""
    import difflib

    libs = {f.library_name.lower(): f.library_name for f in run.risky() if f.status in ("vulnerable", "transitive_vuln")}
    tokens = re.findall(r"[a-z0-9][a-z0-9\-\.]*", q)  # keep '27': n-grams need the short numeric parts
    # candidates: each token, plus hyphen-joined 2/3-grams so 'lib npm 27' finds lib-npm-27
    candidates = list(tokens)
    candidates += ["-".join(tokens[i : i + n]) for n in (2, 3) for i in range(len(tokens) - n + 1)]

    for cand in candidates:
        if cand in libs:
            return libs[cand]
    for cand in candidates:  # prefix/substring either way: 'log4j' → log4j-core
        if len(cand) < 4:
            continue
        for low, orig in libs.items():
            if cand in low or low in cand:
                return orig
    for cand in candidates:  # typos last, and only against component names
        if len(cand) < 6:
            continue
        close = difflib.get_close_matches(cand, libs.keys(), n=1, cutoff=0.72)
        if close:
            return libs[close[0]]
    return None


def detect_action(run: Run, question: str) -> dict | None:
    """Deterministic UI intents: the agent can *do* things, not just answer.
    Navigation and detonation never need a model; they need to be instant."""
    q = question.lower().strip()
    wants_nav = (
        any(v in q for v in NAV_VERBS)
        or re.search(r"\bgo\b", q) is not None
        or q.startswith(("detonate", "trace", "upload"))
    )

    # detonate <component>: straight into the contagion view with the wave armed.
    # Resolve the component BEFORE falling through: a typo'd component must never
    # fuzzy-match an application instead.
    if "detonate" in q or "blast" in q or "explode" in q:
        lib = _resolve_component(run, q)
        if lib:
            return {
                "action": "navigate",
                "href": f"/contagion?target={lib}",
                "say": f"Detonating {lib}: opening the contagion board.",
            }
        return {"action": "navigate", "href": "/contagion", "say": "Opening the contagion board: pick a target there."}

    # resolution order matters: a component name is the most specific ask, a console page word
    # ("report") must beat a fuzzy app match ("reporting-svc"), and the app resolver goes last
    # because it is the most forgiving.
    if wants_nav or "trace" in q:
        lib = _resolve_component(run, q)
        if lib:
            return {
                "action": "navigate",
                "href": f"/contagion?target={lib}",
                "say": f"Opening the blast radius of {lib}.",
            }
        for href, words in PAGES.items():
            if any(re.search(rf"\b{re.escape(w)}\b", q) for w in words):
                return {"action": "navigate", "href": href, "say": f"Taking you to {href.lstrip('/')}."}
        app = _resolve_app(run, q)
        if app:
            return {
                "action": "navigate",
                "href": f"/apps/{app.app_id}",
                "say": f"Opening {app.name}: findings and the dependency graph.",
            }

    if "upload" in q and ("sbom" in q or "bom" in q or "file" in q):
        return {"action": "navigate", "href": "/dashboard", "say": "Upload lives on the dashboard: opening it."}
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
        lines.append("Fix in this order: ranked by risk removed per action:")
        for i, a in enumerate(extra["actions"], 1):
            lines.append(
                f"{i}. {a['action']}: clears {len(a['clears'])} finding(s) across "
                f"{len(a['apps'])} app(s) ({', '.join(a['apps'])}), removing {a['delta_risk']:.0f} points of risk."
            )
    elif intent == "kev":
        lines.append(
            f"{extra['count']} finding(s) are on the CISA KEV list: confirmed active exploitation, "
            f"affecting {', '.join(extra['apps'])}. These start the CRA 24-hour reporting clock."
        )
        for f in cited:
            lines.append(f"· {f.library_name}@{f.version} ({f.cve_id}, CVSS {f.cvss}) in {f.app_id} at depth {f.depth}.")
    elif intent == "license":
        lines.append(f"{extra['count']} licence conflict(s) across {len(extra['apps'])} app(s): copyleft or undeclared licences in proprietary code.")
        for f in cited:
            lines.append(f"· {f.library_name}@{f.version} is {f.license} ({f.license_category}) in {f.app_id}.")
    elif intent == "transitive":
        lines.append(
            f"{extra['count']} vulnerabilities arrive transitively: they are not in any lockfile you wrote. "
            f"The deepest sits {extra['max_depth']} hops down."
        )
        for f in cited:
            chain = " → ".join([f.app_id, *(f.paths[0].labels if f.paths else [])])
            lines.append(f"· {f.library_name}@{f.version} ({f.cve_id}): {chain}")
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
            lines.append(f"· {f.library_name}@{f.version} in {f.app_id}: {f.status}, {f.severity} (risk {f.risk_score:.0f}).")

    return "\n".join(lines), cited


SYSTEM = """You are Ariadne, a supply-chain security analyst. Answer the question using ONLY the
GROUNDED FACTS below: they came from a deterministic scanner and are authoritative. Never invent a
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
        yield "\n\n: grounded in the deterministic engine (no model required)."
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
        # Fixed loopback Ollama endpoint, not a caller-supplied URL. Accepted risk in docs/THREAT_MODEL.md.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with urllib.request.urlopen(req, timeout=narrative.TIMEOUT) as r:
            for raw in r:
                if not raw.strip():
                    continue
                piece = json.loads(raw)
                if piece.get("response"):
                    yield piece["response"]
                if piece.get("done"):
                    break
        yield f"\n\n: {len(cited)} finding(s) cited, grounded in the deterministic engine."
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        yield grounded  # the model died mid-demo; the facts still land
