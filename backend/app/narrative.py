"""Finding narratives. Grounded in deterministic facts; the model may only phrase them.

Two providers, one interface:
  - templated  (default, zero dependencies, zero key, always correct)
  - ollama     (local llama3.1 if the daemon is up; typed JSON, validated, falls back on any doubt)

A narrative is never a graded number. If the model returns junk, we ship the template.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from pydantic import BaseModel, ValidationError

from .models import Finding

OLLAMA = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
MODEL = os.environ.get("ARIADNE_MODEL", "llama3.1")
TIMEOUT = float(os.environ.get("ARIADNE_LLM_TIMEOUT", "20"))


class Narrative(BaseModel):
    attack_chain: str
    why_it_matters: str
    fix: str
    confidence: float
    source: str  # "templated" | "ollama:<model>"


def facts(f: Finding) -> dict:
    """The only inputs a narrative is allowed to use. Everything here came from the deterministic backbone."""
    path = f.paths[0].labels if f.paths else []
    return {
        "component": f"{f.library_name}@{f.version}",
        "app": f.app_id,
        "status": f.status,
        "severity": f.severity,
        "depth": f.depth,
        "path": [f.app_id, *path],
        "cve": f.cve_id,
        "cvss": f.cvss,
        "epss": f.epss,
        "kev": f.kev,
        "cwe": f.cwe,
        "patch_available": f.patch_available,
        "fixed_version": f.fixed_version,
        "license": f.license,
        "license_category": f.license_category,
        "staleness_days": f.staleness_days,
    }


def templated(f: Finding) -> Narrative:
    d = facts(f)
    if f.status in ("vulnerable", "transitive_vuln"):
        hops = " → ".join(d["path"]) if len(d["path"]) > 1 else d["component"]
        buried = (
            f"It is not in your lockfile — it arrives {f.depth} hop(s) down, pulled in by "
            f"{d['path'][-2] if len(d['path']) > 1 else 'a direct dependency'}."
            if f.status == "transitive_vuln"
            else "It is a direct dependency, so the fix is yours to make."
        )
        why = []
        if f.kev:
            why.append(
                "It is on the CISA KEV list: attackers are exploiting this in the wild right now, "
                "which overrides any CVSS debate and starts the CRA 24-hour reporting clock."
            )
        if (f.epss or 0) >= 0.088:
            why.append(f"EPSS puts the 30-day exploit probability at {(f.epss or 0) * 100:.1f}% — above the 8.8% act-now threshold.")
        if f.cvss:
            why.append(f"CVSS {f.cvss:.1f} ({f.severity}){f' · {f.cwe}' if f.cwe else ''}.")
        fix = (
            f"Upgrade {f.library_name} to {f.fixed_version}."
            if f.fixed_version
            else f"No patch is published for {f.library_name}@{f.version} — pin away from it, isolate the call path, or replace the component."
        )
        if f.status == "transitive_vuln" and f.fixed_version:
            fix += f" Because it is transitive, force the resolution (npm overrides / maven dependencyManagement / pip constraint) or bump {d['path'][1] if len(d['path']) > 2 else 'the parent'}."
        return Narrative(
            attack_chain=f"{d['component']} carries {f.cve_id} and is reachable from {f.app_id} via {hops}. {buried}",
            why_it_matters=" ".join(why) or f"Known vulnerability of {f.severity} severity.",
            fix=fix,
            confidence=0.95 if f.kev else 0.85,
            source="templated",
        )
    if f.status == "license_conflict":
        return Narrative(
            attack_chain=f"{f.library_name} ships under {f.license} ({f.license_category}) inside a proprietary application.",
            why_it_matters=(
                "Viral copyleft obliges you to release the linked source. In a bank's proprietary codebase that is a "
                "legal exposure, not a security one — and it is the kind of finding an auditor asks about first."
                if f.license_category == "strong-copyleft"
                else "The licence is undeclared, so the legal status of this component is unknown and cannot be signed off."
            ),
            fix=f"Replace {f.library_name} with a permissively-licensed equivalent, or obtain a commercial licence.",
            confidence=0.9,
            source="templated",
        )
    if f.status == "unmaintained":
        years = (f.staleness_days or 0) / 365
        return Narrative(
            attack_chain=f"{f.library_name}@{f.version} has had no release in {years:.1f} years.",
            why_it_matters=(
                "An unmaintained component will not receive a patch when the next CVE lands — the exposure is future, "
                "not present. DORA treats this as concentration risk in the third-party register."
            ),
            fix=f"Move to a maintained fork or replace {f.library_name}; if neither is possible, record an accepted risk.",
            confidence=0.75,
            source="templated",
        )
    return Narrative(
        attack_chain="No issue detected.",
        why_it_matters="This component matched no CVE, no licence conflict, and is actively maintained.",
        fix="No action.",
        confidence=0.6,
        source="templated",
    )


PROMPT = """You are a supply-chain security analyst. Rewrite the FACTS below as a short, precise briefing.

Rules:
- Use ONLY the facts given. Never invent a CVE, version, score, or date.
- If a fact is absent, say nothing about it.
- Three fields, 1-2 sentences each: attack_chain, why_it_matters, fix.
- Reply with JSON only: {"attack_chain": "...", "why_it_matters": "...", "fix": "..."}

FACTS:
%s
"""


def ollama_available() -> bool:
    try:
        with urllib.request.urlopen(f"{OLLAMA}/api/tags", timeout=1.5) as r:
            return r.status == 200
    except (urllib.error.URLError, OSError, TimeoutError):
        return False


def from_ollama(f: Finding) -> Narrative | None:
    """Local llama3.1, grounded on the deterministic facts. Any failure → None → template wins."""
    body = json.dumps(
        {
            "model": MODEL,
            "prompt": PROMPT % json.dumps(facts(f), indent=2),
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.2},
        }
    ).encode()
    req = urllib.request.Request(f"{OLLAMA}/api/generate", data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            payload = json.loads(json.loads(r.read())["response"])
        base = templated(f)
        return Narrative(
            attack_chain=str(payload["attack_chain"]),
            why_it_matters=str(payload["why_it_matters"]),
            fix=str(payload["fix"]),
            confidence=base.confidence,
            source=f"ollama:{MODEL}",
        )
    except (urllib.error.URLError, OSError, TimeoutError, KeyError, ValueError, ValidationError):
        return None


def explain(f: Finding, *, use_llm: bool = False) -> Narrative:
    if use_llm and ollama_available():
        n = from_ollama(f)
        if n:
            return n
    return templated(f)
