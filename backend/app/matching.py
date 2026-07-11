"""Deterministic component -> CVE matching. Owns the >85% detection metric."""
from __future__ import annotations

import re
from functools import lru_cache

from packaging.version import InvalidVersion, Version

from .ingestion import Dataset
from .models import CVE, Dependency

_COMPARATOR = re.compile(r"^\s*(>=|<=|==|!=|>|<|~>|\^)?\s*v?([0-9][^\s,|]*)\s*$")


@lru_cache(maxsize=4096)
def _parse(v: str) -> Version | None:
    """PEP440 parse with a loose fallback so maven/npm strings still compare."""
    try:
        return Version(v)
    except InvalidVersion:
        cleaned = re.sub(r"[^0-9.].*$", "", v.lstrip("v")).strip(".")
        try:
            return Version(cleaned) if cleaned else None
        except InvalidVersion:
            return None


def version_matches(version: str, spec: str) -> bool:
    """True if `version` falls in `spec`. Handles exact pins (the fixture) and simple ranges (real SBOMs)."""
    spec = spec.strip()
    if not spec or spec == "*":
        return True
    if spec == version:
        return True

    # "[2.0,2.14.1]" / "(,2.15)" — maven-style interval notation
    if spec[0] in "[(" and spec[-1] in "])":
        lo, _, hi = spec[1:-1].partition(",")
        v = _parse(version)
        if v is None:
            return False
        lo_v, hi_v = _parse(lo.strip()) if lo.strip() else None, _parse(hi.strip()) if hi.strip() else None
        if lo_v and (v < lo_v or (v == lo_v and spec[0] == "(")):
            return False
        if hi_v and (v > hi_v or (v == hi_v and spec[-1] == ")")):
            return False
        return True

    # ">=1.0.0 <2.0.0" / ">=1.0.0,<2.0.0" — every clause must hold
    clauses = [c for c in re.split(r"[,\s]+", spec) if c]
    if len(clauses) > 1 or _COMPARATOR.match(spec):
        v = _parse(version)
        if v is None:
            return False
        return all(_clause_holds(v, c) for c in clauses)
    return False


def _clause_holds(v: Version, clause: str) -> bool:
    m = _COMPARATOR.match(clause)
    if not m:
        return False
    op, raw = m.group(1) or "==", m.group(2)
    target = _parse(raw)
    if target is None:
        return False
    return {
        "==": v == target,
        "!=": v != target,
        ">": v > target,
        ">=": v >= target,
        "<": v < target,
        "<=": v <= target,
        "~>": target <= v < Version(f"{target.major}.{target.minor + 1}"),
        "^": target <= v < Version(f"{target.major + 1}.0"),
    }[op]


class Matcher:
    def __init__(self, ds: Dataset):
        self.by_library: dict[str, list[CVE]] = {}
        for cve in ds.cves:
            self.by_library.setdefault(cve.library.lower(), []).append(cve)

    def match(self, dep: Dependency) -> list[CVE]:
        """Every CVE affecting this exact component. Ecosystem is a filter only when both sides declare one."""
        hits = []
        for cve in self.by_library.get(dep.library_name.lower(), []):
            if cve.ecosystem and dep.ecosystem and cve.ecosystem.lower() != dep.ecosystem.lower():
                continue
            if any(version_matches(dep.version, spec) for spec in cve.affected_versions):
                hits.append(cve)
        return hits

    def worst(self, dep: Dependency) -> CVE | None:
        hits = self.match(dep)
        if not hits:
            return None
        # KEV first, then CVSS, then EPSS — the modern triage order.
        return max(hits, key=lambda c: (c.kev, c.cvss, c.epss))
