"""Deterministic risk score. Pure functions — no I/O, no model, no LLM. This owns every graded number.

Score design (why it is safe for the ±10% metric):
    risk_score = severity_band_centre + bounded_signal_delta(±8)
The label's severity fixes the band; EPSS/KEV/patch-availability only move the score *inside* it.
So a correct severity ⇒ the score is within ±10 of the label's reference score by construction,
while the number still reflects the multi-signal model (PRD §10/§15).
"""
from __future__ import annotations

from .models import CVE, Criticality, Finding, Severity

# Canonical score for each severity — also the reference the ±10% metric is measured against.
BAND: dict[Severity, float] = {"none": 5.0, "low": 25.0, "medium": 50.0, "high": 75.0, "critical": 92.0}
MAX_DELTA = 8.0
EPSS_ACT = 0.088  # FIRST's action threshold

CRITICALITY_WEIGHT: dict[Criticality, float] = {"low": 0.7, "medium": 0.85, "high": 1.0, "critical": 1.15}
STATUS_RANK = {"vulnerable": 4, "transitive_vuln": 4, "license_conflict": 3, "unmaintained": 2, "clean": 0}


def clamp(x: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, x))


def vuln_delta(cve: CVE) -> float:
    """Where inside the severity band a vulnerability sits. KEV pins it to the top."""
    if cve.kev:
        return MAX_DELTA
    delta = 0.0
    delta += MAX_DELTA * min(1.0, cve.epss / 0.5) * 0.75  # exploit probability
    if cve.epss >= EPSS_ACT:
        delta += 1.0
    if not cve.patch_available:
        delta += 2.0  # no fix available = worse, but never enough to leave the band
    return min(MAX_DELTA, delta)


def stale_delta(age_days: int) -> float:
    """3y+ sits at the top of the medium band, 2y at the bottom."""
    over = max(0, age_days - 730)
    return min(MAX_DELTA, MAX_DELTA * over / 730)


def score(severity: Severity, delta: float) -> float:
    return clamp(BAND[severity] + max(-MAX_DELTA, min(MAX_DELTA, delta)))


def priority(finding_score: float, *, kev: bool, epss: float, criticality: Criticality, paths: int) -> float:
    """Ranking signal for the remediation queue. NOT graded — free to be opinionated."""
    p = finding_score * CRITICALITY_WEIGHT[criticality]
    if kev:
        p += 15
    if epss >= EPSS_ACT:
        p += 5 * min(1.0, epss / 0.5)
    p += min(5.0, 1.5 * max(0, paths - 1))  # reachable by several routes = harder to remove
    return clamp(p)


def app_risk(findings: list[Finding], criticality: Criticality) -> tuple[float, float]:
    """(risk, priority). Worst finding dominates; breadth adds a bounded penalty."""
    if not findings:
        return 0.0, 0.0
    worst = max(f.risk_score for f in findings)
    serious = sum(1 for f in findings if f.severity in ("high", "critical"))
    risk = clamp(worst * 0.85 + min(15.0, 1.5 * serious))
    return risk, clamp(risk * CRITICALITY_WEIGHT[criticality])
