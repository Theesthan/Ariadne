"""The metrics are the product. These tests fail the build if any PRD §3 target regresses."""
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from app import engine
from app.matching import version_matches
from app.scoring import BAND

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "sample_data"
VULN = {"vulnerable", "transitive_vuln"}


@pytest.fixture(scope="module")
def run():
    return engine.analyze(SAMPLE)


@pytest.fixture(scope="module")
def labels():
    with (SAMPLE / "dependency_labels.csv").open(newline="", encoding="utf-8") as fh:
        return {r["dep_id"]: r for r in csv.DictReader(fh)}


@pytest.fixture(scope="module")
def preds(run):
    return {f.dep_id: f for f in run.findings}


def _recall(labels, preds, statuses) -> float:
    ids = [d for d, l in labels.items() if l["risk_status"] in statuses]
    hit = sum(1 for d in ids if d in preds and preds[d].status != "clean")
    return 100.0 * hit / len(ids)


def test_transitive_resolution_is_total(labels, preds):
    """PRD §3: 100%. Sacred — no labelled transitive vulnerability may ever be missed."""
    missed = [
        d for d, l in labels.items()
        if l["risk_status"] == "transitive_vuln" and (d not in preds or preds[d].status == "clean")
    ]
    assert missed == [], f"missed transitive vulns: {missed}"
    assert _recall(labels, preds, {"transitive_vuln"}) == 100.0


def test_detection_rate(labels, preds):
    assert _recall(labels, preds, VULN) > 85.0


def test_license_conflict_detection(labels, preds):
    assert _recall(labels, preds, {"license_conflict"}) > 90.0


def test_false_positive_rate(labels, preds):
    clean = [d for d, l in labels.items() if l["risk_status"] == "clean"]
    flagged = sum(1 for d in clean if preds[d].status != "clean")
    assert 100.0 * flagged / len(clean) < 20.0


def test_severity_accuracy(labels, preds):
    ok = sum(1 for d, l in labels.items() if preds[d].severity == l["severity"])
    assert 100.0 * ok / len(labels) >= 80.0


def test_risk_score_within_10_of_reference(labels, preds):
    """PRD §3 metric 5. The labels carry no numeric score, so the reference is the
    canonical score of the labelled severity (see scoring.BAND / DATA_NOTES.md)."""
    off = [
        (d, preds[d].risk_score, BAND[l["severity"]])
        for d, l in labels.items()
        if abs(preds[d].risk_score - BAND[l["severity"]]) > 10.0
    ]
    assert not off, f"{len(off)} deps scored >10 points from the reference, e.g. {off[:3]}"


def test_transitive_paths_are_traced(run):
    """Every transitive finding can show the analyst the chain that reaches it."""
    for f in run.risky():
        if f.status == "transitive_vuln":
            assert f.paths and f.paths[0].nodes, f"no path traced for {f.dep_id}"


def test_log4shell_money_shot(run):
    """The demo case: log4j-core@2.14.1 buried in payments-api, KEV, reachable via a multi-hop chain."""
    f = next(f for f in run.findings if f.library_name == "log4j-core")
    assert f.app_id == "app-01"
    assert f.cve_id == "CVE-2021-44228"
    assert f.status == "transitive_vuln" and f.severity == "critical" and f.kev
    assert f.depth >= 3 and len(f.paths[0].nodes) >= 4


def test_agent_intent_resolution(run):
    """The dock's 'take me to / open / detonate' layer — a navigation miss on stage reads as broken.
    Typos, shorthand, spaces-for-hyphens and page-vs-app collisions must all resolve."""
    from app import copilot

    cases = {
        "open app 1": "/apps/app-01",
        "take me to payments": "/apps/app-01",
        "open the paymets api": "/apps/app-01",  # typo
        "detonate log4j": "/contagion?target=log4j-core",  # shorthand
        "detonate lib npm 27": "/contagion?target=lib-npm-27",  # spaces for hyphens
        "take me to the report": "/report",  # must beat fuzzy 'reporting-svc'
        "open reporting svc": "/apps/app-05",  # and the app must still be reachable
        "go home": "/dashboard",
        "what should I patch first?": None,  # a question is never hijacked into navigation
    }
    for q, want in cases.items():
        act = copilot.detect_action(run, q)
        assert (act["href"] if act else None) == want, f"{q!r} resolved to {act}"


def test_ml_can_never_lower_an_established_fact(run):
    """The classifier may raise suspicion on a clean component; it may not touch a finding the
    backbone established. PRD §0 — if a model disagrees with a fact, the fact wins."""
    from app import ml

    for f in run.risky():
        assert ml.advise(f, model_risk=0.99) == f  # a confident model cannot move a real finding
        assert ml.advise(f, model_risk=0.01) == f
    clean = next(f for f in run.findings if f.status == "clean")
    advised = ml.advise(clean, model_risk=0.95)
    assert advised.status == "clean" and advised.risk_score == clean.risk_score
    assert advised.priority >= clean.priority  # it may only raise attention


def test_vex_can_never_change_a_graded_bit(run):
    """A hostile VEX doc claiming everything is not_affected must not suppress a single finding.

    Policy change (PRD v2 A04): v1 let *any* not_affected statement de-prioritise a finding to 0.
    The conservative policy now requires a trusted, in-date, product- and version-matched statement
    with a real justification, so an inline overlay with no provenance buys nothing at all. The
    graded bits were safe before and are still safe; the de-prioritisation is what got stricter.
    See backend/tests/test_vex_conflicts.py for the full invariant set."""
    hostile = {(f.cve_id, f.purl): ("not_affected", "hostile") for f in run.findings if f.cve_id}
    after = {f.dep_id: f for f in engine.analyze(SAMPLE, vex=hostile).findings}
    assert all(after[f.dep_id].status == f.status for f in run.findings)
    assert all(after[f.dep_id].severity == f.severity for f in run.findings)
    assert all(after[f.dep_id].risk_score == f.risk_score for f in run.findings)
    assert not any(after[f.dep_id].vex_suppressed for f in run.findings)
    assert all(after[f.dep_id].priority == f.priority for f in run.findings)
    denied = {r for f in run.findings if f.cve_id for r in after[f.dep_id].vex_reasons}
    assert "vex_untrusted_issuer" in denied


def test_status_precedence_and_clean_default(run):
    assert {f.status for f in run.findings} <= {
        "clean", "vulnerable", "transitive_vuln", "license_conflict", "unmaintained"
    }
    assert all(f.severity == "none" for f in run.findings if f.status == "clean")


@pytest.mark.parametrize(
    "version,spec,expected",
    [
        ("2.14.1", "2.14.1", True),
        ("2.14.1", "2.15.0", False),
        ("2.14.1", ">=2.0.0,<2.15.0", True),
        ("2.15.0", ">=2.0.0 <2.15.0", False),
        ("2.14.1", "[2.0,2.14.1]", True),
        ("2.14.2", "[2.0,2.14.1]", False),
        ("1.2.3", "^1.0.0", True),
        ("2.0.0", "^1.0.0", False),
        ("4.17.19", "*", True),
    ],
)
def test_version_matching(version, spec, expected):
    assert version_matches(version, spec) is expected
