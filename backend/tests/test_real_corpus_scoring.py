"""Scoring rules for the real-repository evaluation.

The numbers this produces are the ones that get published, so the arithmetic is held to the rules
the protocol fixed rather than to whatever the implementation happens to do:

* an abstention counts against recall, because a tool that answers UNKNOWN to everything must not
  score 100%;
* a case the labeller marked UNKNOWN is excluded from precision and recall and reported as an
  abstention of the corpus, which is a different thing from the analyser abstaining;
* `POTENTIALLY_REACHABLE` counts as a positive, since it is an assertion that a path may exist;
* the breakdowns are computed on the same rows as the headline, so a per-route table cannot
  disagree with the totals.

These are pure functions over result rows, so no clone and no network.
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import evaluate_real_reachability as ev  # noqa: E402


def row(expected: str, actual: str, **extra: object) -> dict:
    base = {
        "case_id": f"case-{expected}-{actual}-{len(extra)}",
        "expected": expected,
        "actual": actual,
        "selection": "code_search_positive",
        "advisory_id": "CVE-2020-14343",
        "negative_kind": "",
    }
    base.update(extra)
    return base


def test_a_perfect_run_scores_one() -> None:
    s = ev.score([row("REACHABLE", "REACHABLE"), row("NOT_OBSERVED", "NOT_OBSERVED")])
    assert s["precision"] == 1.0
    assert s["recall"] == 1.0
    assert s["tp"] == 1 and s["tn"] == 1 and s["fp"] == 0 and s["fn"] == 0


def test_a_false_positive_lowers_precision() -> None:
    """Claiming a path in code that has none is the error that destroys trust in the tool."""
    s = ev.score([row("REACHABLE", "REACHABLE"), row("NOT_OBSERVED", "REACHABLE")])
    assert s["fp"] == 1
    assert s["precision"] == 0.5
    assert s["recall"] == 1.0


def test_a_missed_call_lowers_recall() -> None:
    s = ev.score([row("REACHABLE", "NOT_OBSERVED"), row("REACHABLE", "REACHABLE")])
    assert s["fn"] == 1
    assert s["recall"] == 0.5


def test_an_analyser_abstention_counts_against_recall() -> None:
    """Otherwise answering UNKNOWN to everything would score perfectly."""
    s = ev.score([row("REACHABLE", "UNKNOWN"), row("REACHABLE", "REACHABLE")])
    assert s["recall"] == 0.5, "an UNKNOWN on a reachable case is a miss, not a free pass"
    assert s["abstained"] == 1


def test_abstaining_on_everything_scores_zero_recall() -> None:
    s = ev.score([row("REACHABLE", "UNKNOWN") for _ in range(5)])
    assert s["recall"] == 0.0
    assert s["coverage"] == 0.0


def test_an_abstention_on_a_negative_is_not_a_false_positive() -> None:
    """UNKNOWN is not an assertion that a path exists, so it must not be punished as one."""
    s = ev.score([row("NOT_OBSERVED", "UNKNOWN"), row("REACHABLE", "REACHABLE")])
    assert s["fp"] == 0
    assert s["precision"] == 1.0


def test_potentially_reachable_counts_as_a_positive() -> None:
    """It asserts a path may exist, so it is held to the same standard as REACHABLE."""
    good = ev.score([row("REACHABLE", "POTENTIALLY_REACHABLE")])
    assert good["tp"] == 1 and good["recall"] == 1.0
    bad = ev.score([row("NOT_OBSERVED", "POTENTIALLY_REACHABLE")])
    assert bad["fp"] == 1 and bad["precision"] == 0.0


def test_a_case_the_labeller_could_not_settle_is_excluded_from_precision_and_recall() -> None:
    """The corpus abstaining is not the analyser abstaining, and mixing them would hide both."""
    rows = [row("REACHABLE", "REACHABLE"), row("UNKNOWN", "REACHABLE"), row("UNKNOWN", "NOT_OBSERVED")]
    s = ev.score(rows)
    assert s["scored"] == 1
    assert s["unlabelled_by_design"] == 2
    assert s["precision"] == 1.0 and s["recall"] == 1.0


def test_exact_agreement_is_reported_separately_from_precision() -> None:
    rows = [row("REACHABLE", "REACHABLE"), row("NOT_OBSERVED", "REACHABLE")]
    s = ev.score(rows)
    assert s["exact"] == 0.5


def test_confidence_interval_is_wide_on_a_small_sample() -> None:
    """A tiny sample with a perfect score must not be reported as certainty."""
    s = ev.score([row("REACHABLE", "REACHABLE")])
    low, high = s["precision_ci"]
    assert low < 0.3, f"a single observation cannot support a tight lower bound, got {low}"
    assert high == 1.0


def test_confidence_interval_tightens_as_the_sample_grows() -> None:
    small = ev.score([row("REACHABLE", "REACHABLE") for _ in range(3)])
    larger = ev.score([row("REACHABLE", "REACHABLE") for _ in range(40)])
    assert larger["precision_ci"][0] > small["precision_ci"][0]


def test_breakdowns_sum_to_the_headline() -> None:
    """A per-route table that disagrees with the totals is worse than no table."""
    rows = [
        row("REACHABLE", "REACHABLE", selection="code_search_positive"),
        row("NOT_OBSERVED", "REACHABLE", selection="dependent_negative"),
        row("NOT_OBSERVED", "NOT_OBSERVED", selection="dependent_negative"),
    ]
    s = ev.score(rows)
    by_route = ev.breakdown(rows, "selection")
    assert sum(v["scored"] for v in by_route.values()) == s["scored"]
    assert sum(v["tp"] for v in by_route.values()) == s["tp"]
    assert sum(v["fp"] for v in by_route.values()) == s["fp"]


def test_hard_and_trivial_negatives_are_scored_separately() -> None:
    """Easy negatives inflate precision, so the report has to separate them."""
    rows = [
        row("NOT_OBSERVED", "NOT_OBSERVED", negative_kind="trivial"),
        row("NOT_OBSERVED", "REACHABLE", negative_kind="hard"),
    ]
    by_kind = ev.breakdown(rows, "negative_kind")
    assert by_kind["trivial"]["fp"] == 0
    assert by_kind["hard"]["fp"] == 1


def test_disagreements_are_listed_with_both_verdicts() -> None:
    rows = [row("REACHABLE", "NOT_OBSERVED", case_id="missed"), row("REACHABLE", "REACHABLE")]
    disagreements = ev.disagreements(rows)
    assert [d["case_id"] for d in disagreements] == ["missed"]
    assert disagreements[0]["expected"] == "REACHABLE"
    assert disagreements[0]["actual"] == "NOT_OBSERVED"


def test_an_engine_error_is_a_recorded_failure_not_a_skipped_case() -> None:
    """A case the analyser crashed on must not quietly leave the denominator."""
    rows = [row("REACHABLE", "ERROR", error="SyntaxError in app.py")]
    s = ev.score(rows)
    assert s["errors"] == 1
    assert s["recall"] == 0.0, "a crash on a reachable case is a miss"


def test_empty_input_does_not_divide_by_zero() -> None:
    s = ev.score([])
    assert s["precision"] == 0.0 and s["recall"] == 0.0 and s["scored"] == 0


# --- a per-advisory verdict must not be read as a per-symbol one ---------------------------------

class _Loc:
    def __init__(self, path: str, line: int) -> None:
        self.path, self.start_line = path, line


class _Node:
    def __init__(self, node_type: str, node_id: str, path: str = "", line: int = 0) -> None:
        self.node_type, self.node_id = node_type, node_id
        self.location = _Loc(path, line) if path else None


class _Path:
    def __init__(self, nodes: list[_Node]) -> None:
        self.nodes = nodes


class _Trace:
    def __init__(self, status: str, paths: list[_Path]) -> None:
        self.status, self.paths = status, paths
        self.mapping_evidence: list[object] = []


def test_a_trace_resolving_another_symbol_is_not_this_symbol_being_found() -> None:
    """The engine answers per advisory; a case asks about one symbol of that advisory.

    CVE-2020-14343 catalogues both `yaml.load` and `yaml.full_load`. Three repositories call
    `yaml.load`, so the advisory is reachable in each, and the first version of this harness scored
    that as the engine claiming `yaml.full_load` was reachable. It never claimed any such thing:
    the trace's sink node says `yaml.load`. Those were three false positives belonging to the
    harness, and this is the test that stops them coming back.
    """
    trace = _Trace("REACHABLE", [_Path([_Node("entrypoint", "app:main"), _Node("external_symbol", "yaml.load", "app.py", 12)])])

    assert ev.status_for_symbol(trace, "yaml.load") == "REACHABLE"
    assert ev.status_for_symbol(trace, "yaml.full_load") == "NOT_OBSERVED"


def test_a_trace_reaching_several_symbols_answers_for_each() -> None:
    trace = _Trace("REACHABLE", [
        _Path([_Node("entrypoint", "a:f"), _Node("external_symbol", "yaml.load", "a.py", 1)]),
        _Path([_Node("entrypoint", "b:g"), _Node("external_symbol", "yaml.full_load", "b.py", 2)]),
    ])
    assert ev.status_for_symbol(trace, "yaml.load") == "REACHABLE"
    assert ev.status_for_symbol(trace, "yaml.full_load") == "REACHABLE"


def test_an_unknown_trace_stays_unknown_for_every_symbol() -> None:
    """Incomplete coverage is not evidence that a particular symbol is absent."""
    trace = _Trace("UNKNOWN", [])
    assert ev.status_for_symbol(trace, "yaml.load") == "UNKNOWN"


def test_a_not_observed_trace_is_not_observed_for_every_symbol() -> None:
    trace = _Trace("NOT_OBSERVED", [])
    assert ev.status_for_symbol(trace, "bleach.clean") == "NOT_OBSERVED"


def test_potentially_reachable_is_preserved_for_the_symbol_it_reached() -> None:
    trace = _Trace("POTENTIALLY_REACHABLE", [
        _Path([_Node("entrypoint", "a:f"), _Node("external_symbol", "lxml.html.clean.Cleaner", "a.py", 3)])
    ])
    assert ev.status_for_symbol(trace, "lxml.html.clean.Cleaner") == "POTENTIALLY_REACHABLE"
    assert ev.status_for_symbol(trace, "lxml.html.clean.clean_html") == "NOT_OBSERVED"


# --- a verdict must be supported by the interval, not by the point estimate --------------------

def test_a_target_is_passed_only_when_the_interval_clears_it() -> None:
    """100% on one observation is not evidence that a 90% target is met.

    The dev corpus baseline printed "Precision 100.0% PASS" on TP 1 / FP 0, with a Wilson interval
    of [0.21, 1.00], while the negative table on the same page showed the engine identified zero of
    14 negatives. The point estimate was right and the verdict was meaningless.
    """
    assert ev.verdict(1.0, [0.95, 1.0], 0.90) == "PASS"


def test_a_target_is_failed_only_when_the_interval_excludes_it() -> None:
    assert ev.verdict(0.059, [0.01, 0.27], 0.85) == "FAIL"


def test_an_interval_straddling_the_target_is_inconclusive() -> None:
    """The honest answer when the sample cannot distinguish success from luck."""
    assert ev.verdict(1.0, [0.21, 1.00], 0.90) == "INCONCLUSIVE"
    assert ev.verdict(1.0, [0.57, 1.00], 0.90) == "INCONCLUSIVE"


def test_a_single_observation_is_never_a_pass() -> None:
    s = ev.score([row("REACHABLE", "REACHABLE")])
    assert ev.verdict(s["precision"], s["precision_ci"], 0.90) == "INCONCLUSIVE"


def test_a_large_clean_sample_does_pass() -> None:
    """The rule must not make a genuine result unreportable."""
    s = ev.score([row("REACHABLE", "REACHABLE") for _ in range(200)])
    assert ev.verdict(s["precision"], s["precision_ci"], 0.90) == "PASS"


def test_an_empty_sample_is_inconclusive_not_a_failure() -> None:
    s = ev.score([])
    assert ev.verdict(s["precision"], s["precision_ci"], 0.90) == "INCONCLUSIVE"


# --------------------------------------------------------------------------
# the diagnosis section describes the run it is printed in, and nothing else
# --------------------------------------------------------------------------

def miss(case_id: str, reason: str) -> dict:
    return row("REACHABLE", "UNKNOWN", case_id=case_id, reasons=[reason], evidence=["a.py:1"],
               entrypoints=0, entrypoint_kinds="none")


def test_the_diagnosis_names_only_cases_from_this_run() -> None:
    """The first version narrated the held-out baseline in prose (`flack`, `coscup-volunteer`,
    `bleach_extras-cleaner`, "a Django URLconf ... invisible to it") and printed that prose into
    every report, including the development corpus's, which contains none of those cases."""
    rows = [
        miss("dev-a", "no_entrypoints_detected"),
        row("NOT_OBSERVED", "NOT_OBSERVED", case_id="dev-b", negative_kind="hard",
            entrypoints=1, entrypoint_kinds="main_guard", reasons=[]),
    ]

    text = "\n".join(ev.diagnosis(rows))

    assert "dev-a" in text
    for stale in ("flack", "coscup", "openwebtext", "bleach_extras", "invisible"):
        assert stale not in text, stale


def test_abstentions_are_grouped_by_the_engines_own_reason() -> None:
    rows = [
        miss("dev-a", "entrypoint_coverage_insufficient:0.07"),
        miss("dev-b", "entrypoint_coverage_insufficient:0.13"),
        miss("dev-c", "dynamic_frontier_reachable"),
    ]

    text = "\n".join(ev.diagnosis(rows))

    assert "| `entrypoint_coverage_insufficient` | 2 | `dev-a`, `dev-b` |" in text
    assert "| `dynamic_frontier_reachable` | 1 | `dev-c` |" in text


def test_a_run_without_silent_negatives_says_so() -> None:
    text = "\n".join(ev.diagnosis([miss("dev-a", "no_entrypoints_detected")]))

    assert "**Asserted a negative, 0 cases.** None." in text


def test_a_silent_negative_is_listed_with_its_evidence() -> None:
    rows = [row("REACHABLE", "NOT_OBSERVED", case_id="dev-s", evidence=["steg.py:63"],
                entrypoints=1, entrypoint_kinds="main_guard", reasons=["no_resolved_path_from_entrypoint"])]

    text = "\n".join(ev.diagnosis(rows))

    assert "**Asserted a negative, 1 cases.**" in text
    assert "`dev-s`" in text and "steg.py:63" in text
