"""Score the AST reachability engine against the labelled fixture families.

Usage:
    python scripts/evaluate_reachability.py [repos_dir] [--json OUT] [--quiet]

Reads every `sample_data/repos/*/fixture.json`, runs the real engine over the
sibling source tree, and compares each case against its recorded expected status
and rationale. Prints a per-case table, a confusion matrix, precision, recall and
coverage, then exits non-zero if any gate is missed.

What these numbers are and are not. The advisories, affected version ranges and
symbol mappings are real and were checked against api.osv.dev. The source trees
are authored fixtures, written to exercise one resolver behaviour each. So this
measures resolver correctness on controlled inputs. It is NOT an independent
real-world accuracy measurement, and no real-world claim should be made from it
(PRD v2 section 7). A miss is printed as FAIL and left visible.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.ast_reachability import analyze_reachability  # noqa: E402

#: Statuses that count as "this finding was flagged as reachable".
POSITIVE = {"REACHABLE", "POTENTIALLY_REACHABLE"}
#: Labels we hold the engine to numerically. UNKNOWN labels are abstention cases.
DETERMINATE = {"REACHABLE", "NOT_OBSERVED"}

PRECISION_TARGET = 0.90
RECALL_TARGET = 0.85
EXACT_TARGET = 1.00


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "repos",
        nargs="?",
        default=str(REPO_ROOT / "sample_data" / "repos"),
        help="directory of fixture families (default: sample_data/repos)",
    )
    parser.add_argument("--json", dest="json_out", help="also write the full result as JSON")
    parser.add_argument("--quiet", action="store_true", help="print the summary only")
    args = parser.parse_args(argv)

    repos = Path(args.repos)
    if not repos.is_dir():
        print(f"FAIL  fixture directory not found: {repos}")
        return 2
    manifests = sorted(repos.glob("*/fixture.json"))
    if not manifests:
        print(f"FAIL  no fixture.json found under {repos}")
        return 2

    results = [row for manifest in manifests for row in _evaluate_family(manifest)]
    summary = _summarize(results)
    if not args.quiet:
        _print_table(results)
    _print_summary(summary, len(manifests))

    if args.json_out:
        payload = {"cases": results, "summary": summary}
        Path(args.json_out).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        print(f"\nwrote {args.json_out}")

    return 0 if summary["all_gates_pass"] else 1


# --------------------------------------------------------------------------
# running one family
# --------------------------------------------------------------------------

def _evaluate_family(manifest: Path) -> list[dict]:
    spec = json.loads(manifest.read_text(encoding="utf-8"))
    source = manifest.parent / spec["source_root"]
    rows: list[dict] = []
    try:
        report = analyze_reachability(
            str(source),
            spec["sbom_occurrences"],
            spec["advisories"],
            app_id=spec["app_id"],
            module_map=spec.get("module_map") or {},
            declared_entrypoints=tuple(spec.get("entrypoints") or ()),
        )
    except Exception as exc:  # the engine must never crash on a fixture
        for case in spec["cases"]:
            rows.append(
                _row(
                    spec,
                    case,
                    actual="ENGINE_ERROR",
                    paths=0,
                    failures=[f"{type(exc).__name__}: {exc}"],
                )
            )
        return rows

    for case in spec["cases"]:
        trace = report.trace_for(case["cve_id"], case["occurrence_id"])
        if trace is None:
            rows.append(
                _row(spec, case, actual="NO_TRACE", paths=0, failures=["engine emitted no trace"])
            )
            continue
        rows.append(
            _row(
                spec,
                case,
                actual=trace.status,
                paths=len(trace.paths),
                failures=_check_case(case, trace, report),
            )
        )
    return rows


def _check_case(case: dict, trace, report) -> list[str]:
    """Every extra expectation the manifest records, beyond the status itself."""
    problems: list[str] = []
    if trace.status != case["expected_status"]:
        problems.append(f"expected {case['expected_status']}, got {trace.status}")

    minimum = case.get("expect_min_paths")
    if minimum is not None and len(trace.paths) < minimum:
        problems.append(f"expected at least {minimum} path(s), got {len(trace.paths)}")
    maximum = case.get("expect_max_paths")
    if maximum is not None and len(trace.paths) > maximum:
        problems.append(f"expected at most {maximum} path(s), got {len(trace.paths)}")

    symbol = case.get("expect_sink_symbol")
    if symbol is not None:
        catalogued = {evidence.symbol_fqn for evidence in trace.mapping_evidence}
        if trace.paths:
            reached = {path.sink_symbol for path in trace.paths}
            if symbol not in reached:
                problems.append(f"expected a path into {symbol}, reached {sorted(reached)}")
        elif catalogued and symbol not in catalogued:
            problems.append(f"expected {symbol} in the mapping evidence, got {sorted(catalogued)}")

    wanted_file = case.get("expect_path_file")
    if wanted_file is not None and trace.paths:
        files = {
            node.location.path
            for path in trace.paths
            for node in path.nodes
            if node.location is not None
        }
        suffix = wanted_file.split("/", 1)[-1] if "/" in wanted_file else wanted_file
        if not any(path_file.endswith(suffix.split("/")[-1]) for path_file in files):
            problems.append(f"expected evidence in {wanted_file}, saw {sorted(files)}")

    nodes = case.get("expect_min_path_nodes")
    if nodes is not None and trace.paths:
        longest = max(len(path.nodes) for path in trace.paths)
        if longest < nodes:
            problems.append(f"expected a path of at least {nodes} nodes, longest was {longest}")

    entrypoints = case.get("expect_min_entrypoints")
    if entrypoints is not None:
        distinct = {path.entrypoint for path in trace.paths}
        if len(distinct) < entrypoints:
            problems.append(
                f"expected {entrypoints} distinct entrypoints, got {sorted(distinct)}"
            )

    reason = case.get("expect_unresolved_reason")
    if reason is not None and reason not in trace.unresolved_reasons:
        problems.append(f"expected reason {reason!r}, got {list(trace.unresolved_reasons)}")

    if case.get("expect_synthetic"):
        if not any(evidence.synthetic for evidence in trace.mapping_evidence):
            problems.append("expected the mapping evidence to be marked synthetic")
        if not report.uses_synthetic_sinks:
            problems.append("expected the report to declare uses_synthetic_sinks")
    return problems


def _row(spec: dict, case: dict, *, actual: str, paths: int, failures: list[str]) -> dict:
    return {
        "family": spec["family"],
        "case_id": case["case_id"],
        "cve_id": case["cve_id"],
        "occurrence_id": case["occurrence_id"],
        "expected": case["expected_status"],
        "actual": actual,
        "paths": paths,
        "rationale": case.get("rationale", ""),
        "failures": failures,
        "ok": not failures,
    }


# --------------------------------------------------------------------------
# scoring
# --------------------------------------------------------------------------

def _summarize(results: list[dict]) -> dict:
    exact = sum(1 for r in results if r["expected"] == r["actual"])
    total = len(results)
    determinate = [r for r in results if r["expected"] in DETERMINATE]
    answered = [r for r in determinate if r["actual"] in POSITIVE or r["actual"] == "NOT_OBSERVED"]

    tp = sum(1 for r in answered if r["expected"] == "REACHABLE" and r["actual"] in POSITIVE)
    fp = sum(1 for r in answered if r["expected"] == "NOT_OBSERVED" and r["actual"] in POSITIVE)
    tn = sum(1 for r in answered if r["expected"] == "NOT_OBSERVED" and r["actual"] == "NOT_OBSERVED")
    fn = sum(1 for r in answered if r["expected"] == "REACHABLE" and r["actual"] == "NOT_OBSERVED")
    abstained = len(determinate) - len(answered)
    expected_positive = sum(1 for r in determinate if r["expected"] == "REACHABLE")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    # Strict recall: an abstention on an expected-REACHABLE case counts as a miss.
    recall = tp / expected_positive if expected_positive else 0.0
    recall_answered = tp / (tp + fn) if (tp + fn) else 0.0
    coverage = len(answered) / len(determinate) if determinate else 0.0
    exact_rate = exact / total if total else 0.0

    gates = {
        "exact_status": exact_rate >= EXACT_TARGET,
        "precision": precision >= PRECISION_TARGET,
        "recall": recall >= RECALL_TARGET,
        "no_case_failures": all(r["ok"] for r in results),
    }
    return {
        "cases": total,
        "exact_matches": exact,
        "exact_rate": exact_rate,
        "determinate": len(determinate),
        "answered": len(answered),
        "abstained": abstained,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": precision,
        "precision_ci95": _wilson(tp, tp + fp),
        "recall": recall,
        "recall_ci95": _wilson(tp, expected_positive),
        "recall_on_answered": recall_answered,
        "coverage": coverage,
        "failing_cases": [r["case_id"] for r in results if not r["ok"]],
        "gates": gates,
        "all_gates_pass": all(gates.values()),
    }


def _wilson(successes: int, trials: int) -> list[float]:
    """95% Wilson score interval. Honest about tiny samples, unlike a normal CI."""
    if trials == 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    phat = successes / trials
    denominator = 1 + z * z / trials
    centre = (phat + z * z / (2 * trials)) / denominator
    margin = z * math.sqrt(phat * (1 - phat) / trials + z * z / (4 * trials * trials)) / denominator
    return [round(max(0.0, centre - margin), 4), round(min(1.0, centre + margin), 4)]


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def _print_table(results: list[dict]) -> None:
    print("Ariadne reachability evaluation")
    print(
        "  advisory data: real (OSV-verified ranges) | source trees: authored fixtures\n"
        "  resolver correctness on controlled inputs, not an independent accuracy claim\n"
    )
    header = f"{'family':<24} {'case':<34} {'expected':<22} {'actual':<22} {'paths':>5}  result"
    print(header)
    print("-" * len(header))
    for row in results:
        verdict = "PASS" if row["ok"] else "FAIL"
        print(
            f"{row['family']:<24} {row['case_id']:<34} {row['expected']:<22} "
            f"{row['actual']:<22} {row['paths']:>5}  {verdict}"
        )
        for problem in row["failures"]:
            print(f"{'':<24} {'':<34} -> {problem}")
            print(f"{'':<24} {'':<34}    expected because: {row['rationale']}")


def _print_summary(summary: dict, families: int) -> None:
    confusion = summary["confusion"]
    print(
        f"\n{families} fixture families, {summary['cases']} labelled cases "
        f"({summary['determinate']} determinate, "
        f"{summary['cases'] - summary['determinate']} abstention labels)"
    )
    print("\nconfusion matrix over answered determinate cases")
    print(f"  true positive  {confusion['tp']:>3}    false positive {confusion['fp']:>3}")
    print(f"  false negative {confusion['fn']:>3}    true negative  {confusion['tn']:>3}")
    print(f"  abstained (UNKNOWN on a determinate label) {summary['abstained']:>3}")

    rows = [
        ("exact status match", summary["exact_rate"], EXACT_TARGET, None),
        ("precision", summary["precision"], PRECISION_TARGET, summary["precision_ci95"]),
        ("recall (abstentions count as misses)", summary["recall"], RECALL_TARGET, summary["recall_ci95"]),
    ]
    print()
    for label, value, target, interval in rows:
        verdict = "PASS" if value >= target else "FAIL"
        band = f"  95% CI [{interval[0]:.2f}, {interval[1]:.2f}]" if interval else ""
        print(f"  {label:<40} {value * 100:6.1f}%   target >={target * 100:.0f}%   {verdict}{band}")
    print(f"  {'recall on answered cases only':<40} {summary['recall_on_answered'] * 100:6.1f}%")
    print(f"  {'coverage (answered / determinate)':<40} {summary['coverage'] * 100:6.1f}%")

    if summary["all_gates_pass"]:
        print("\nALL GATES PASS")
    else:
        failed = sorted(name for name, ok in summary["gates"].items() if not ok)
        print(f"\nFAIL  gates not met: {', '.join(failed)}")
        if summary["failing_cases"]:
            print(f"FAIL  failing cases: {', '.join(summary['failing_cases'])}")


if __name__ == "__main__":
    raise SystemExit(main())
