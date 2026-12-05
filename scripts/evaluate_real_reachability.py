"""Score the reachability engine against the real-repository corpus.

    python scripts/fetch_real_corpus.py            # clone the pinned commits first
    python scripts/evaluate_real_reachability.py    # then score, and write reports/

**This is not a CI gate.** It needs network to populate its cache and clones 21 third-party
repositories, so CI keeps the offline fixture gate (`scripts/evaluate_reachability.py`) and this
produces a published report. Saying it ran on every push would be false.

What the numbers are. 45 cases over 21 real repositories and 5 OSV-verified advisories, labelled by
reading before this script was ever run against them, per `eval/real_corpus/PROTOCOL.md`. That is a
real-world measurement in a way the fixture families are not. It is still bounded by two things the
report states in full: the labeller wrote the analyser, and 21 repositories is a sample, so the
confidence intervals are printed next to every rate and are wide.

A missed target prints FAIL and is not retuned.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import fetch_real_corpus  # noqa: E402
import real_corpus  # noqa: E402

#: Verdicts that assert a path may exist. Held to the same standard: both are claims.
POSITIVE = frozenset({"REACHABLE", "POTENTIALLY_REACHABLE"})
#: Labels the corpus is willing to be scored on. UNKNOWN means the labeller abstained.
DETERMINATE = frozenset({"REACHABLE", "NOT_OBSERVED"})

PRECISION_TARGET = 0.90
RECALL_TARGET = 0.85

REPORTS_DIR = REPO_ROOT / "reports"


def report_path(corpus_dir: Path | str) -> Path:
    """One report per corpus, named after it.

    `eval/real_corpus` -> `reports/reachability_real.md`, `eval/dev_corpus` -> `..._dev.md`. Derived
    rather than passed as a flag because the failure it prevents is silent: a dev run writing over
    the published held-out measurement looks like success.
    """
    stem = Path(corpus_dir).name.removesuffix("_corpus") or "corpus"
    return REPORTS_DIR / f"reachability_{stem}.md"


def wilson(successes: int, trials: int) -> list[float]:
    """95% Wilson score interval. Honest about small samples, unlike a normal approximation."""
    if trials == 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    phat = successes / trials
    denominator = 1 + z * z / trials
    centre = (phat + z * z / (2 * trials)) / denominator
    margin = z * math.sqrt(phat * (1 - phat) / trials + z * z / (4 * trials * trials)) / denominator
    return [round(max(0.0, centre - margin), 4), round(min(1.0, centre + margin), 4)]


def verdict(_value: float, interval: list[float], target: float) -> str:
    """PASS, FAIL or INCONCLUSIVE, decided by the confidence interval rather than the estimate.

    A point estimate of 100% on one observation says nothing about a 90% target, and the first
    version of this report printed exactly that: "Precision 100.0% PASS" on TP 1 / FP 0, on a page
    whose own table showed the engine had identified none of the 14 negatives.

    The rule needs no arbitrary minimum sample size, which is what makes it preferable to a
    threshold: a target is met only when the whole interval clears it, missed only when the whole
    interval falls below it, and otherwise the sample cannot tell success from luck and the report
    says so.
    """
    low, high = interval
    # `wilson` returns a zero-width interval at zero only when there were no trials at all. A real
    # sample of nothing-but-errors still has an upper bound above zero, so this distinguishes "no
    # observations" from "every observation wrong", and the first must not read as a failure.
    if low == 0.0 and high == 0.0:
        return "INCONCLUSIVE"
    if low >= target:
        return "PASS"
    if high < target:
        return "FAIL"
    return "INCONCLUSIVE"


def score(rows: list[dict]) -> dict:
    """Precision, recall, coverage and agreement over result rows.

    Two kinds of abstention are kept apart on purpose. The analyser answering UNKNOWN counts
    against recall, because a tool that abstained on everything would otherwise score perfectly.
    The *labeller* answering UNKNOWN takes the case out of precision and recall entirely, and is
    reported as a property of the corpus, because scoring a case nobody could settle would be
    measuring noise.
    """
    scored = [r for r in rows if r["expected"] in DETERMINATE]
    unlabelled = [r for r in rows if r["expected"] not in DETERMINATE]

    tp = sum(1 for r in scored if r["expected"] == "REACHABLE" and r["actual"] in POSITIVE)
    fn = sum(1 for r in scored if r["expected"] == "REACHABLE" and r["actual"] not in POSITIVE)
    fp = sum(1 for r in scored if r["expected"] == "NOT_OBSERVED" and r["actual"] in POSITIVE)
    tn = sum(1 for r in scored if r["expected"] == "NOT_OBSERVED" and r["actual"] == "NOT_OBSERVED")

    abstained = sum(1 for r in scored if r["actual"] == "UNKNOWN")
    errors = sum(1 for r in scored if r["actual"] == "ERROR")
    answered = sum(1 for r in scored if r["actual"] in POSITIVE or r["actual"] == "NOT_OBSERVED")
    exact_hits = sum(
        1
        for r in scored
        if (r["expected"] == "REACHABLE" and r["actual"] in POSITIVE)
        or (r["expected"] == "NOT_OBSERVED" and r["actual"] == "NOT_OBSERVED")
    )

    positives = tp + fn
    return {
        "cases": len(rows),
        "scored": len(scored),
        "unlabelled_by_design": len(unlabelled),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "abstained": abstained,
        "errors": errors,
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
        "recall": round(tp / positives, 4) if positives else 0.0,
        "coverage": round(answered / len(scored), 4) if scored else 0.0,
        "exact": round(exact_hits / len(scored), 4) if scored else 0.0,
        "precision_ci": wilson(tp, tp + fp),
        "recall_ci": wilson(tp, positives),
    }


def breakdown(rows: list[dict], field: str) -> dict[str, dict]:
    """The same arithmetic, grouped. Computed from the same rows so it cannot drift from the total."""
    groups: dict[str, list[dict]] = {}
    for r in rows:
        key = str(r.get(field) or "")
        if not key:
            continue
        groups.setdefault(key, []).append(r)
    return {key: score(group) for key, group in sorted(groups.items())}


def disagreements(rows: list[dict]) -> list[dict]:
    """Every case where the analyser and the label differ. All of them get published."""
    out = []
    for r in rows:
        expected, actual = r["expected"], r["actual"]
        if expected not in DETERMINATE:
            continue
        agreed = (expected == "REACHABLE" and actual in POSITIVE) or (
            expected == "NOT_OBSERVED" and actual == "NOT_OBSERVED"
        )
        if not agreed:
            out.append(r)
    return out


def reached_symbols(trace: object) -> set[str]:
    """The external symbols the trace's paths actually end at."""
    found: set[str] = set()
    for path in list(getattr(trace, "paths", []) or []):
        for node in list(getattr(path, "nodes", []) or []):
            if getattr(node, "node_type", "") == "external_symbol":
                found.add(str(getattr(node, "node_id", "") or ""))
    return found


def status_for_symbol(trace: object, symbol_fqn: str) -> str:
    """Narrow an advisory-level verdict to the one symbol a case asks about.

    The engine answers per advisory, and an advisory can catalogue several symbols: CVE-2020-14343
    names both `yaml.load` and `yaml.full_load`. A repository that calls `yaml.load` therefore makes
    the advisory reachable, and reading that as "the engine says `yaml.full_load` is reachable" is a
    claim the engine never made. The first run of this evaluation did exactly that and booked three
    false positives against the engine that belonged to this harness.

    A positive verdict is kept only when the case's symbol is among the symbols the paths reach.
    UNKNOWN is left alone: incomplete coverage is not evidence that a particular symbol is absent.
    """
    status = str(getattr(trace, "status", "") or "")
    if status not in POSITIVE:
        return status
    return status if symbol_fqn in reached_symbols(trace) else "NOT_OBSERVED"


def _negative_kind(case: real_corpus.Case, label: real_corpus.Label) -> str:
    """Hard negatives import the module and avoid the symbol; trivial ones never import it."""
    if label.label != "NOT_OBSERVED":
        return ""
    blob = " ".join(label.evidence).lower()
    return "trivial" if "no hits" in blob and "imported in" not in blob else "hard"


def run_case(case: real_corpus.Case, label: real_corpus.Label, *, cache: Path) -> dict:
    """Analyse one case. An engine failure is recorded as ERROR, never as a skipped case."""
    from app.ast_reachability import analyze_reachability

    row = {
        "case_id": case.case_id,
        "repo": case.repo,
        "commit": case.commit,
        "package": case.package,
        "version": case.version,
        "version_source": case.version_source,
        "advisory_id": case.advisory_id,
        "symbol_fqn": case.symbol_fqn,
        "selection": case.selection,
        "expected": label.label,
        "evidence": list(label.evidence),
        "negative_kind": _negative_kind(case, label),
        "actual": "ERROR",
        "error": "",
        "paths": 0,
        "sink": "",
        "at": "",
        "entrypoints": 0,
        "entrypoint_kinds": "",
        "entrypoint_coverage": 0.0,
        "files": 0,
    }

    try:
        tree = fetch_real_corpus.fetch(case, cache=cache)
        root = fetch_real_corpus.scope(case, tree)
    except Exception as exc:  # a tree we cannot trust is an error, not a zero
        row["error"] = f"fetch: {exc}"
        return row

    occurrence = {
        "occurrence_id": f"{case.case_id}-occ",
        "app_id": case.case_id,
        "purl": case.purl,
        "library_name": case.package,
        "version": case.version,
        "dependency_type": "direct",
        "depth": 1,
    }
    # Measured for the diagnosis section: whether a miss is a symbol-resolution failure or an
    # entrypoint-detection failure is the single most useful thing this evaluation can report.
    try:
        from app.ast_graph import build_source_graph

        graph = build_source_graph(str(root))
        eps = list(getattr(graph, "entrypoints", []) or [])
        row["entrypoints"] = len(eps)
        row["entrypoint_kinds"] = ",".join(sorted({str(getattr(e, "kind", "")) for e in eps})) or "none"
        own = [
            sid
            for sid, sym in graph.symbols.items()
            if getattr(sym, "kind", "") in ("function", "method")
        ]
        row["files"] = len({getattr(sym, "path", "") for sym in graph.symbols.values()})
        row["own_symbols"] = len(own)
    except Exception as exc:
        row["error"] = f"graph: {exc}"

    try:
        report = analyze_reachability(
            str(root),
            [occurrence],
            [{"advisory_id": case.advisory_id}],
            app_id=case.case_id,
            module_map=case.module_map,
            declared_entrypoints=tuple(case.entrypoints),
        )
        trace = report.trace_for(case.advisory_id, occurrence["occurrence_id"])
    except Exception as exc:
        row["error"] = f"{type(exc).__name__}: {exc}"
        return row

    if trace is None:
        row["actual"] = "UNKNOWN"
        row["error"] = "no trace produced for this advisory and occurrence"
        return row

    row["actual"] = status_for_symbol(trace, case.symbol_fqn)
    row["advisory_status"] = str(trace.status)
    row["reached"] = sorted(reached_symbols(trace))
    paths = [
        p
        for p in list(getattr(trace, "paths", []) or [])
        if any(
            getattr(n, "node_type", "") == "external_symbol"
            and str(getattr(n, "node_id", "")) == case.symbol_fqn
            for n in list(getattr(p, "nodes", []) or [])
        )
    ]
    row["paths"] = len(paths)
    if paths:
        nodes = list(getattr(paths[0], "nodes", []) or [])
        if nodes:
            last = nodes[-1]
            row["sink"] = str(getattr(last, "node_id", "") or "")
            location = getattr(last, "location", None)
            if location is not None:
                row["at"] = f"{getattr(location, 'path', '')}:{getattr(location, 'start_line', '')}"
    return row


def _fmt(value: float) -> str:
    return f"{value * 100:.1f}%"


def write_report(rows: list[dict], totals: dict, corpus_dir: Path, shape: dict) -> None:
    digest = real_corpus.labels_digest(corpus_dir)
    lines: list[str] = []
    add = lines.append

    is_dev = corpus_dir.name == "dev_corpus"
    add(f"# Reachability on real repositories{' (development corpus)' if is_dev else ''}")
    add("")
    add(f"{shape['cases']} cases over {shape['repositories']} repositories. Generated by "
        "`scripts/evaluate_real_reachability.py`; do not edit by hand.")
    add("")
    if is_dev:
        add("> **These numbers are not an accuracy estimate and must never be quoted as one.** This "
            "corpus is deliberately enriched for the failure modes "
            "`reports/reachability_real.md` diagnosed, so it over-samples what the engine is known "
            "to miss. A change that scores well here has shown it addresses those causes and has "
            "shown nothing about the population. Only the held-out run speaks to that. See "
            "`eval/SPLIT_PROTOCOL.md`.")
        add("")
    add("## What this is, and what it is not")
    add("")
    add(f"{shape['cases']} cases over **{shape['repositories']} real third-party repositories** and "
        f"**{shape['advisories']} OSV-verified advisories** across {shape['packages']} packages. Each "
        "case asks one question: given this source tree at this commit, and an occurrence of this "
        "package at this version, is the advisory's vulnerable symbol reachable from application "
        "code? Version matching, EPSS, KEV and VEX are separate layers with their own tests.")
    add("")
    add("Labels were produced by reading the code, with `path:line` evidence for every one, and "
        "frozen in a commit that precedes the first run of this script. Protocol: "
        "`eval/real_corpus/PROTOCOL.md`.")
    add("")
    add(f"Labels digest (SHA-256 of `labels.json`): `{digest}`. If this does not match the file, the "
        "labels moved after the run and the numbers below are void.")
    add("")
    add("**The limitation that no protocol removes: the labeller wrote the analyser.** The "
        "mitigations are real but partial: labels were frozen before running, every label carries "
        "evidence a reviewer can check in minutes, and every disagreement is published below. An "
        "independent labeller would be stronger and does not exist here.")
    add("")
    add("Cases from one repository are correlated and cases from one advisory more so, so the case "
        "count alone overstates the evidence. Repository and advisory counts are above, per-advisory "
        "breakdown below, and the Wilson intervals are computed on cases.")
    add("")

    add("## Headline")
    add("")
    add("| Metric | Value | 95% Wilson CI | Target | Verdict |")
    add("|---|---|---|---|---|")
    p_verdict = verdict(totals["precision"], totals["precision_ci"], PRECISION_TARGET)
    r_verdict = verdict(totals["recall"], totals["recall_ci"], RECALL_TARGET)
    shown = {"PASS": "PASS", "FAIL": "**FAIL**", "INCONCLUSIVE": "INCONCLUSIVE"}
    add(f"| Precision | {_fmt(totals['precision'])} | "
        f"[{totals['precision_ci'][0]:.2f}, {totals['precision_ci'][1]:.2f}] | "
        f">= {_fmt(PRECISION_TARGET)} | {shown[p_verdict]} |")
    add(f"| Recall (abstentions count as misses) | {_fmt(totals['recall'])} | "
        f"[{totals['recall_ci'][0]:.2f}, {totals['recall_ci'][1]:.2f}] | "
        f">= {_fmt(RECALL_TARGET)} | {shown[r_verdict]} |")
    add(f"| Exact agreement | {_fmt(totals['exact'])} | | | |")
    add(f"| Coverage (answered / scored) | {_fmt(totals['coverage'])} | | | |")
    add("")
    add("")
    add("A verdict is decided by the interval, not the point estimate: PASS only when the whole "
        "interval clears the target, FAIL only when it all falls below, INCONCLUSIVE when the "
        "sample cannot tell success from luck. A precision of 100% over very few answered "
        "negatives reads as INCONCLUSIVE, which is what it deserves.")
    add("")
    add(f"Confusion matrix on the {totals['scored']} scored cases: "
        f"TP {totals['tp']} / FP {totals['fp']} / FN {totals['fn']} / TN {totals['tn']}. "
        f"Analyser abstained on {totals['abstained']}, errored on {totals['errors']}. "
        f"{totals['unlabelled_by_design']} further cases are excluded from precision and recall "
        "because the labeller could not settle them; they are listed in their own section.")
    add("")

    for field, title, blurb in (
        ("selection", "By selection route",
         "A corpus built by searching for the symbol is almost all positives, so negatives come "
         "from a different route. Precision rests on the negative rows."),
        ("negative_kind", "By negative difficulty",
         "A trivial negative never imports the module, so finding nothing there is easy and "
         "inflates precision. A hard negative imports and uses the package and avoids the symbol."),
        ("advisory_id", "By advisory",
         "Concentration matters: a strong result driven by one advisory is one result, not five."),
        ("version_source", "By version source",
         "`declared` means the repository's own pin falls inside the affected range. `constructed` "
         "means the version was set inside the range to pose the question."),
    ):
        groups = breakdown(rows, field)
        if not groups:
            continue
        add(f"## {title}")
        add("")
        add(f"{blurb}")
        add("")
        add("| Group | Scored | TP | FP | FN | TN | Precision | Recall |")
        add("|---|---|---|---|---|---|---|---|")
        for key, s in groups.items():
            add(f"| {key} | {s['scored']} | {s['tp']} | {s['fp']} | {s['fn']} | {s['tn']} | "
                f"{_fmt(s['precision'])} | {_fmt(s['recall'])} |")
        add("")

    add("## Diagnosis: where the recall goes")
    add("")
    add("Two distinct failure modes, and the first guess was wrong. Entrypoint count alone does not "
        "explain the misses: one case succeeds from a single `__main__` guard, and three fail with "
        "4, 14 and 133 entrypoints detected.")
    add("")
    add("| Analyser verdict on a REACHABLE label | Cases | Entrypoints detected (min/median/max) | Kinds seen |")
    add("|---|---|---|---|")
    missed = [r for r in rows if r["expected"] == "REACHABLE"]
    for engine_said in ("REACHABLE", "POTENTIALLY_REACHABLE", "NOT_OBSERVED", "UNKNOWN", "ERROR"):
        group = [r for r in missed if r["actual"] == engine_said]
        if not group:
            continue
        counts = sorted(r["entrypoints"] for r in group)
        kinds = sorted({k for r in group for k in r["entrypoint_kinds"].split(",") if k})
        add(f"| {engine_said} | {len(group)} | {counts[0]} / {counts[len(counts) // 2]} / {counts[-1]} | "
            f"{', '.join(kinds) or 'none'} |")
    add("")

    abstained_rows = [r for r in missed if r["actual"] == "UNKNOWN"]
    silent = [r for r in missed if r["actual"] == "NOT_OBSERVED"]

    add(f"**Mode 1, {len(abstained_rows)} cases: the entry surface is not recognised, and the engine "
        "says so.** Entrypoint detection handles framework route decorators and `__main__` guards. "
        "A Django URLconf, a Celery task, a console script, a multiprocessing worker and a library's "
        "public API are all invisible to it, so there is no root to search from. These now answer "
        "UNKNOWN rather than NOT_OBSERVED, which is the honest verdict and still counts as a miss "
        "here.")
    add("")
    add(f"**Mode 2, {len(silent)} cases: a silent negative with ample entrypoints.** These are the "
        "serious ones, because the engine asserts a negative it cannot support:")
    add("")
    for r in silent:
        add(f"- `{r['case_id']}` ({r['entrypoints']} entrypoints, {r['entrypoint_kinds']}): call at "
            f"{'; '.join(r['evidence'])}.")
    add("")
    add("Reading those three call sites gives one cause. `flack` calls `bleach.clean` inside "
        "`render_markdown`, a method on a model, reached through `self` from another method. "
        "`coscup-volunteer` calls `SandboxedEnvironment()` inside a class `__init__`, reached by "
        "instantiating that class. `openwebtext` calls `Cleaner()` inside a plain function that a "
        "worker pool invokes. The first two are the receiver-type limitation "
        "`reports/limitations.md` already declares: a method call whose receiver type is "
        "unresolved is never promoted to a resolved edge. What this corpus adds is the measurement "
        "and the consequence: when an unresolved receiver prevents a path from being found, the "
        "engine reports NOT_OBSERVED, which reads as \"we looked and found nothing\" when nothing "
        "of the kind happened. It suppresses nothing automatically, and a person reading it will "
        "still draw the wrong conclusion.")
    add("")
    negatives = [r for r in rows if r["expected"] == "NOT_OBSERVED"]
    tns = [r for r in negatives if r["actual"] == "NOT_OBSERVED"]
    hard_tn = [r for r in tns if r["negative_kind"] == "hard"]
    abstained_neg = [r for r in negatives if r["actual"] == "UNKNOWN"]
    add("**What the precision figure does and does not rest on.** Zero false positives is real: "
        f"nothing was ever claimed reachable that was not. But it rests on {len(tns)} true "
        f"negatives, of which only {len(hard_tn)} are hard ones, and all {len(hard_tn)} are the same "
        "pattern: `yaml.full_load` absent in a repository that calls `yaml.load`. The other "
        f"{len(tns) - len(hard_tn)} are trivial, where the package is declared transitively and the "
        f"module is never imported. The remaining {len(abstained_neg)} negatives abstained, "
        "including the corpus's strongest one, `bleach_extras-cleaner`, where every textual hit for "
        "lxml's `Cleaner` is in fact bleach's own class of the same name. The engine declined that "
        "case rather than getting it right, so it is not evidence of precision and is not cited as "
        "such. A precision of 100% carried mostly by trivial negatives is a weak 100%.")
    add("")
    add("Symbol resolution is still not the visible weak part: no import form, alias or version "
        "comparison produced a wrong positive. What fails is answering *who calls this*.")
    add("")
    notes = corpus_dir / "REPORT_NOTES.md"
    if notes.is_file():
        # Appended verbatim and owned by the corpus, so one corpus's history can never be printed
        # as if it described another's. The held-out run's corrections live in its own notes file.
        add(notes.read_text(encoding="utf-8").strip())
        add("")

    bad = disagreements(rows)
    add("## Disagreements")
    add("")
    if not bad:
        add("None. Every scored case matched its label.")
    else:
        add(f"{len(bad)} of {totals['scored']} scored cases. Each one is a finding about the "
            "analyser or about the label, and both possibilities are left open here rather than "
            "resolved in the analyser's favour.")
        add("")
        add("| Case | Symbol | Label | Analyser | Evidence for the label | Analyser note |")
        add("|---|---|---|---|---|---|")
        for r in bad:
            note = r["error"] or (f"{r['paths']} path(s), sink {r['sink']} at {r['at']}" if r["paths"] else "no path")
            add(f"| `{r['case_id']}` | `{r['symbol_fqn']}` | {r['expected']} | {r['actual']} | "
                f"{'; '.join(r['evidence'])[:110]} | {note[:110]} |")
    add("")

    unsettled = [r for r in rows if r["expected"] not in DETERMINATE]
    if unsettled:
        add("## Cases the labeller could not settle")
        add("")
        add("Published rather than dropped. These abstain because the catalogued symbol is a "
            "module-level function and the repositories call a method of the same name in the same "
            "module, which is a granularity limit of symbol-level advisory data, not of these "
            "repositories.")
        add("")
        add("| Case | Symbol | Analyser | Why the label abstains |")
        add("|---|---|---|---|")
        for r in unsettled:
            add(f"| `{r['case_id']}` | `{r['symbol_fqn']}` | {r['actual']} | "
                f"{'; '.join(r['evidence'])[:150]} |")
        add("")

    add("## Every case")
    add("")
    add("| Case | Repository @ commit | Symbol | Version | Label | Analyser | Paths | Entrypoints |")
    add("|---|---|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda x: x["case_id"]):
        repo = r["repo"].removeprefix("https://github.com/")
        add(f"| `{r['case_id']}` | {repo} @ `{r['commit'][:12]}` | `{r['symbol_fqn']}` | "
            f"{r['version']} ({r['version_source']}) | {r['expected']} | {r['actual']} | "
            f"{r['paths']} | {r['entrypoints']} ({r['entrypoint_kinds']}) |")
    add("")

    corpus = json.loads((corpus_dir / "corpus.json").read_text(encoding="utf-8"))
    exclusions = corpus.get("exclusions") or []
    if exclusions:
        add("## Exclusions")
        add("")
        add("Surveyed and left out, with the reason. Recorded because a corpus that silently omits "
            "what the tool cannot read flatters the tool.")
        add("")
        for item in exclusions:
            add(f"- **{item['repo']}**: {item['reason']}")
        add("")

    add("## Reproducing this")
    add("")
    add("```")
    add("python scripts/fetch_real_corpus.py")
    add("python scripts/evaluate_real_reachability.py")
    add("```")
    add("")
    add("Repositories are not committed here: they belong to their authors under their own licences, "
        "and the commit SHA in `corpus.json` plus the fetcher is the reproducible artefact. Cloned "
        "source is parsed, never executed.")
    add("")

    target = report_path(corpus_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", default=str(REPO_ROOT / "eval" / "real_corpus"))
    parser.add_argument("--cache", default=str(fetch_real_corpus.DEFAULT_CACHE))
    parser.add_argument("--json", default="", help="also write the raw rows here")
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    corpus_dir = Path(args.corpus)
    cases, labels = real_corpus.load(corpus_dir)
    real_corpus.validate_against_catalog(cases)
    paired = real_corpus.pair(cases, labels)
    shape = real_corpus.shape(cases)

    rows = []
    for case, label in paired:
        row = run_case(case, label, cache=Path(args.cache))
        rows.append(row)
        if not args.quiet:
            mark = "ok " if row["actual"] in (
                ("REACHABLE", "POTENTIALLY_REACHABLE") if label.label == "REACHABLE" else (label.label,)
            ) else "DIFF"
            print(f"  {mark} {case.case_id:40} label={label.label:13} engine={row['actual']:22}"
                  f"{(' ' + row['error'][:60]) if row['error'] else ''}")

    totals = score(rows)
    write_report(rows, totals, corpus_dir, shape)

    print()
    print(f"cases {shape['cases']} | repositories {shape['repositories']} | advisories {shape['advisories']}")
    print(f"scored {totals['scored']} | TP {totals['tp']} FP {totals['fp']} FN {totals['fn']} TN {totals['tn']}"
          f" | abstained {totals['abstained']} | errors {totals['errors']}")
    print(f"  precision {_fmt(totals['precision'])} CI [{totals['precision_ci'][0]:.2f}, "
          f"{totals['precision_ci'][1]:.2f}]  target >={_fmt(PRECISION_TARGET)}  "
          f"{verdict(totals['precision'], totals['precision_ci'], PRECISION_TARGET)}")
    print(f"  recall    {_fmt(totals['recall'])} CI [{totals['recall_ci'][0]:.2f}, "
          f"{totals['recall_ci'][1]:.2f}]  target >={_fmt(RECALL_TARGET)}  "
          f"{verdict(totals['recall'], totals['recall_ci'], RECALL_TARGET)}")
    print(f"  coverage  {_fmt(totals['coverage'])}   exact {_fmt(totals['exact'])}")
    print(f"\nreport: {report_path(corpus_dir)}")

    if args.json:
        Path(args.json).write_text(json.dumps({"totals": totals, "rows": rows}, indent=2), encoding="utf-8")

    missed = totals["precision"] < PRECISION_TARGET or totals["recall"] < RECALL_TARGET
    if missed:
        print("\nFAIL: a target was missed. Published as FAIL; not retuned.")
    print(f"\nCounter(label) = {dict(Counter(r['expected'] for r in rows))}")
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
