## Left as an open design question, deliberately

The entrypoint-coverage abstention was a cheap, strictly conservative fix to a stated invariant. The
receiver problem is not: abstaining whenever an unresolved receiver exists would make an
object-oriented codebase answer UNKNOWN for everything, which is its own kind of useless.
Recognising more entry surfaces would raise recall and widen what the engine asserts, and guessing,
say by treating every public function as an entrypoint, would trade the zero false positives above
for a tool nobody can trust.

Either change needs a second corpus to validate on, because tuning against the cases that measured
the problem is the error this repository refuses elsewhere. That corpus is
`eval/dev_corpus/`, and the rules for using it without spoiling this measurement are in
`eval/SPLIT_PROTOCOL.md`. Under those rules this report is regenerated exactly once after the fix,
and whatever it then says is published.

## Corrections

Published because `PROTOCOL.md` section 2 requires it.

- **Harness, not engine.** The first run scored three false positives on `yaml.full_load` in
  repositories that call `yaml.load`. CVE-2020-14343 catalogues both symbols, the engine answers per
  advisory, and the harness read an advisory-level verdict as a claim about one symbol. The engine
  never made that claim: its trace names `yaml.load` as the sink. Fixed by `status_for_symbol`,
  which narrows a positive verdict to the symbol the paths actually reach. Precision went from 62.5%
  to 100%; the three cases were the harness's fault.
- **Engine, found by this corpus.** On `django/djangosnippets.org` the engine answered
  `NOT_OBSERVED` for `bleach.clean` from a single `__main__` guard across 92 files, with the call
  sitting at `cab/utils.py:164`. The engine now abstains below `MIN_ENTRYPOINT_COVERAGE`. That moved
  5 true negatives to abstentions, dropping coverage from 80% to 47.5% and exact agreement from
  52.5% to 40%, and left precision and recall untouched. A fix that can only make the published
  numbers worse is the shape a correctness fix has.

  The severity of this was overstated in the first draft of this report, which called it an unsafe
  suppression. It is not: `NOT_OBSERVED` suppresses nothing in this codebase. `policy.py` only
  appends the reason `vex_not_observed_is_not_not_affected` and leaves the finding `affected`, and
  the console's own copy for the state says so. What the bug actually was: the verdict told a reader
  "no resolved path was found inside the declared analysis scope" when the scope searched was one
  function out of 92 files. People de-prioritise on that sentence even when the code does not, which
  is reason enough to fix it, and not reason to claim a suppression that cannot happen.
- **The precision verdict was downgraded from PASS to INCONCLUSIVE on 5 December**, without any
  number changing. The report called a point estimate of 100% a PASS against a 90% target on 5 true
  positives and no false ones, where the Wilson interval runs from 0.57 to 1.00. The sample cannot
  distinguish a 90% precision from luck, so the verdict was unsupported even though the estimate was
  correct. A verdict is now decided by the interval: PASS only when the whole interval clears the
  target, FAIL only when it all falls below, INCONCLUSIVE otherwise. The recall FAIL is unaffected,
  since its interval tops out at 0.45 against an 0.85 target. Found while building the development
  corpus, whose own baseline printed "Precision 100% PASS" on a single true positive.
- **No label was changed** after any run.

## Baseline diagnosis (2026-12-05, reachability analyser 1.0.0)

Kept as history. Until analyser 1.1.0 this was printed by the evaluator as if it described every
run; it describes the first held-out run only, and the evaluator now computes its diagnosis from
the rows instead.

The baseline found two failure modes. First, entrypoint detection handled framework route
decorators and `__main__` guards only, so a Django URLconf, a Celery task, a console script, a
multiprocessing worker and a library's public API had no root to search from. Second, three
silent negatives: `flack` calls `bleach.clean` inside `render_markdown`, a method on a model
reached through `self`; `coscup-volunteer` calls `SandboxedEnvironment()` inside a class
`__init__`, reached by instantiating the class; `openwebtext` calls `Cleaner()` inside a plain
function a worker pool invokes. The engine answered NOT_OBSERVED on all three. On precision, the
baseline's zero false positives rested mostly on trivial negatives, and its strongest negative,
`bleach_extras-cleaner` (every textual hit for lxml's `Cleaner` is bleach's own class of the same
name), abstained rather than being answered correctly.

The fix for both modes was developed against `eval/dev_corpus/` only, under
`eval/SPLIT_PROTOCOL.md`. This corpus was not run while that work was in progress.

## Second run (analyser 1.2.0), disclosed before it was made

This corpus has now been run twice, and that is a weaker position than once. The first run, of
analyser 1.1.0, showed silent negatives rising from 3 to 5. The user approved a rule aimed at that
failure and a second run to measure it. The rule was designed from the definition of NOT_OBSERVED
and the fixture that defines it, not by reading these cases' code, but it was motivated by this
corpus's result, so the second run is not independent of the first. Read the 1.2.0 numbers as "the
rule did or did not close the failure this corpus found", not as a fresh accuracy estimate. No
further run is planned against this corpus; the next fix needs new held-out cases first.

This paragraph was committed to the working tree before the run, and the numbers below it were
written after.

**Result of the second run.** Silent negatives fell from 5 to 1. Four of the five now abstain, each
with a reason naming the link the engine lost: `flack.models:Message.render_markdown`,
`scrapers:raw_scraper`, `module.sender:SenderMailer` and `key:Key.render`. One remains wrong,
`bleach_extras-clean`, and it was not read to fix it. Recall and precision did not move (TP 10,
FP 0). One more negative is answered correctly (`nytdiff-eval`, TN 14 to 15) because imports
inside functions now count toward coverage, and one labeller-unsettled case moved from NOT_OBSERVED
to UNKNOWN. Coverage fell from 72.5% to 65%, which is the price of abstaining where the engine
cannot see, paid knowingly.
