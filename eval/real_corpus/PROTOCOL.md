# Real-repository reachability evaluation: protocol

Written **before any case was selected or labelled**, and frozen. Committed in its own commit ahead
of the corpus so the order is checkable in git history. The point of writing it first is that a
protocol authored after seeing the results is not a protocol, it is a rationalisation.

Existing evaluation: `scripts/evaluate_reachability.py` over 9 authored fixture families, 10 cases,
10/10 exact. That measures resolver correctness on inputs written to exercise one behaviour each.
PRD v3 asks for at least 30 **independent real** cases and `reports/limitations.md` records that
target as not met. This is the attempt to meet it.

---

## 1. What a case is

One case is a question with a single defensible answer:

> In repository R at commit C, given an SBOM occurrence of package P at version V and advisory A
> whose vulnerable symbol is S, is S reachable from the application's own code?

A case is **not** "is this repository vulnerable". Version matching, EPSS, KEV and VEX are separate
layers with their own tests. This evaluation scores one thing: the static call-path verdict.

### Required fields

Every case must carry, or it is rejected by the loader:

| Field | Why it is mandatory |
|---|---|
| `repo` + `commit` (full 40-char SHA) | A branch name makes the result unreproducible. The SHA is the case. |
| `package`, `version`, `purl` | The occurrence the analyser is given. |
| `advisory_id`, `symbol_fqn` | Must already exist in `backend/data/sinks/manifest.jsonl` with `review_status: reviewed`. |
| `selection` | How this repository entered the corpus. See section 3. Selection bias is the main threat to this evaluation's validity, so it is recorded per case rather than described in prose. |
| `version_source` | `declared` (read from the repository's own requirements/lock file) or `constructed` (pinned into the affected range by me, with a reason). Never silently one or the other. |

## 2. Labelling

**The label is produced before the analyser is run on that case, and frozen.**

`labels.json` is written and committed in a commit that precedes the first run. Any label changed
after a run is recorded as a correction in `reports/reachability_real.md`, with the old value, the
new value and the reason. A silent relabel is the single worst thing that can happen to this
evaluation and the history is the only defence against it.

### Method, and why it is independent of the analyser

The analyser builds an AST call graph. The label is produced by a different method:

1. `grep -rn` for the symbol's last component and its module across the repository, recording every
   hit as `path:line`.
2. Read each hit and decide whether it is a real call to the vulnerable symbol: not a comment, not a
   string, not a different symbol of the same name, not a definition of the project's own function
   with that name.
3. Follow the enclosing function outward by reading, to decide whether anything reaches it.

Textual search is genuinely not an AST call graph, so an agreement between them is evidence. But the
method's weaknesses must be stated, because they shape the numbers:

- **Grep misses aliased and indirect calls.** `from yaml import full_load as f; f(x)` has no textual
  `yaml.full_load`. A label built from grep alone can therefore say NOT_OBSERVED where the analyser
  correctly says REACHABLE. That biases the measurement **against** the analyser, which is the safe
  direction, and every such disagreement is inspected by hand rather than scored blindly.
- **Reading a call chain outward is judgement.** Where I cannot settle it, the label is `UNKNOWN`
  and the case is scored as an abstention, not guessed.
- **The labeller wrote the analyser.** This is the real limitation and no protocol removes it. It is
  mitigated by freezing labels before running, by recording `path:line` evidence for every label so
  a reviewer can check each one in minutes, and by publishing every disagreement. It is not
  eliminated, and `reports/reachability_real.md` says so in those words.

### Label values

| Label | Meaning |
|---|---|
| `REACHABLE` | A call path exists from application code to the vulnerable symbol. Evidence names the call site. |
| `NOT_OBSERVED` | The symbol is not called anywhere in the declared scope. Evidence is the search that found nothing, recorded as the exact command. Absence of evidence, never evidence of absence. |
| `UNKNOWN` | I could not settle it by reading. Scored as an abstention. Counted and published, never dropped. |

## 3. Sampling, and the bias it carries

A corpus built by searching for the vulnerable symbol contains almost only positives, and precision
measured on it means nothing. So positives and negatives are sampled by deliberately different
routes, and each case records which:

| `selection` | Route | What it is for |
|---|---|---|
| `code_search_positive` | GitHub code search for the symbol, then read to confirm | Recall: can the analyser find a call that is really there? |
| `dependent_negative` | Repository declares the package but search finds no call to the symbol | Precision: does the analyser invent paths? |
| `named_project` | A project I chose by name before searching its contents | Guards against a corpus made only of search-friendly code |

Reported separately: number of cases, number of distinct repositories, number of distinct
advisories. Cases from one repository are correlated and cases from one advisory more so, so a
single-number case count would overstate the evidence. Confidence intervals are computed on the
case count and the repository count is published beside them.

## 4. What is excluded, on purpose

- **Repositories that cannot be parsed** (syntax errors under the analyser's Python version) are
  recorded as excluded with the reason, never silently dropped, because dropping hard inputs is how
  an evaluation flatters itself.
- **Vendored copies of the vulnerable package** inside the repository. The question is whether the
  application calls the dependency, not whether the dependency contains itself.
- **Test files**, where the repository's own layout makes them separable. A call from a test suite is
  not a production call path, and counting it would inflate reachability. Where tests are not
  separable the case records it.

## 5. Reproducibility

- `scripts/fetch_real_corpus.py` clones each pinned commit into a gitignored cache. Repositories are
  **not** committed to this repository: they are third-party code under their own licences, and the
  SHA plus the clone step is the reproducible artefact.
- Cloned source is **parsed, never executed**, which is the same guarantee the fixture families
  carry. The fetcher does not run `setup.py`, does not install anything, and does not execute hooks.
- `scripts/evaluate_real_reachability.py` is **not a CI gate**. It needs network and clones tens of
  repositories, so CI keeps the offline fixture gate and this produces a published report. Claiming
  it runs on every push would be false.

## 6. Publication

`reports/reachability_real.md` carries: every case with its label, the analyser's verdict,
agreement or disagreement, the confusion matrix, precision, recall, coverage, abstention rate,
Wilson intervals, the per-selection-route breakdown, every disagreement with its diagnosis, and
every exclusion with its reason. A missed target is printed as FAIL and is not retuned.
