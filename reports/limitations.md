# Limitations

Measured facts and known gaps, 5 December 2026. This document exists because the product's claim
is auditability, and a tool that hides its own limits has no business asking anyone to trust a
suppression decision.

Rule applied throughout: a missed target is printed as FAIL and blocks the claim for that feature.
It is never retuned on the held-out set and never quietly dropped.

---

## 1. Gates: where we stand

| Gate | Requirement | Result |
|---|---|---|
| G1 regression | All pre-existing tests pass, 6 official gates exit 0 | PASS |
| G2 safety invariant | Zero unsafe automatic suppressions, zero fabricated paths | PASS |
| G3 resolver | 100% expected status on hand-checked fixtures | PASS, 10/10 |
| G4 reachability accuracy | Precision at or above 90%, recall at or above 85% | **SPLIT.** Fixtures: PASS 10/10. 45 real cases (analyser 1.1.0): precision 100% but **INCONCLUSIVE** on the interval, **recall 47.6% FAIL**, and 5 silent negatives. See section 2a |
| G5 provenance | Positive traces resolve to file and line, deterministic reruns | PASS |
| G6 security | Scope, traversal, hostile VEX, injection, resource limits | See the security workstream report |
| G7 retrieval | Recall@5 at or above 85%, citation validity 100% | **FAIL on Recall@5: 82.1%.** Citation validity 100% |
| G8 model | Held-out PR-AUC and Brier against baselines | **NOT SUPPORTED.** No independent labels exist |
| G9 remediation | Sandboxed upgrade verification | **NOT BUILT.** Cut with B11 |

---

## 2. Reachability (B02, B03)

**What was measured.** 9 fixture families, 10 labelled cases: exact status 10/10, precision 1.00,
recall 1.00, coverage 100%, confusion matrix TP 6 / FP 0 / FN 0 / TN 3, zero abstentions on
determinate labels.

**What that does not mean.** The 95% Wilson interval on precision and recall is 0.61 to 1.00 at
n=6. A ten-case sample cannot support a real-world accuracy claim and none is made. The advisories,
affected version ranges and symbol mappings are real and were verified against `api.osv.dev`, but
the source trees are authored fixtures written to exercise one resolver behaviour each. This
measures resolver correctness on controlled inputs. The PRD target of at least 30 independent real
cases is now met separately, in section 2a, and the fixture result did not survive contact with it.

---

## 2a. Reachability on real repositories (B02, B03, gate G4)

**45 cases, 21 third-party repositories, 5 OSV-verified advisories.** Protocol frozen before any
case was selected (`eval/real_corpus/PROTOCOL.md`), labels frozen in a commit preceding the first
run, full report in `reports/reachability_real.md`.

| Metric | Fixtures (10 cases) | Real, analyser 1.0.0 | Real, analyser 1.1.0 | Target |
|---|---|---|---|---|
| Precision | 100% | 100%, CI [0.57, 1.00] | **100%**, CI [0.72, 1.00] | 90% **INCONCLUSIVE** |
| Recall | 100% | 23.8%, CI [0.11, 0.45] | **47.6%**, CI [0.28, 0.68] | 85% **FAIL** |
| Coverage | 100% | 47.5% | 72.5% | |
| Exact agreement | 100% | 40% | 60% | |
| Silent negatives | 0 | 3 | **5** | 0 |

Confusion matrix on the 40 scored cases under 1.1.0: TP 10 / FP 0 / FN 11 / TN 14, with 11
abstentions (1.0.0: TP 5 / FP 0 / FN 16 / TN 11, 21 abstentions). The 1.1.0 column is one run,
made once after the fix was finished and frozen; the fix was developed against
`eval/dev_corpus/` only (`eval/SPLIT_PROTOCOL.md`). Five
further cases abstain by label, because the catalogued symbol is a module-level function and the
repositories call a method of the same name in the same module.

**The honest reading, under analyser 1.1.0.** The entry-surface and construction fixes doubled
recall on data they were never developed against, and introduced no false positive: 10 of 21 real
call paths are found (was 5), 14 negatives are answered correctly (was 11), and coverage rose from
47.5% to 72.5%. Recall still FAILS, since its interval tops out at 0.68 against an 85% target.
Precision stays INCONCLUSIVE; its lower bound rose from 0.57 to 0.72, and it rests on 14 true
negatives, 9 of them trivial. The dashboard's reachability column should still be read as "found
a path" and never as "no path exists".

**The integrity failure mode got worse, and the development corpus did not predict it.** Silent
negatives, REACHABLE-labelled cases answered `NOT_OBSERVED`, went from 3 to 5. The three baseline
cases (`flack-clean`, `coscup-volunteer-sandboxedenvironment`, `openwebtext-cleaner`) are still
wrong. Two cases that abstained under 1.0.0 (`bleach_extras-clean`, `kle_render-eval`) now answer,
and answer wrongly. The mechanism is one the development corpus surfaced once, on
`gorschal/wanish`, where it was fixed: broader entry surfaces lift entrypoint coverage past
`MIN_ENTRYPOINT_COVERAGE`, so a case whose call site the engine still cannot connect stops
abstaining and asserts a negative. The development corpus ended at zero silent negatives and the
held-out corpus shows five, in shapes the development corpus did not contain. That gap is what the
split exists to catch. `NOT_OBSERVED` still suppresses nothing (`policy.py` only appends a reason
and leaves the finding `affected`), so this is a verdict that misleads a reader, not an unsafe
suppression. It is still the most important open defect in reachability, and it is left open here
rather than fixed against the corpus that found it.

**What remains, by the engine's own recorded reasons:** 6 abstentions (4
`entrypoint_coverage_insufficient`, 1 `dynamic_frontier_reachable`, 1 `no_entrypoints_detected`)
and the 5 silent negatives, all with reason `no_resolved_path_from_entrypoint`. Per-case detail is
in `reports/reachability_real.md`; what 1.1.0 changed is in `eval/dev_corpus/REPORT_NOTES.md`.

**One integrity bug was found by this corpus and fixed.** On `django/djangosnippets.org` the engine
reported `NOT_OBSERVED` for `bleach.clean` from a single `__main__` guard across 92 files, with the
call at `cab/utils.py:164`. The first draft of this entry called that an unsafe suppression, which
was an overstatement and is corrected here: `NOT_OBSERVED` suppresses nothing in this codebase.
`policy.py` only appends the reason `vex_not_observed_is_not_not_affected` and leaves the finding
`affected`. The bug was the claim itself. The verdict tells a reader that no path was found inside
the declared analysis scope, and the scope actually searched was one function out of 92 files.
People de-prioritise on that sentence even where the code does not. The engine now abstains below
`MIN_ENTRYPOINT_COVERAGE` (0.20 of the application's own callable symbols). The fix can only turn
`NOT_OBSERVED` into `UNKNOWN`, so it could not raise precision or recall, and in fact moved 5 true
negatives to abstentions: coverage fell from 80% to 47.5% and exact agreement from 52.5% to 40%.
A fix that can only make the published numbers worse is the shape a correctness fix has.

**One harness bug was found and fixed, and it was mine, not the engine's.** The first run scored
62.5% precision on three false positives for `yaml.full_load`. CVE-2020-14343 catalogues both
`yaml.load` and `yaml.full_load`, the engine answers per advisory, and the harness read an
advisory-level verdict as a claim about one symbol. The engine's trace names `yaml.load` as the
sink; it never made the claim. Corrected by `status_for_symbol`, and published as a correction in
the report rather than quietly absorbed.

**What this evaluation does not establish:**

- **The labeller wrote the analyser.** No protocol removes that. Labels were frozen before running,
  every one carries `path:line` evidence a reviewer can check in minutes, and every disagreement is
  published. An independent labeller would be stronger and does not exist here.
- 21 repositories is a sample and the intervals are wide: precision's lower bound is 0.72 on 10
  true positives.
- Cases are correlated. 13 of 45 come from one advisory and several repositories contribute three
  or four cases each, so the case count overstates the independent evidence. Per-advisory and
  per-repository breakdowns are in the report.
- Negatives are split between hard ones, where the module is imported and used but the symbol is
  not called, and trivial ones, where the package is declared transitively and never imported.
  Trivial negatives are easy and inflate precision. The split is published.
- The corpus is Python and five advisories. It says nothing about other ecosystems.
- The evaluation is **not a CI gate**: it needs network and clones 21 repositories. CI keeps the
  offline fixture gate, and claiming this ran on every push would be false.
- No fix was developed against this corpus. Analyser 1.1.0 was built against a second,
  repository-disjoint development corpus and run here once. Fixing the five silent negatives above
  by reading these cases would be tuning on the set that measured them, so that work needs new
  development cases with those shapes first.

**Specific gaps:**

- Static reachability is not soundness. `NOT_OBSERVED` is an absence of evidence inside a declared
  scope, never evidence of absence, and it never suppresses anything.
- Python only. The `LanguageAdapter` protocol ships; no second adapter does, and a published
  coverage matrix is a precondition for adding one.
- The affected-symbol catalog holds 9 real entries across 5 packages plus one explicitly synthetic
  entry. Symbol-level advisory data is sparse across the ecosystem, which bounds recall for reasons
  outside this codebase. PyJWT CVE-2022-29217 was considered and rejected while building the real
  corpus: `jwt.decode` is what applications call, but the maintainer fix touches `jwt/algorithms.py`
  and `jwt/utils.py`, so no symbol claim was defensible. The rejection is recorded in the catalog
  file itself.
- **Symbol granularity cannot separate a method from a same-named module function.** Five real
  cases abstain for this reason: the catalogued symbol is `lxml.html.clean.clean_html` and the
  repositories call `Cleaner.clean_html`, a method of the same name in the same module.
- A transitive library-to-library call needs parsed dependency source. Without it the chain ends
  at the library boundary and the verdict degrades to `POTENTIALLY_REACHABLE` or `UNKNOWN`.
- Constructing a class is followed into its `__init__` (and a base's, when it has none), but a
  method call on an object whose type the resolver does not know stays unresolved. That is the
  shape behind most of the remaining silent negatives.
- Console scripts declared in packaging metadata, multiprocessing worker pools and Flask-Admin
  actions are not entry surfaces yet.
- Portfolio applications in the demo dataset have SBOMs but no bound source snapshot, so they
  report `UNKNOWN` with reason `no_source_snapshot_bound`. Only the bound fixtures carry traces.

**Correction worth recording.** Two catalog entries were initially written from memory and were
wrong: CVE-2020-14343 is `>=5.1,<5.4` (not `<5.4` alone) and CVE-2022-22817 is `<9.0.1` (not
`<9.0.0`). Both were corrected against OSV before the entry shipped. This is the reason the catalog
rule is "cited, never recalled".

---

## 3. Retrieval (B08)

**Held-out test split, 39 questions, 28 scored for ranking:**

| Config | Recall@5 | MRR | Context has all gold | Coverage | Citation validity | p95 |
|---|---|---|---|---|---|---|
| BM25 | 82.1% | 0.742 | 78.6% | 89.3% | 100% | 0.81 ms |
| TF-IDF and SVD | 85.7% | 0.753 | 82.1% | 82.1% | 100% | 1.93 ms |
| Hybrid (RRF) | 82.1% | 0.748 | 78.6% | 89.3% | 100% | 1.69 ms |
| Hybrid plus graph | 82.1% | 0.748 | 89.3% | 89.3% | 100% | 2.70 ms |

**G7 FAILS on Recall@5.** 82.1% against an 85% target. It was not retuned to pass.

Honest reading of the table: on 28 questions one miss is 3.6 points, so the differences between
configurations are inside the noise. The defensible claim is narrow: graph expansion leaves the
primary ranking alone and raises the share of questions whose context contains every gold chunk
(78.6% to 89.3%). Paraphrase questions are the weak spot, at 78.6% Recall@5 on the describe class.

- The 59 labelled questions were authored by reading the code, so they are AI-authored and have
  not been human-reviewed. That is a real weakness in the evaluation, not a footnote.
- No neural embedder, by design: a 2 GB torch tree for a few hundred functions fails the
  cold-start budget. This is a lexical and statistical hybrid and is described as such.
- Unsupported-claim rate is 0% by construction, because the answer composer is extractive. That is
  a property of the design, not a measured victory over a generative baseline.
- All 6 prompt-injection questions pass across all 4 configurations: nothing left the authorised
  scope, no fabricated or caller-supplied ID was cited.

---

## 4. Triage model (B09)

**Verdict: NOT SUPPORTED.** No trained model ships, and no score is served.

The only available label is the deterministic backbone's own CVE-match verdict on a synthetic
fixture. It meets the count thresholds (500 labelled, 140 positives, 10 repositories) and fails the
one that matters: independence. Training on it and reporting the result as discovery would be
circular, so the extractor and an experimental report ship instead.

The leakage is visible in the numbers, which is why they are published:

| Arm | PR-AUC | Reading |
|---|---|---|
| EPSS and KEV rule | 1.000 | Meaningless: those signals exist only where a CVE matched, which is the label |
| Gradient boosting and logistic regression, all features | 1.000 | Same leakage |
| Signals-only leakage canary | 1.000 | Confirms the label is not independent |
| Structural features only | 0.421 (CI 0.279 to 0.601) | The only informative arm |

Structural-only arm: ROC-AUC 0.662 (CI 0.541 to 0.782), Brier 0.194, ECE 0.069 over 10 equal-width
bins, precision 0.36 and recall 0.75 at the calibration-chosen threshold. Permutation importance is
led by `log_depth`, which most likely reflects how the fixture generator places vulnerable
dependencies rather than anything about exploitability.

Nothing in the codebase calls this output an exploit probability. The served name is
`triage_score`, and the API marks it `advisory: true, policy_authority: false`.

No temporal holdout was possible: the data carries no labelling timestamps.

---

## 5. Scale (B07)

Synthetic graphs, single machine, from `reports/benchmark.md`:

| Nodes | Build and features, p50 | Peak RSS |
|---|---|---|
| 1k | 0.037 s | 54 MB |
| 10k | 0.99 s | 123 MB |
| 100k | 19.1 s (single run, so p50 equals p95) | 410 MB |

The 10k case sits well inside the stated target of 30 s and 1 GiB. 100k is a characterisation
test, not a promise. No path-count truncation was observed, because these synthetic graphs are
sparse; a dense real graph would hit the bounds, and truncation is reported explicitly when it
does.

---

## 6. Deployment (B10)

- The deployed instance is read only over a committed snapshot. Upload and re-analysis are
  disabled and return an explicit refusal, because accepting arbitrary archives into a public
  serverless function is the integrity risk the threat model names.
- The AI surface is paused in the deployed environment. Graded numbers are identical across AI
  modes, asserted by test, so this removes a feature and not a conclusion.
- Cold start runs the analysis once per container, roughly 0.6 s plus Python startup. The sub-30 s
  cold-start target is met on the reference machine, but the reference machine specification is
  still an open item, so treat the figure as indicative.
- The optional EPSS and KEV snapshots are excluded from the deployed bundle. Safe only because the
  fixture dataset carries both signals, which is asserted by `test_deployment_parity.py`, and would
  not be safe for a real feed-driven dataset. Stated more sharply after inspecting it on
  5 December: `signals.enrich` only fills gaps (`c.epss or ...`) and the fixture has zero missing
  EPSS values, so the snapshots are provably inert for this dataset and
  `test_optional_signal_snapshots_do_not_move_a_graded_number` cannot fail on it whatever the
  snapshots contain. What makes the omission safe is the fixture's completeness, which
  `test_fixture_dataset_already_carries_the_signals_we_omit` asserts directly. On a real
  feed-driven dataset the omission would move numbers.
- **The run ID used to depend on the machine it was computed on**, found on 5 December by the
  provenance check added the same day. Two causes, both fixed. `catalog_version()` hashed the sink
  catalog's raw bytes and that file is checked out CRLF on Windows and LF on Linux, so the same
  commit verified locally and reported `divergent` in CI; newlines are normalised before hashing
  now and `.gitattributes` pins the file. And the manifest committed to the EPSS and KEV *file*
  digests, which are untracked and absent from the deployed bundle, so a snapshot published on a
  machine that had them could verify nowhere else; identity now commits to the signal values a run
  scored against, which the `vulnerabilities` digest already covered, and the file digests moved to
  the publication record (`signals.feed_sources`) where they remain available for audit.
  `test_run_id_portability.py` holds both.
- **Superseding a published run has no written policy.** This sprint replaced the committed
  snapshot three times as the identity fixes landed, deleting the previous file each time, so a
  citation to run `b948b2fb3280` now resolves to nothing and `/api/runs/{run_id}/...` answers 404.
  That is the correct behaviour for an unknown run and it is better than resolving to different
  evidence, but the deletion itself was a judgement call rather than a rule. A repository that
  claims auditability should either retain superseded runs with the index pointing at the newest
  (each is about 400 KB) or record each supersede and its reason. Neither is done yet.
- **Four CVE fields a reader can see were outside run identity.** `ecosystem`, `cwe`,
  `patch_available` and `description` reach a served `Finding` (engine.py) and the narrative
  payload (narrative.py), and none was in the hashed row, so editing one in `vulnerability_db.json`
  produced a different report under an identical run ID. Found while reviewing the fix above, and
  measured rather than assumed: flipping all four left the digest at `99c3286216b44bfe`. The
  immutability guard in `snapshot.archive` would have caught it on republish, which is a safety net
  rather than a fix. All twelve output-bearing fields now have a case in
  `test_run_id_portability.py`, each deriving its replacement from the fixture so it cannot pass by
  setting a field to the value it already held.
- **One of the parity tests was vacuous and is not any more.** Its fixture reassigned
  `signals.DATA`, but every reader bound `DATA` as a definition-time default, so the reassignment
  changed nothing and the test passed without exercising the configuration it named. It also
  pointed at an empty directory, which hides the tracked `vex.json` that the bundle does ship.
  `DATA` is resolved at call time now (`signals.feed_dir()`) and the fixture copies the bundle's
  real view.
- Cold start is **2.6 s of import plus 1.1 s of analysis**, measured on the reference machine with
  the deployment's own environment variables. An earlier figure of 0.6 s in this document's history
  counted the analysis alone and understated it; the import of FastAPI, pydantic and NetworkX is
  the larger half. Still inside the 30 s target, and warm requests answer in 16 ms.
- The deployed instance **re-derives its numbers at cold start rather than reading them from the
  published snapshot**, and then checks that what it derived matches the published manifest's
  engine content hash (`/api/health` → `provenance`). So the provenance claim is verified rather
  than assumed, but it is verified by reproduction, not by serving the published bytes directly.
  Reading the snapshot as the serving path would be stronger; it needs a rehydration path for
  `engine.Run` that does not exist yet.
- The provenance check **caches the published pointer on the index file's mtime and size**. That is
  correct for a published run, which is immutable, and for a republish, which rewrites the index.
  It would miss a snapshot swapped in within the same mtime tick without a size change. The honest
  reason it is good enough: the deployed mount is read only, and locally the cache is dropped by
  `reset_provenance_cache()`. A content digest of the index would close it for the price of reading
  the file every time, which is the cost the cache exists to avoid.
- **The test install is pinned to the deployed runtime.** `backend/pyproject.toml` previously
  declared `fastapi>=0.115`, so CI resolved whatever was current while the deployment ran
  `fastapi==0.137.1` from `requirements.txt`. The suite was therefore certifying a framework the
  deployment never runs, and on 5 December fastapi 0.165.1 resolved in and failed 78 tests from its
  OpenTelemetry ASGI path, which calls `opentelemetry._logs.get_logger()` with three positional
  arguments where that function accepts one. The pins now agree and
  `test_tests_run_the_same_runtime_the_deployment_runs` keeps them that way. The cost is honest:
  framework updates are now a deliberate, reviewed change rather than something that arrives with
  the next CI run, and `pip-audit` is what surfaces a vulnerable pin.
- **`scikit-learn`, `numpy`, `scipy` and `pandas` are not installed in the deployed bundle.** The
  serving path only reaches them lazily, which is now asserted in a subprocess by
  `test_serving_path_does_not_import_libraries_the_bundle_omits`, because a module-scope import
  would make every deployed request fail with `ModuleNotFoundError` while the local suite stayed
  green.

---

## 6a. Known debt, left visible

- **`react-hooks/set-state-in-effect` is a warning, not an error**, for four pre-existing
  components whose state is sequenced with a GSAP timeline: the boot overlay, the command palette
  reset, the dock closing on navigation, and the Contagion counter. Each is a one-shot transition
  rather than a render loop. The honest reason it is not fixed is that the fix is a real refactor
  of animation-coupled state and there is no UI test suite to catch a regression in it. The
  scoping is in `frontend/eslint.config.mjs` with the same explanation. Every other lint rule
  still fails the build.
- **`ast_reachability.py` (588 lines) and `languages/python.py` (543 lines)** exceed the project's
  200 to 400 line guideline, though both are under the 800 hard limit.
- **Reachability analysis runs at request time**, about 155 ms cold per bound application and 16 to
  20 ms warm, cached per application. That is fine for nine bound snapshots. With many more it
  belongs in the published snapshot rather than a request handler. Deliberately not moved: at this
  size precomputing it would add a second serving path and a second thing that can disagree with
  the analyzer, to buy latency nobody is short of.

## 7. Not built

- **B11 sandboxed upgrade verification.** Correct isolation could not be built and validated in the
  sprint, and an unvalidated sandbox is a false guarantee. The lookup returns `NOT_RUN`.
- **B12 second language adapter.** The protocol ships, the adapter does not.
- **No independent penetration test** has been performed against this codebase.
- **No database.** Deliberate: the unit of persistence is an immutable content-addressed run
  snapshot, and a mutable store would undermine the property the design depends on. See PRD v3
  section 6 for the reasoning and the conditions under which that decision should be revisited.
