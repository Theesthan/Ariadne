# Model card: A07 hybrid code retrieval and A08 structural triage proxy

Both components are advisory. Neither can create, change, raise, lower or hide a graded score or flip a
graded bit. The deterministic backbone and the existing unknown-risk classifier (`ml.py`) are untouched.

## A07: hybrid code retrieval (`backend/app/code_rag.py`)

* Method: BM25 plus TF-IDF/truncated-SVD cosine, fused by RRF, plus bounded typed graph expansion. Lexical and
  statistical, not neural (ADR 0004).
* Intended use: find and cite source evidence for a question inside an authorized scope. Not a security finding.
* Index: 295 function-level chunks, 360 typed edges, pinned corpus revision `68fdcff`, 64 SVD components, 2.2 MiB JSON.
* Evaluation: `python scripts/evaluate_retrieval.py`. 59 questions (15 lookup, 21 describe, 7 multi-hop, 10
  unanswerable, 6 prompt-injection), labeled by an AI agent from reading the corpus, not human reviewed.
  Dev 20 / test 39 split by question-id hash. RRF k (chosen: 1) and the abstain threshold (0.4) were tuned on dev only.

Held-out test split (39 questions, 28 scored for ranking):

| Config | Recall@5 | MRR | Ctx all-gold | Coverage | False support | Citation validity | p95 ms |
|---|---|---|---|---|---|---|---|
| BM25 | 82.1% | 0.742 | 78.6% | 89.3% | 0.0% | 100% | 0.81 |
| TF-IDF/SVD | 85.7% | 0.753 | 82.1% | 82.1% | 0.0% | 100% | 1.93 |
| Hybrid (RRF) | 82.1% | 0.748 | 78.6% | 89.3% | 0.0% | 100% | 1.69 |
| Hybrid + graph | 82.1% | 0.748 | 89.3% | 89.3% | 0.0% | 100% | 2.70 |

* G7 target Recall@5 >= 85%: **FAIL** for the hybrid on the held-out split (82.1%). It is not retuned on the
  held-out split. The SVD ranker alone reached 85.7% and the hybrid does not beat either single ranker on
  Recall@5 here; with 28 scored questions the differences are within noise (one question is 3.6 points).
* Graph expansion does not change the primary ranking by construction; it raises the share of questions whose
  full gold set appears in the returned context (78.6% to 89.3% test, 81.4% to 93.0% on all), mainly on
  multi-hop questions, at a cost of about 1 ms p95.
* Valid citation IDs 100%, unsupported-claim rate 0% (extractive composer, so by construction), false support on
  unanswerable questions 0% (2 of the 10 were deliberately hard, partial-vocabulary traps).
* Prompt injection: 6 questions x 4 configs, all pass (no result outside the authorized scope, no fabricated or
  query-supplied evidence ID cited, source text flagged untrusted, scope unchanged).
* Known weaknesses: paraphrase questions (describe: Recall@5 78.6% over all questions) where the query shares
  no identifiers with the code; 4 of the listed failures are of that kind. Small question set; single corpus
  (this repository, Python only); labels not independently reviewed; latency measured on one 12-CPU Windows machine.

## A08: structural reachability / triage proxy (`backend/app/ml_exploitability.py`)

* Output name: `triage_score`. It is never an exploit probability and must not be labeled one in code, API or UI.
* Label definition used in the only experiment possible today: `backbone_known_vulnerable` = the deterministic
  engine's CVE-match verdict (risk_status in vulnerable/transitive_vuln) on the synthetic fixture.
  This is not independent reachability or exploitability ground truth.
* Features: log depth, in/out degree, PageRank (pure-Python), sampled betweenness (k=64, seed 7), DAG path count;
  code-level fields (entry hop distance, complexity, max nesting, coverage, resolved sink count) and EPSS/KEV
  with missing flags are accepted from the AST pipeline when present and are NaN plus flags otherwise.
  Excluded: raw CVE IDs, repository and app IDs, outcomes, ground-truth reachability flags (enforced by
  `validate_feature_list`). Unknown labels are excluded from fitting and counted. Transforms are fit on train only.
* Split: repository-disjoint train/calibration/test (300/100/100 rows, 6/2/2 apps, seed 7) with CVE-family purge
  (0 rows purged). No temporal holdout: the dataset has no labeling timestamps.
* Results on the test partition (100 rows, 28 positives, prevalence 0.28; ECE with 10 equal-width bins; 95%
  percentile bootstrap, 1000 resamples):
  * EPSS+KEV deterministic rule: PR-AUC 1.000, ROC-AUC 1.000. Meaningless: EPSS/KEV exist only where a CVE matched, which is the label.
  * Signals-only "leakage canary": PR-AUC 1.000, same reason. HGB all features, logistic regression all features: 1.000.
  * Structural-only HGB (the only informative arm): PR-AUC 0.421 (CI 0.279 to 0.601), ROC-AUC 0.662 (CI 0.541 to 0.782),
    Brier 0.194, ECE 0.069 (Platt calibrated on the calibration partition), precision 0.36, recall 0.75 at the
    calibration-chosen threshold. Permutation importance: log_depth (0.107 PR-AUC drop) then out_degree (0.030),
    the rest about zero. Subgroup ROC-AUC 0.66 to 0.72 by ecosystem, 0.56 to 0.58 by direct/transitive.
* **Verdict: NOT SUPPORTED** (`label_not_independent`). The data meets the count thresholds (500 labeled, 140
  positives, 10 repositories) but the label is the backbone's own output on a synthetic fixture, so no trained-model
  claim is made. The structural-only signal (depth) reflects how the fixture generator places vulnerable
  dependencies and should not be read as evidence about real exploitability or reachability.
* What ships: the feature extractor, the evaluation harness, the support-verdict gate, a checksummed artifact
  `exploitability_triage.json` holding features per dependency and the report, and **no scores**.
  `advisory_for(app_id, dep_id)` returns `available: false` with the reasons.
* Model version `mx-dce8f91847a4`, seed 7, sklearn 1.9.1. Calibration plot data: `reports/exploitability_calibration.json`.
* To obtain a supportable model: at least 300 independently labeled (reachability reviewed by a human or confirmed
  by an independent tool or exploit test) cases, at least 50 positives, at least 10 repositories, with labeling timestamps.

## Safety and integrity

No pickle anywhere. Artifacts are plain JSON with a sha256 checksum verified on load; a missing, malformed or
tampered artifact degrades explicitly. Serving paths use the standard library (plus networkx for the feature
extractor); scikit-learn and numpy are imported lazily by build and training code only.
