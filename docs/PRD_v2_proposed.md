# Ariadne v2.0 — Evidence-Grounded Software Supply-Chain Risk Intelligence

**Product requirements document | 1 December 2026 | Proposed, not implemented**  
**Repository:** https://github.com/Theesthan/Ariadne  
**MVP release:** 8 December 2026 · **Extended release target:** 15 December 2026  
**Audience:** Maintainer, coding agents, security reviewers, AI/ML engineering interviewers

## 1. Executive summary

Ariadne v1 is a local-first software supply-chain risk analyzer that resolves transitive package dependencies, matches known vulnerabilities, calculates deterministic risk, and exposes findings through a read-only MCP copilot. Its public README reports 20 tests and six successful evaluation gates on supplied data; these are regression evidence, not independent security accuracy measurements.

V2 adds code-level evidence: resolve entrypoint-to-vulnerable-symbol call paths, reconcile them with VEX and vulnerability intelligence, retrieve grounded source evidence, learn advisory prioritization from independently labeled data, and verify candidate dependency upgrades in isolated jobs. The system must distinguish package presence, a static path, an observed runtime path, and demonstrated exploitability. None implies the next automatically.

**Product thesis:** reduce manual vulnerability triage while preserving auditability and preventing unsafe suppression. The engineering contribution is not inventing static analysis or RAG; it is combining explicit evidence, conservative policy, measurable retrieval, and safe remediation into a reproducible system.

## 2. Users, jobs and success scenarios

| User | Job | Observable outcome |
|---|---|---|
| Application security engineer | Decide which transitive CVE deserves attention | Inspect exact version, source path, sink evidence, unknowns and VEX conflicts |
| Developer | Determine whether an upgrade can be applied | Receive candidate version, diff, compatibility findings and isolated test/rescan results |
| Portfolio risk owner | Compare exposures across applications | View deterministic prioritization and distinguish reachable from unknown findings |
| Evaluator | Verify claims without private credentials | Run fixtures, held-out benchmark and tests; reproduce outputs and inspect evidence artifacts |

## 3. Scope and release policy

P0 = required for December 8; P1 = intended for December 15, subject to validation; P2 = future work. Safety invariants and existing regressions are never deferred. For a one-person eight-day sprint, ship Python-first; do not promise broad language coverage or a learned model without data. A release with explicitly marked unsupported features is preferable to a demo presenting fixtures as real inference.

| ID | Priority | Deliverable |
|---|---|---|
| A01 | P0 | Freeze v1 baseline, manifest schema and CI regression gates |
| A02 | P0 | Python AST extraction, imports/aliases, cross-file resolution, entrypoints |
| A03 | P0 | Version-aware sink catalog, typed call graph, evidence-backed reachability |
| A04 | P0 | Conservative VEX reconciliation, provenance, immutable run snapshots |
| A05 | P0 | Read-only MCP AST trace, API, finding drawer and evidence export |
| A06 | P0 | Independent reachability benchmark, ablations, limits, Docker demo |
| A07 | P1 | Hybrid code GraphRAG and grounded response evaluation |
| A08 | P1 | Separate structural exploitability model with honest labels and calibration |
| A09 | P1 | Sandboxed upgrade verification and second read-only MCP tool |
| A10 | P1 | Reachability-aware contagion, JS/TS or Java adapter (one first), profiling |
| A11 | P2 | Additional languages, points-to/dataflow analysis, distributed graph storage, real enterprise integrations |

Non-goals: universal call-graph soundness; automatic production patch deployment; proving a CVE exploitable from syntax alone; generating exploits; replacing CodeQL/SAST or commercial SCA; claiming regulatory certification, zero hallucinations, or bank-grade production security without evidence. No mandatory cloud credentials. No LLM-derived graded scores or fabricated traces.

## 4. Existing system and integration plan

Baseline to confirm at kickoff: `backend/app/{ingestion,matching,graph,signals,scoring,engine,ml,remediation,snapshot,agent}.py`, `backend/mcp_server.py`, `frontend/src/`, `backend/tests/`, `scripts/self_evaluation.py`. The original repository is the authority on actual interfaces; confirm names and test commands against the pinned commit rather than rewriting on assumptions. Dependency occurrences retain identity even when purls match. Keep the existing risk formulas, six evaluation gates, and ML unknown-risk objective. Existing VEX priority suppression is the integration seam for conflict protection.

```mermaid
flowchart TD
  S[SBOM and vulnerability snapshots] --> P[Existing dependency graph and scoring]
  R[Read-only source snapshot] --> T[Tree-sitter extraction and symbol resolution]
  C[Versioned affected-symbol catalog] --> G[Typed call and package evidence graph]
  T --> G
  P --> G
  G --> E[Reachability policy and VEX reconciliation]
  E --> I[Immutable analysis snapshot and provenance]
  I --> A[REST API and read-only MCP]
  I --> M[Advisory structural ML]
  I --> H[BM25 plus dense code retrieval]
  W[Explicitly authorized isolated verification worker] --> I
  A --> U[Dashboard and copilot]
  H --> U
  M --> U
```

Dependency graphs and call graphs remain separate typed views; calls can contain cycles, including recursion. Use stable occurrence IDs and `MultiDiGraph` only if parallel edge evidence requires it. Traverse cycles with visited sets and deterministic tie-breaking. Do not force AST graphs into a DAG. Package membership alone is never a call edge.

## 5. Functional requirements

### A01 — Compatibility and reproducibility

- Pin source commit and dependency lockfiles; record Python, Node, parser/model versions, feed hashes, config, source digest and seed. Maintain compatibility adapters for v1 routes and snapshot consumers.
- Store normalized SBOM and feed fixture schemas, licenses and timestamps. Validate purls, versions, schema and data size. Accept original formats; CycloneDX/SPDX JSON adapters are explicit work if absent, not assumed supported. Prefer package metadata over namespace guessing.
- Baseline the six self-evaluation gates and all existing tests before changes. No hidden golden-data editing. Label simulated data and recorded agent responses.
- `make demo`, `make test`, `make eval` or equivalent documented cross-platform scripts; default demo works from prepared local artifacts without API keys. Distinguish install/download, cold service startup and first analysis.

### A02 — Source extraction and resolution

Implement `ast_graph.py`, `ast_reachability.py`, `symbol_resolution.py`, `languages/python.py` with a language adapter protocol. Use pinned tree-sitter Python bindings and grammar; test compatible versions.

Extract canonical module/function/class IDs, relative paths, line/column ranges, import aliases, calls, decorators and entrypoint metadata. Support module-qualified calls, direct local functions, `from ... import ... as ...`, relative imports and simple cross-file imports. Recognize FastAPI/Flask routes and explicit CLI/configured entrypoints. Basic lexical scope prevents shadowed imports being mistaken for library calls. Class methods with unresolved receiver types remain ambiguous. Detect reflection, dynamic imports, callbacks, decorators, parse errors and unsupported files; emit unresolved edges and coverage diagnostics. Do not silently skip unresolved portions.

Resolve modules to installed distributions using a supplied environment/lock metadata or explicit mapping, e.g. `yaml` to `PyYAML`, then versioned purl and SBOM occurrence. Handle ambiguity, namespace packages and missing metadata without guessing. Transitive library calls require parsed dependency source or trusted versioned external call summaries; a package dependency edge cannot fill a missing call edge. Track entrypoint type and authentication as unknown unless explicitly supported by trusted configuration.

**Acceptance:** fixtures cover aliasing, scope shadowing, relative imports, recursion, multiple entrypoints, unreachable known call, dynamic unknown and two installed versions. Stable source locations and IDs across repeated runs of identical inputs. JS/TS/Java adapters must publish coverage matrices and separate tests before enabling.

### A03 — Vulnerable symbol catalog and evidence graph

Create `sink_catalog.py` and `data/sinks/manifest.jsonl`. Entry schema: `advisory_id`, `aliases`, `package_purl_base`, `affected_version_range`, `symbol_fqn`, `source_url`, `source_revision`, `evidence_type`, `review_status`, `catalog_version`. Sources: advisory affected-symbol fields when available, maintainer patches and manually reviewed mappings; missing symbols are common. Never infer a vulnerable symbol solely from CVE text generated by an LLM. Distinguish test-only synthetic sinks from real mappings. Record mapping license and revision.

Typed nodes: application, entrypoint, function, import binding, package occurrence, external symbol, advisory. Typed edges: depends_on, contains, imports, calls, resolves_to_distribution, symbol_affected_by; each has resolver rule, certainty, location, source digest. Paths traverse call edges and a verified versioned symbol-to-CVE link; use deterministic BFS/shortest-path with stable sorting, not arbitrary mixed-edge graph traversal. Bound path count, depth, time and memory; truncation is explicit. Record multiple entrypoints and unresolved frontier counts.

Reachability states:

| Internal status | Criteria | Policy |
|---|---|---|
| REACHABLE | Resolved static path from supported entrypoint to affected versioned symbol | Positive evidence; not an exploitability proof |
| POTENTIALLY_REACHABLE | Candidate call chain contains ambiguous/unresolved edges | Keep visible and eligible for triage |
| NOT_OBSERVED | No resolved path within the declared analysis scope | No automatic suppression |
| UNKNOWN | Missing sink mapping/source/version, parse failure, budget exceeded or unsupported analysis | Keep visible; explain why |

Optional runtime instrumentation on controlled fixtures may establish an observed path, not prove absence of others. Do not execute arbitrary repository code during static analysis. Export graph nodes and edges, trace IDs, analyzer version and completeness flags. Record deterministic source file/line references and path evidence digest.

### A04 — VEX and deterministic policy

Extend `signals.py`/`engine.py` at the existing VEX policy boundary. Keep graded score unchanged. Preserve original trusted VEX behavior where appropriate, but treat contradictory positive/ambiguous evidence or untrusted/mismatched/stale statements conservatively. Validate product identity, affected version, document provenance, issuer trust, scope and expiration. An untrusted negative VEX cannot suppress a finding; a positive static path must override automatic suppression, especially for KEV. Record `vex_conflict` and reason codes. Never equate NOT_OBSERVED with `not_affected`.

Use internal reachability vocabulary independently of standard VEX status. Export schema-valid OpenVEX `under_investigation` by default when evidence is incomplete; export `affected` only when policy and verified evidence justify that product status. `not_affected` requires independently reviewed evidence and justification; automated absence alone is insufficient. Preserve original source and rationale for signed/trusted assertions. Report policy changes separately from graded results.

Run ID = SHA-256 over canonical manifest including SBOM/feed/source/catalog/VEX/config/parser versions. Snapshot writes atomic; previous runs immutable; publish new run only after success. Invalidate answer/retrieval caches on relevant changes. Raw repository snippets may be sensitive; do not upload by default.

### A05 — API, MCP and UX

Keep seven original read-only MCP tools and their schemas. Add `trace_ast_reachability(app_id, cve_id, run_id?)` in P0; add `verify_remediation_patch(app_id, purl, target_version, run_id?)` in P1 as **read-only lookup** of an authorized verification job. Unknown result returns NOT_RUN, never launches shell or modifies files. Static impact analysis is an optional field in verification output, not a synonym for tested patch safety. Final goal: nine tools; until then report eight.

Proposed contracts (adapt to existing router conventions):

| Endpoint | Behavior |
|---|---|
| GET /api/runs/{run_id}/reachability?app_id=&cve_id= | Deterministic evidence, paths, status and coverage |
| GET /api/runs/{run_id}/evidence/{evidence_id} | Scoped file/line evidence or bounded source excerpt |
| POST /api/verification/jobs | Authorized user explicitly requests candidate verification; 202 job ID (P1) |
| GET /api/verification/jobs/{job_id} | Status, logs summary, test/rescan/compatibility results (P1) |
| GET /api/health/live, /api/health/ready | Process health and dependencies; readiness does not require an LLM |

Trace response includes `run_id`, `app_id`, `cve_id`, `package_occurrence_id`, `status`, `paths[]` (nodes, edges, source locations), `mapping_evidence`, `coverage`, `unresolved_reasons[]`, `vex_conflict`, `truncated`. Apply strict input schemas, size limits and scope checks; reject path traversal and cross-project access. No arbitrary shell, URLs or file paths accepted by MCP. Treat source comments, advisory text and tool data as untrusted content, not instructions. Agent must cite evidence IDs and run ID; deterministic fallback if AI unavailable. Do not promise hallucination-free prose; check emitted numeric claims/trace references against snapshot and abstain on missing evidence.

FindingCard drawer shows package depth, static chain, source location, sink provenance, policy and limitations. Contagion view defaults to all findings; reachable-only filter visibly excludes unknowns without changing scores. Accessibility: keyboard, no color-only status, empty/error/loading states, bounded graph rendering.

### A07 — Hybrid code GraphRAG (advisory)

`code_rag.py`: chunk by function with bounded token size, source revision and line ranges. Persist BM25 and optional local code embedding model pinned by revision; MiniLM is a general-purpose baseline, compare with a code-oriented model if hardware allows. Filter by authorized app/run before retrieval. RRF score = sum over rankers of 1/(k + rank), k validated on development set. Expand a bounded typed two-hop neighborhood; preserve evidence IDs and cap tokens. Retrieval outputs are not graded security findings.

Evaluation: exact evidence/span relevance; Recall@5, MRR, citation validity and coverage, unsupported claim rate, p95 retrieval time. Compare BM25-only, dense-only, hybrid, hybrid+graph on at least 50 human-labeled questions from held-out repos. Report query types, embedding model, index size, CPU/GPU, sample size, and failure cases. Prompt-injection fixtures must not expand tool permissions or create fabricated IDs. If no local model, deterministic evidence search remains available.

### A08 — Structural ML (advisory only)

Keep existing unknown-risk ML untouched. New `ml_exploitability.py` predicts a clearly defined label: independently verified exploitability in a declared environment if available; otherwise label as **reachability/triage proxy**, never call it exploit probability. Do not train to reproduce a deterministic feature-derived label then claim independent discovery.

Features: log package depth, in/out degree, PageRank, approximate betweenness with fixed seed, entrypoint hop distance plus missing flag, path count, complexity (branches+1 with documented language rules), max nesting, coverage, resolved sink count, EPSS/KEV and missing flags when appropriate. Use signal snapshots available at labeling time. Exclude raw CVE IDs, repository IDs, post-outcome data and ground-truth reachability flags when predicting the same label. Unknown labels are excluded from supervised fitting, tracked separately.

Compare deterministic EPSS/KEV baseline, logistic regression, tree model (HistGradientBoosting or RandomForest), and structural-feature ablation. Fit transforms only on training data; split by repo and CVE family with temporal holdout where possible. Independent train/calibration/test partitions; report PR-AUC, ROC-AUC, precision/recall, Brier, ECE (bin definition), bootstrap CIs, label prevalence, subgroup metrics and permutation importance. Save dataset manifest, model version, features, seed and calibration plots. Minimum exploratory dataset target 300 labeled cases with at least 50 positives; if unavailable, ship extractor and experimental report without a trained-model production claim. No pickle from untrusted sources; version and verify artifact checksums.

### A09 — Isolated remediation verification

Inputs: exact source digest, package occurrence and candidate version chosen by deterministic affected-range/fixed-version logic. Test in a disposable copy with unprivileged container, read-only host/source mounts, writable ephemeral workspace, no host socket, no secrets, CPU/RAM/PID/time/output limits, default deny network and pre-fetched allowlisted dependencies. Treat repository tests/install hooks as hostile. If required sandbox is unavailable, return NOT_RUN; never fall back to host execution. This is constrained prototype isolation, not a guarantee against container escapes.

Workflow: select candidate -> resolve lockfile offline where possible -> diff -> inspect affected symbols/API changes -> run baseline tests then candidate tests/import checks -> regenerate SBOM -> rescan all dependency changes -> emit immutable result. Require explicit user authorization for job; never auto-commit/deploy. Statuses QUEUED/RUNNING/PASSED/FAILED/INCONCLUSIVE/TIMED_OUT/NOT_RUN; passing means only declared checks passed. Distinguish baseline failure, dependency resolution failure, missing tests, candidate regression, residual/new CVEs. Record test counts, exit codes, versions, artifacts, limits, and residual risk. Compare baseline versus candidate on safe fixtures; include one known breaking upgrade and one successful candidate. Redact secrets in logs. No exploit payload execution.

## 6. Non-functional requirements and threat model

- Local-first; ready within 30 s target on documented reference machine with dependencies and artifacts already installed; publish cold/warm results separately. Optional model loading must not block base readiness.
- Resource profile at 1k, 10k, 100k graph nodes using labeled synthetic graphs; real-repo LOC and node counts separately. Report wall time, peak RSS, p50/p95 and unresolved/truncated counts. Aim for 10k-node analysis <30 s and <1 GiB extra RSS on reference machine; target not established. Avoid full all-pairs centrality by default; use approximate/sampled features and cache by digest. 100k is a characterization test, not a promise.
- Authenticated project-scoped API for shared deployment, local loopback default, bounded uploads/archive expansion, symlink rejection, secrets excluded from snapshots/logs, allowlisted feeds, verified artifacts, dependency lockfiles and CI security scan. No arbitrary remote fetch or execution via agent. Malformed/oversize inputs fail explicitly.
- Structured logs with request/run/job IDs, stage timing, status and counters, no source contents by default. Export metrics for analysis latency, errors, cache, coverage and verification; health/readiness and runbook. Atomic writes, timeouts and worker cancellation; fail closed on missing evidence, keep previous successful snapshot visible as stale.
- CI: lint/type checks, unit/integration/API/schema tests, existing 6 gates, adversarial fixtures and build. Docker compose local demo, non-root images, no secrets committed. Architecture decision records for graph structure, conservative VEX, data sources and sandbox boundary.

## 7. Evaluation design and release gates

Freeze test set before model/threshold tuning. Maintain dataset cards and ground truth reviewed from code/advisory sources; distinguish synthetic fixtures from independent real examples. Target >=100 labeled reachability cases across >=10 repositories or independently authored fixture families, with >=30 real advisory/repo-version cases if feasible; report exact counts and split, uncertainty and coverage. P0 minimum independent evaluation: >=30 labeled real cases or explicitly mark coverage target unmet; no real-world accuracy claims from synthetic-only suites. Include reachable, non-observed, unknown, alias, dynamic dispatch, transitive and conflicting VEX cases. For each, retain version/commit, expected symbol/path/status and rationale. Test source split by project/family to prevent near-duplicate leakage. Unknowns not counted as correct negatives; report abstention/coverage alongside metrics.

| Gate | Requirement |
|---|---|
| G1 v1 regression | All pre-existing tests pass and all 6 official gates exit 0 |
| G2 invariant | Zero unsafe automatic suppressions on all positive/unknown adversarial policy fixtures; zero path fabrication in deterministic traces |
| G3 resolver | 100% expected path/status on supported hand-checked core fixtures; alias/shadowing/recursive/cross-file tests |
| G4 independent reachability | Target precision >=90%, recall >=85% on determinate held-out labels; report coverage, confusion matrix and 95% CIs; misses remain visible |
| G5 provenance | Every positive trace has resolvable file/line, catalog provenance and version match; repeat-run deterministic output excluding timestamps |
| G6 security | All scope, traversal, hostile VEX, prompt injection, resource-limit tests pass; missing sandbox cannot execute host commands |
| G7 retrieval (P1) | Target Recall@5 >=85%, valid citation IDs 100% on labeled set; report unsupported prose claims separately |
| G8 ML (P1) | Held-out PR-AUC and Brier versus baselines with CIs; deploy only with evidence of utility and no policy authority |
| G9 remediation (P1) | Good upgrade passes; breaking upgrade fails; baseline-failed/timeout scenarios inconclusive; no host writes/network in denied mode |

Ablation table (actual results only): package-only, import-only, symbol call graph, + VEX policy, + advisory ranking. Compare false-positive triage burden, recall, precision, coverage, time; never count hidden findings as resolved. Report metrics per ecosystem and supported subset; include error taxonomy and five representative failure analyses. Compare an external scanner such as OSV-Scanner on identical supported input where applicable, documenting feature and scope differences. Retrieval and ML ablations are independent.

Scripts: `scripts/evaluate_reachability.py`, `scripts/evaluate_retrieval.py`, `scripts/train_exploitability.py`, `scripts/benchmark_graph.py`, existing `scripts/self_evaluation.py`. Produce `reports/{run_manifest.json,metrics.json,reachability.csv,ablation.csv,benchmark.md,limitations.md}` with artifact hashes. Test commands fail nonzero on deterministic regression/security gates; empirical target failures are shown as FAIL and block claims/release of that feature, not hidden or retuned on held-out set.

## 8. Proposed repository additions

```text
backend/app/
  ast_graph.py  ast_reachability.py  symbol_resolution.py  sink_catalog.py
  languages/python.py  evidence.py  code_rag.py  ml_exploitability.py
  verification/{policy,worker,schemas}.py
backend/tests/{test_ast_resolution,test_vex_conflicts,test_evidence,test_mcp_scope,test_verification}.py
sample_data/repos/             # controlled fixtures, never arbitrary execution
sample_data/sinks/             # reviewed, versioned catalog
scripts/                      # evaluation, training, profiling
reports/                      # manifests and actual results
frontend/src/components/       # finding drawer, evidence view
.github/workflows/ci.yml
Dockerfile / compose.yaml / docs/adr/ / docs/runbook.md
```

## 9. Delivery schedule and definition of done

| Date | Ariadne vertical slice | Exit evidence |
|---|---|---|
| Dec 1 | Pin v1, run baseline, select fixtures/catalog | Manifest and 6 gates |
| Dec 2 | Python AST + imports | Alias/shadowing tests |
| Dec 3 | Cross-file graph + sink paths | Trace on two contrasting repositories |
| Dec 4 | VEX policy + run IDs + MCP | Conflict/adversarial tests |
| Dec 5 | Drawer/API; add independent cases | End-to-end evidence demo |
| Dec 6 | Reachability benchmark + failure taxonomy | Actual results/ablation |
| Dec 7 | CI, Docker, limits, docs | Clean setup and security tests |
| Dec 8 | Release/tag, interview demo and README | All P0 safety/regression gates; disclose empirical misses |
| Dec 9–11 | GraphRAG; feature extractor and labeled-data assessment | Retrieval comparison; ML feasibility decision |
| Dec 12–13 | Isolated verification and ninth tool | Passing/failing/timeout job evidence |
| Dec 14–15 | ML if justified, second language adapter if time, scale tests | Versioned artifacts and honest release report |

MVP done = existing pipeline remains functional; Python code-to-symbol evidence works on controlled and independent cases; unknowns and conflicts visible; no unsafe suppression; read-only MCP tool works; reproducible CI and benchmark; source-level demo and limitations published. Extended release done only for individually validated P1 features. If time slips, cut extra languages and neural model first, not tests or safety.

## 10. Hiring evidence and interview readiness

Deliver an architecture diagram, 90-second demo (reachable vs unknown + conflicting VEX + candidate upgrade if implemented), public test results, baseline/ablation plots, data/model cards, threat model and ADRs. Explain why deterministic traversal is not sound proof, why graph cycles matter, how aliases and versioned sinks resolve, why negative VEX requires stronger evidence, and why advisory probabilities cannot suppress findings. Document your actual contributions and any AI-assisted implementation. Resume statement template (fill only measured values): “Extended Ariadne with evidence-backed Python call-graph reachability and conservative VEX reconciliation; evaluated [N] held-out cases, achieving [precision/recall/coverage] while preserving six legacy evaluation gates.”

## 11. References and unresolved decisions

- Original repository: https://github.com/Theesthan/Ariadne (baseline public README; execution not independently verified for this PRD).
- Tree-sitter Python: https://github.com/tree-sitter/py-tree-sitter
- OSV schema and affected metadata: https://github.com/ossf/osv-schema/blob/main/docs/schema.md
- OSV-Scanner output/call analysis: https://github.com/google/osv-scanner/blob/main/docs/output.md
- OpenVEX specification: https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md
- CVSS: https://www.first.org/cvss/ · EPSS: https://www.first.org/epss/ · KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

Open decisions: reference CPU/RAM/OS, exact source commit, supported SBOM adapters, trusted catalog sources and labels, available local sandbox, model/data licenses, and second language. Defaults above are proposed scope decisions, not verified capabilities. No performance numbers in this PRD are measured v2 outcomes.
