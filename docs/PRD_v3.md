# Ariadne v3: Evidence-Grounded Software Supply-Chain Security Intelligence

**Product requirements document · v3.0 · 4 December 2026**
**Repository:** https://github.com/Theesthan/Ariadne
**Supersedes:** `docs/PRD_SBOM_Risk_Scorer.md` (v2.0, hackathon) and `docs/PRD_v2_proposed.md` (v2 proposal, 1 December 2026)
**Audience:** maintainer, coding agents, security reviewers, engineering interviewers
**Sprint:** 2 days (4 and 5 December 2026), four parallel workstreams, one integrator

---

## 0. Document control

This document is the single source of truth. Where it disagrees with v2, v3 wins. Two rules govern every claim in it:

1. **A number in this document is either measured or marked as a target.** No performance figure is presented as an outcome until a script in `scripts/` prints it.
2. **A capability is either implemented, in flight, or cut.** Section 6 carries the status table and it is maintained, not aspirational.

Status legend: **DONE** (merged, tested, gated), **IN FLIGHT** (this sprint), **CUT** (explicitly not built, with the reason), **TARGET** (a number we aim at and will publish whether or not we hit it).

Why v3 exists. v2 was a correct plan for 15 days. The sprint is 2 days. v3 keeps every safety invariant and evaluation gate from v2, keeps the technical ambition, and changes three things: it reverses the parser decision for sound deployment reasons, it removes a database that was never load-bearing, and it adds the secure-SDLC layer that v2 left implicit.

---

## 1. Problem and thesis

An enterprise application does not import a vulnerability. It imports a library, which imports a library, which imports the library with the CVE. Scanners report that third-level package as a finding in every application that transitively contains it. That is technically true and operationally useless: the typical response is a queue of hundreds of findings with no basis for ordering, so the queue is ignored, and the one finding that mattered is ignored with it.

Four facts are routinely conflated:

| Fact | What it actually means |
|---|---|
| The package is present | The SBOM lists a version inside an affected range |
| A static path exists | Application code can reach the affected symbol, on paper |
| The path is taken at runtime | Instrumentation observed the call |
| The vulnerability is exploitable here | Someone demonstrated it in this configuration |

None of these implies the next. Most tooling reports the first and lets the reader assume the fourth.

**Thesis.** Ariadne reduces manual vulnerability triage by making that distinction explicit and auditable, and by refusing to suppress a finding without evidence that earns the suppression. The engineering contribution is not inventing static analysis, retrieval or risk scoring. It is composing explicit evidence, conservative policy, measurable retrieval and safe remediation into one reproducible system where every graded number traces to its inputs.

**Security posture as a product feature.** The conservative direction of the policy is the point. A tool that silently hides a reachable, actively exploited vulnerability because a vendor document said `not_affected` is worse than no tool at all. Ariadne treats suppression as a privileged operation with a burden of proof.

---

## 2. What this is, and what it is not

**It is:** a software composition analysis and triage system with code-level reachability evidence, a conservative VEX reconciliation policy, a measurable retrieval layer over source evidence, and a read-only agent interface.

**It is not:** a replacement for CodeQL or a commercial SAST product; a sound call-graph analyzer (soundness is explicitly not claimed); an exploit generator; a proof of exploitability; a certified compliance product. It does not deploy patches to production. It does not claim zero hallucinations.

**Non-goals, carried forward from v2 and still binding:** universal call-graph soundness, automatic production patching, proving exploitability from syntax alone, mandatory cloud credentials, LLM-derived graded scores, fabricated traces, regulatory certification claims.

---

## 3. Users and jobs

| User | Job to be done | Observable outcome |
|---|---|---|
| Application security engineer | Decide which transitive CVE deserves attention today | Exact version, source path with file and line, sink provenance, unknowns, VEX conflicts |
| Developer | Decide whether an upgrade can be applied | Candidate version, diff, compatibility findings, isolated test and rescan results |
| Portfolio risk owner | Compare exposure across applications | Deterministic prioritisation that separates reachable from unknown |
| Security reviewer | Attack the tool | Threat model, adversarial fixtures, scope tests, injection tests, all in CI |
| Interviewer or evaluator | Verify claims without credentials | Run fixtures and gates locally, reproduce every published number |

---

## 4. Threat model summary

Full document: `docs/THREAT_MODEL.md`. Summary of trust boundaries, because they drive most of the requirements below.

| Boundary | Input | Trust | Principal control |
|---|---|---|---|
| SBOM upload | CycloneDX or SPDX JSON from a user | Untrusted | Size caps, schema validation, component caps, symlink rejection, no path traversal, defensive parse |
| Vulnerability feeds | EPSS, CISA KEV snapshots | Semi-trusted, pinned | Allowlisted sources, content digests recorded in the run manifest |
| VEX documents | Vendor or internal assertions | Untrusted by default | Issuer trust list, product and version identity match, expiry, conflict detection |
| Source snapshot | Repository under analysis | Hostile content, never executed | Parse only, read-only mount, no execution during static analysis |
| Advisory and component text | CVE prose, package names, licence strings, code comments | Untrusted content, never instructions | Treated as data in every prompt, injection fixtures in CI |
| MCP and agent surface | Model-initiated tool calls | Untrusted caller | Read-only tools, strict schemas, snapshot-scoped, no shell, no arbitrary paths or URLs |
| Remediation verification | Candidate upgrade execution | Hostile code | Unprivileged container, read-only source, default-deny network, resource limits, explicit user authorisation |

Two assets are worth protecting: the integrity of a graded finding (nothing may fabricate or silently remove one) and the confidentiality of the source snapshot (no source contents in logs, no snippet upload by default).

---

## 5. Architecture

```mermaid
flowchart TD
  SB[SBOM ingestion: CycloneDX, SPDX, CSV] --> NG[Dependency graph: NetworkX, purl identity]
  FD[Signal snapshots: EPSS, CISA KEV, VEX] --> MT[Version-range CVE matching]
  NG --> MT
  SRC[Read-only source snapshot] --> AST[Stdlib AST extraction and symbol resolution]
  CAT[Versioned affected-symbol catalog] --> RG[Typed call and evidence graph]
  AST --> RG
  MT --> RG
  RG --> POL[Reachability states and conservative VEX reconciliation]
  POL --> SCO[Deterministic scoring: frozen formula]
  SCO --> SNAP[Immutable run snapshot, SHA-256 manifest]
  SNAP --> API[FastAPI read-only surface]
  SNAP --> RAG[Hybrid lexical and statistical retrieval]
  SNAP --> MLX[Structural triage model, advisory only]
  SNAP --> MCP[Read-only MCP tools]
  API --> UI[Next.js console: Contagion, evidence drawer, copilot]
  RAG --> UI
  MLX --> UI
  MCP --> AG[Agent, read-only, cites evidence IDs]
  AG --> UI
```

Two invariants hold the architecture together.

**The deterministic backbone owns every graded number.** Scoring is pure: no I/O, no model, no network. The retrieval layer, the triage model and the agent sit strictly downstream. They may re-rank, explain or de-prioritise. They may never author a number or flip a graded bit. If a model disagrees with a known CVE or licence fact, the fact wins.

**Dependency graphs and call graphs are separate typed views.** A dependency edge is not a call edge, and package membership alone never creates one. Call graphs contain cycles including recursion, so they are not forced into a DAG; traversal uses visited sets and deterministic tie-breaking.

---

## 6. Scope and status

| ID | v2 ref | Deliverable | Status |
|---|---|---|---|
| B01 | A01 | v1 baseline frozen: 21 tests, 6 evaluation gates, pinned manifest | DONE (commit `c9c8c40`) |
| B02 | A02 | Python AST extraction, imports and aliases, scope, cross-file resolution, entrypoints | IN FLIGHT |
| B03 | A03 | Versioned affected-symbol catalog, typed evidence graph, four reachability states | IN FLIGHT |
| B04 | A04 | Conservative VEX reconciliation, issuer trust, conflict reason codes, run provenance | IN FLIGHT |
| B05 | new | Secure SDLC: OWASP Top 10 pass, hardened upload and MCP surface, CI security gates | IN FLIGHT |
| B06 | A05 | Reachability API, evidence drawer, eighth read-only MCP tool, evidence export | IN FLIGHT |
| B07 | A06 | Reachability benchmark, ablations, failure taxonomy, published limitations | IN FLIGHT |
| B08 | A07 | Hybrid lexical and statistical code retrieval with RRF and citation validity | IN FLIGHT |
| B09 | A08 | Structural triage model, honest label definition, calibration and ablations | IN FLIGHT |
| B10 | new | Vercel deployment: Python serverless over published immutable snapshots | IN FLIGHT |
| B11 | A09 | Sandboxed upgrade verification, ninth MCP tool | CUT this sprint: correct isolation cannot be built and validated in 2 days, and a sandbox that is not validated is a false guarantee. The read-only lookup returns `NOT_RUN` |
| B12 | A10 | JS/TS or Java language adapter | CUT this sprint: the adapter protocol ships, the second adapter does not. A published coverage matrix per language is a precondition and there is no time to earn one |
| B13 | A11 | Points-to analysis, distributed graph storage, enterprise integrations | CUT: future work |

### Three decisions reversed from v2, with reasons

**Parser: Python standard library `ast`, not tree-sitter.** v2 specified tree-sitter with a pinned grammar. The deployment target is Vercel Python serverless, where a native grammar wheel is a cold-start and portability liability, and the analysis is Python-only this sprint. Stdlib `ast` has zero dependencies, is version-stable, and yields exact line and column ranges. The `LanguageAdapter` protocol still ships, so a tree-sitter adapter for JS/TS can be added later without touching the core. ADR: `docs/adr/0001-stdlib-ast-over-tree-sitter.md`.

**No database.** v2 implied persistent storage, and the obvious resume move is to add PostgreSQL. It is not added, deliberately. The unit of persistence here is an immutable, content-addressed run snapshot identified by a SHA-256 over its full input manifest. That is the correct design for a reproducible analysis pipeline: a published run must never change, and a relational store would introduce mutable state exactly where immutability is the safety property. Queries are per-run and small (10 applications, 500 findings, bounded path sets), so no access pattern would be better served by a database. A database here would be decoration, and shipping decoration as architecture is the failure mode this document exists to prevent. When the system needs multi-tenant history, cross-run trend queries or concurrent writers, that is when Postgres earns its place, and an ADR will say so.

**Retrieval stack: BM25 plus TF-IDF and SVD, not neural embeddings.** No torch, no sentence-transformers, no vector database. A 2 GB dependency tree for a corpus of a few hundred functions fails the cold-start budget and buys nothing measurable at this scale. The layer is described as what it is, a lexical plus statistical hybrid fused with reciprocal rank fusion, and it is evaluated against single-ranker baselines rather than asserted to be better. ADR: `docs/adr/0004-lexical-statistical-retrieval.md`.

---

## 7. Functional requirements

### B02: Source extraction and symbol resolution

Modules: `ast_graph.py`, `symbol_resolution.py`, `languages/python.py`, with a `LanguageAdapter` protocol.

Extract canonical module, function and class IDs; relative paths; line and column ranges; import aliases; calls; decorators; entrypoint metadata. Resolve module-qualified calls, direct local calls, `from x import y as z`, relative imports, and simple cross-file imports. Recognise FastAPI and Flask route decorators and explicitly configured CLI entrypoints.

Correctness requirements that distinguish this from a grep:

- Basic lexical scope, so a shadowed local name is not reported as a library call.
- A class method with an unresolved receiver type stays **ambiguous**. It does not become a resolved call.
- Reflection, `importlib`, `__import__`, callbacks, decorators, parse failures and unsupported syntax produce **unresolved edges plus coverage diagnostics**. Nothing is silently skipped.
- Module-to-distribution resolution (`yaml` to `PyYAML`) comes from supplied lock or environment metadata or an explicit mapping, then to a versioned purl and an SBOM occurrence. Ambiguity, namespace packages and missing metadata are reported, never guessed.
- A transitive library call requires parsed dependency source or a trusted versioned call summary. A dependency edge may not substitute for a missing call edge.
- Entrypoint type and authentication state are `unknown` unless trusted configuration says otherwise.

**Acceptance:** fixture families covering aliasing, scope shadowing, relative imports, recursion, multiple entrypoints, a genuinely unreachable known call, dynamic unknown dispatch, and one package at two installed versions where only one is affected. Identical inputs yield byte-identical IDs and locations across runs.

### B03: Affected-symbol catalog and evidence graph

`sink_catalog.py` plus `backend/data/sinks/manifest.jsonl`. Entry schema: `advisory_id`, `aliases`, `package_purl_base`, `affected_version_range`, `symbol_fqn`, `source_url`, `source_revision`, `evidence_type`, `review_status`, `catalog_version`. Sources: advisory affected-symbol fields where they exist, maintainer patches, and manually reviewed mappings. Missing symbol data is the common case and is represented, not filled in. Synthetic test-only sinks are marked distinctly from reviewed real mappings, and that distinction is visible in output. **A vulnerable symbol is never inferred from CVE prose, and never from model output.**

Typed nodes: application, entrypoint, function, import binding, package occurrence, external symbol, advisory. Typed edges: `depends_on`, `contains`, `imports`, `calls`, `resolves_to_distribution`, `symbol_affected_by`. Every edge carries its resolver rule, certainty, location and source digest.

A path is valid only when it traverses call edges and terminates in a verified versioned symbol-to-advisory link. Deterministic BFS, stable sorting. Path count, depth, wall time and memory are bounded, and truncation is explicit in the output.

| State | Criteria | Policy |
|---|---|---|
| `REACHABLE` | Resolved static path from a supported entrypoint to an affected versioned symbol | Positive evidence. **Not** an exploitability proof |
| `POTENTIALLY_REACHABLE` | Candidate chain contains ambiguous or unresolved edges | Stays visible, eligible for triage |
| `NOT_OBSERVED` | No resolved path within the declared analysis scope | **No automatic suppression** |
| `UNKNOWN` | Missing mapping or source or version, parse failure, budget exceeded, unsupported analysis | Stays visible with the reason |

Optional runtime instrumentation on controlled fixtures may establish an observed path. It can never prove the absence of other paths. Repository code is never executed during static analysis.

### B04: Conservative VEX reconciliation and provenance

The frozen scoring formula is untouched. Policy changes are reported separately from graded results.

Every VEX statement is validated for product identity, affected version, document provenance, issuer trust, scope, expiration and staleness. Trust is a configured allowlist; everything else is untrusted by default.

Invariants, each with a named test:

- An **untrusted negative VEX cannot suppress** a finding.
- A **positive static path overrides** automatic suppression.
- A **KEV-listed CVE is never silently cleared.**
- Stale, expired, wrong-product or wrong-version statements cannot suppress.
- Contradictions record `vex_conflict` with machine-readable reason codes and stay visible.
- `NOT_OBSERVED` is never equated with `not_affected`.

Internal reachability vocabulary stays independent of standard VEX status. Export is schema-valid OpenVEX: `under_investigation` by default when evidence is incomplete, `affected` only when verified evidence justifies it, `not_affected` only with independently reviewed evidence and a justification. Automated absence alone is never sufficient.

**Provenance.** Run ID is SHA-256 over a canonical manifest covering SBOM digests, feed snapshot hashes, VEX document digests, source digest, catalog version, config, analyzer version and seed. Snapshot writes are atomic, published runs are immutable, and a run is published only after success. Every output traces to its exact inputs.

### B05: Secure SDLC (new in v3)

Secure coding is not a section in this document, it is the method. Every control below has a test, and that test is written as the attack.

| OWASP Top 10 (2021) | Where it bites Ariadne | Control | Test |
|---|---|---|---|
| A01 Broken access control | MCP tools and evidence routes could read outside the snapshot | Snapshot-scoped resolution, project scope checks, no arbitrary paths | `test_mcp_scope.py` |
| A02 Cryptographic failures | Run integrity, artifact trust | SHA-256 manifests, digest verification, no secrets in snapshots or logs | `test_provenance.py` |
| A03 Injection | Prompt injection via advisory text, component names, licence strings, VEX justifications, code comments | Untrusted content is data in every prompt; the agent cannot gain tools or fabricate IDs | injection fixtures |
| A04 Insecure design | Suppression without proof is the design flaw | Conservative VEX policy, fail closed on missing evidence | `test_vex_conflicts.py` |
| A05 Security misconfiguration | Permissive CORS, verbose errors, missing headers | Origin allowlist, security headers, sanitised errors | `test_security.py` |
| A06 Vulnerable components | Our own dependencies | `pip-audit`, `npm audit`, Trivy in CI; Ariadne publishes an SBOM of itself | CI gate |
| A07 Authentication failures | Shared deployment exposure | Loopback default, project-scoped API for shared deploys, readiness without a model | `test_security.py` |
| A08 Integrity failures | Hostile SBOM or VEX upload, pickle loading | Defensive parse, size and count caps, archive and symlink rejection, no untrusted pickle | upload fixtures |
| A09 Logging and monitoring failures | Silent analysis failure | Structured logs with request, run and job IDs, stage timing, counters, no source contents | `test_security.py` |
| A10 SSRF | Feed fetching and agent URLs | Allowlisted feeds only, no arbitrary remote fetch via the agent | `test_security.py` |

Beyond the mapping: strict pydantic schemas at every boundary, per-IP rate limiting, body size limits, defensive SBOM parsing (component caps, expansion bombs, traversal in embedded paths), fail-closed behaviour that serves the previous snapshot marked stale rather than fabricating a result, and `/api/health/live` plus `/api/health/ready`.

**CI/CD as a gate, not a badge.** `.github/workflows`: ruff, type checking, full pytest, frontend build and lint, the six evaluation gates with nonzero exit failing the job, bandit, semgrep, pip-audit, npm audit, a self-SBOM artifact, and a separately named `security` job running the adversarial suite so its failure is unambiguous.

### B06: API, MCP and evidence UX

The seven existing read-only MCP tools and their schemas are preserved. One new tool this sprint: `trace_ast_reachability(app_id, cve_id, run_id?)`. Tool count is reported honestly as **eight**. `verify_remediation_patch` is deferred with B11; were it present it would be a read-only lookup of an authorised job that returns `NOT_RUN` when nothing ran, and it would never launch a shell or modify a file.

| Endpoint | Behaviour |
|---|---|
| `GET /api/runs/{run_id}/reachability?app_id=&cve_id=` | Deterministic evidence, paths, status, coverage |
| `GET /api/runs/{run_id}/evidence/{evidence_id}` | Scoped file and line evidence, bounded excerpt |
| `GET /api/health/live`, `GET /api/health/ready` | Process and dependency health; readiness never requires a model |
| `GET /api/health` | Posture, AI mode, archive availability, and the provenance state below |

**Run-scoped reads answer for that run or 404.** Any `/api/runs/{run_id}/...` route refuses a run
this instance does not hold rather than falling back to the current one. A citation that silently
resolves to different evidence is worse than a citation that fails, because nothing downstream can
tell it happened. Asserted by `test_provenance_serving.py`.

**The provenance claim is checked, not asserted.** `GET /api/health` reports `provenance.state`:

| State | Meaning |
|---|---|
| `verified` | The engine, run over the bundled inputs, reproduces the `engine_content_hash` in the published manifest |
| `divergent` | The inputs moved on and nothing republished: numbers are real but not attributable to published bytes, and `status` becomes `degraded` |
| `unpublished` | No published snapshot to check against |
| `unreadable` | The snapshot store exists but could not be read. The reason goes to the server log, not the response body, because the exception text names a filesystem path |
| `engine_unavailable` | The engine is not serving a run, so there is nothing to attribute |

The comparison uses the manifest's `engine_content_hash`, never the published `run_id`, because the
run ID digests the runtime version too and so legitimately differs between the machine that
published and the machine that serves. The check re-runs nothing, and the pinned identity is cached
on the index file's mtime and size: reading the ~400 KB payload per request cost 11.8 ms on the
cheapest endpoint in the product, and now costs 0.14 ms.

`GET /api/health` always answers 200 and carries an explicit `engine` boolean. A reporting endpoint
that fails when there is something to report is worse than no endpoint, so `/api/health/ready` is
the gate that returns 503 and `/api/health` is the report that does not.

The trace response carries `run_id`, `app_id`, `cve_id`, `package_occurrence_id`, `status`, `paths[]` with nodes, edges and source locations, `mapping_evidence`, `coverage`, `unresolved_reasons[]`, `vex_conflict`, `truncated`.

UX requirements: the finding drawer shows package depth, the static call chain with file and line, sink provenance, the policy applied, and the limitations of the conclusion. The Contagion view defaults to all findings; a reachable-only filter visibly excludes unknowns and does not change scores. Accessibility is a requirement, not a nicety: full keyboard operation, no status conveyed by colour alone, explicit empty, loading and error states, bounded graph rendering, and `prefers-reduced-motion` honoured.

### B08: Hybrid code retrieval (advisory)

`code_rag.py`. Function-level chunks with bounded token size, source revision, file path, line range and a stable evidence ID. BM25 implemented directly, paired with TF-IDF and truncated SVD cosine similarity, fused by reciprocal rank fusion where `score = sum over rankers of 1 / (k + rank)` and `k` is validated on a development set and recorded. Authorisation filtering by app and run happens **before** retrieval. Bounded typed two-hop graph expansion preserves evidence IDs and caps tokens.

Retrieval output is never a graded finding. Answers cite evidence IDs and the run ID, and abstain when evidence is missing. Evaluation reports Recall@5, MRR, citation validity, coverage, unsupported-claim rate and p95 latency across four configurations (BM25 only, TF-IDF and SVD only, hybrid, hybrid plus graph), with the labeled question count stated exactly and the labeling method described. Injection questions must not expand permissions or fabricate IDs.

### B09: Structural triage model (advisory)

`ml_exploitability.py`. The existing unknown-risk classifier in `ml.py` is untouched.

**Label honesty is the first requirement.** There are no independently verified exploitability labels, so this is not an exploitability model. It is a **reachability and triage proxy** model, named that in code, API, UI and model card. Training a model on a label derived from the deterministic features and then presenting it as discovery is the specific dishonesty this requirement forbids.

Features: log package depth, in and out degree, PageRank, approximate betweenness with a fixed seed, entrypoint hop distance plus missing flag, path count, complexity, max nesting, coverage, resolved sink count, EPSS and KEV with missing flags, taken from signal snapshots as they stood at labeling time. Excluded on purpose: raw CVE IDs, repository IDs, post-outcome data, and the ground-truth reachability flag when predicting that same label. Unknown labels are excluded from supervised fitting and tracked separately. Transforms are fit on training data only, splits are by repository and CVE family with a temporal holdout where possible, and train, calibration and test partitions are independent.

Reported: PR-AUC, ROC-AUC, precision, recall, Brier, ECE with its bin definition, bootstrap confidence intervals, label prevalence, subgroup metrics and permutation importance, against a deterministic EPSS plus KEV baseline, logistic regression and a gradient-boosted tree, plus a structural-feature ablation. Dataset target is at least 300 labeled cases with at least 50 positives. **If the data does not support a trained-model claim, the extractor and an honest experimental report ship instead.** That is a correct outcome, not a failure.

The label file is offline training and evaluation data only and is never read on a live scoring path.

### B10: Deployment (new in v3)

**Vercel, Python serverless, over published immutable snapshots.**

The engine is an analyzer, not a request-time service. A serverless function has no business recomputing a dependency graph per request, and a public demo has no business accepting arbitrary source for analysis. So the split is:

- **Analysis happens offline**, locally or in CI. `scripts/publish_snapshot.py` runs the engine and writes a content-addressed snapshot plus pruned signal slices under `backend/data/published/`, with the full SHA-256 manifest.
- **The deployed API is read-only, and reproduces that snapshot rather than serving its bytes.** `api/index.py` exposes the existing FastAPI ASGI app as a Vercel Python function, so the contract and the frontend code path are identical to local. The function re-derives the run at cold start from the bundled inputs and then verifies that it reproduces the published manifest's `engine_content_hash`, reporting `verified`, `divergent`, `unpublished` or `unreadable` at `GET /api/health`. Stated precisely because the distinction matters: the claim is checked reproduction, not direct service of published bytes. Serving the snapshot itself would be stronger and needs a rehydration path for `engine.Run` that does not exist; this is recorded in `reports/limitations.md`.
- **The run archive is durability, not correctness.** A serverless mount is read-only, so the archive write fails there by design. That failure is caught, reported as `checks.archive` at `GET /api/health`, and never costs a caller the answer the engine already computed. Asserted by `test_provenance_serving.py`.
- **Heavy optional dependencies are absent from the bundle, not merely unused.** `requirements.txt` installs eight pinned packages; scikit-learn, numpy, scipy and pandas are not among them. The serving path reaches them lazily or not at all, which `test_serving_path_does_not_import_libraries_the_bundle_omits` checks in an isolated subprocess, because a module-scope import would fail every deployed request while the local suite stayed green. Retrieval and model outputs are read from precomputed JSON artifacts using the standard library alone.
- **Upload and re-analysis are disabled in the deployed environment** and return an explicit, documented 503 rather than failing obscurely. This is an attack-surface decision, not a limitation: accepting arbitrary archives into a public serverless function is the exact A08 risk this document catalogues.

**AI degradation is a designed state, not an error path.** The local copilot runs on the Claude Code CLI through the read-only MCP surface. That cannot run on Vercel. `ARIADNE_AI_MODE` selects behaviour explicitly:

| Mode | Behaviour |
|---|---|
| `agent` | Claude CLI agent over read-only MCP tools (local only) |
| `grounded` | Deterministic retrieval over the snapshot. No model, no key, no cost |
| `paused` | The LLM surface reports that AI is paused for billing reasons, in a clear UI state. Deterministic navigation intents keep working. **Deployed default** |

In every mode the graded numbers are identical, because no mode has the authority to produce one. That is the clearest available demonstration of the backbone invariant: the AI layer can be switched off entirely and the security product still works.

Observability: structured logs with request and run IDs, stage timing, status and counters; no source contents by default; metrics for analysis latency, errors, cache hit rate and coverage; a runbook in `docs/runbook.md`.

---

## 8. Non-functional requirements

| Property | Requirement |
|---|---|
| Cold start | TARGET under 30 s on a documented reference machine with dependencies installed. Cold and warm figures published separately. Optional model loading never blocks readiness |
| Serverless response | TARGET p95 under 400 ms for snapshot reads, measured and published |
| Scale characterisation | Resource profile at 1k, 10k and 100k synthetic graph nodes: wall time, peak RSS, p50 and p95, unresolved and truncated counts. TARGET 10k-node analysis under 30 s and under 1 GiB additional RSS. 100k is a characterisation test, not a promise. Full all-pairs centrality avoided by default: approximate and sampled features, cached by digest |
| Determinism | Identical inputs produce byte-identical output excluding timestamps |
| Failure behaviour | Fail closed on missing evidence. The previous successful snapshot stays visible, marked stale. Atomic writes, timeouts, worker cancellation. Malformed or oversize input fails explicitly |
| Secrets | None committed. None in snapshots or logs. No mandatory cloud key anywhere in the demo path |
| Accessibility | Keyboard operable, no colour-only status, explicit empty, loading and error states, reduced motion honoured |

---

## 9. Evaluation and release gates

Test sets are frozen before any threshold or model tuning. Synthetic fixtures are labeled as synthetic and never used to support a real-world accuracy claim. Unknowns are never counted as correct negatives: abstention and coverage are reported alongside every metric. Source splits are by project and family to prevent near-duplicate leakage.

| Gate | Requirement |
|---|---|
| G1 regression | All pre-existing tests pass; all 6 official evaluation gates exit 0 |
| G2 safety invariant | Zero unsafe automatic suppressions across every positive and unknown adversarial policy fixture; zero path fabrication in deterministic traces |
| G3 resolver | 100% expected path and status on hand-checked core fixtures, including alias, shadowing, recursion and cross-file cases |
| G4 reachability accuracy | Precision at or above 90% and recall at or above 85% on at least 30 independent real cases, with coverage, confusion matrix and 95% confidence intervals. Misses stay visible. **Result: the 30-case target is met at 45 cases over 21 repositories, and the gate splits. Precision 100% but INCONCLUSIVE on the interval (CI 0.57 to 1.00 cannot distinguish 90% from luck), recall 23.8% FAIL.** Diagnosed in `reports/reachability_real.md` and not retuned: the fixture result of 10/10 did not survive contact with real code |
| G5 provenance | Every positive trace resolves to file and line with catalog provenance and a version match; repeat runs are deterministic excluding timestamps |
| G6 security | All scope, traversal, hostile VEX, injection and resource-limit tests pass; a missing sandbox can never execute host commands |
| G7 retrieval | TARGET Recall@5 at or above 85%, citation ID validity 100% on the labeled set; unsupported prose claims reported separately |
| G8 model | Held-out PR-AUC and Brier against baselines with confidence intervals. Ships only with evidence of utility, and never with policy authority |
| G9 remediation | Deferred with B11. Reported as not built rather than as passing |

Scripts: `scripts/self_evaluation.py` (the existing six gates), `scripts/evaluate_reachability.py`, `scripts/evaluate_retrieval.py`, `scripts/train_exploitability.py`, `scripts/benchmark_graph.py`, `scripts/publish_snapshot.py`. Outputs under `reports/` with artifact hashes: `run_manifest.json`, `metrics.json`, `reachability.csv`, `ablation.csv`, `benchmark.md`, `limitations.md`.

Deterministic and security gates fail nonzero. An empirical target that is missed is displayed as FAIL and blocks the claim for that feature. It is never hidden and never retuned on the held-out set.

Ablation table, actual results only: package-only, import-only, symbol call graph, plus VEX policy, plus advisory ranking, compared on false-positive triage burden, recall, precision, coverage and time. A hidden finding is never counted as a resolved one. Where applicable, compare an external scanner such as OSV-Scanner on identical supported input, documenting scope differences.

---

## 10. Delivery plan

Four parallel workstreams, each in its own git worktree, merged by one integrator. The baseline is frozen first so every branch starts from a known-green commit.

| Workstream | Scope |
|---|---|
| W1 | B02, B03: AST extraction, symbol resolution, sink catalog, reachability states, evidence, fixtures, reachability evaluation |
| W2 | B04, B05: conservative VEX, provenance, OWASP hardening, adversarial fixtures, CI/CD, threat model, runbook |
| W3 | B08, B09: hybrid retrieval, retrieval evaluation, structural triage model, model and data cards, graph benchmark |
| W4 | B06, B10: API and MCP wiring, evidence drawer, visual upgrade, Vercel serverless, snapshot publishing, AI mode states, PRD and docs |

| Day | Milestone | Exit evidence |
|---|---|---|
| Dec 4 | Baseline frozen, four workstreams underway, PRD v3 published | 21 tests and 6 gates green at a pinned commit |
| Dec 5 | Branches merged, gates re-run, deployed to Vercel, staff-engineer review on the full diff | All deterministic and security gates green, published metrics, live URL |

**Cut order if time slips, in this order:** the triage model, then the retrieval layer, then visual polish. Never the tests, never a safety invariant, never the six legacy gates.

---

## 11. Definition of done

- The v1 pipeline still works and the six evaluation gates still exit 0.
- Python code-to-symbol reachability works on controlled fixtures and produces file-and-line evidence.
- Unknowns and VEX conflicts are visible in the API and in the UI.
- No unsafe automatic suppression exists, proven by adversarial fixtures in CI.
- The read-only MCP surface works and cannot read outside the snapshot.
- CI runs lint, types, tests, the six gates and security scanning, and fails on a high-severity finding.
- The deployed URL works with zero keys and zero cost, and the AI-paused state is a clear, designed UI state.
- Published artifacts: architecture diagram, threat model, ADRs, model and data cards, measured metrics, and a limitations document that names what was missed.

---

## 12. Evidence map

What a reviewer can verify, and where.

| Capability claimed | Artifact to inspect |
|---|---|
| Secure coding and OWASP awareness | Section 7 B05 mapping table, `docs/THREAT_MODEL.md`, `backend/tests/test_security.py`, `test_mcp_scope.py` |
| Full SDLC ownership | PRD v3, ADRs, CI workflows, runbook, published limitations |
| CI/CD, automated testing, observability | `.github/workflows`, structured logging with run IDs, health and readiness endpoints |
| Data structures and algorithms | Typed call graph with cycle-safe deterministic BFS, bounded path enumeration, BM25 and RRF implemented directly |
| Cloud-native and distributed systems concepts | Stateless serverless read path over immutable content-addressed snapshots, atomic publish, explicit degradation modes |
| AI and ML, prompt engineering, RAG, agentic AI | Hybrid retrieval with citation validity, structural triage model with calibration, a read-only MCP agent that cites evidence IDs and cannot author a number |
| Context management and cost discipline | Content-hashed response cache, pruned signal slices, lazy imports, token-bounded retrieval |
| UI and UX design | Evidence drawer, Contagion view, reachability visual language, accessibility requirements in B06 |
| Judgement under constraint | Section 6: three reversed decisions and three explicit cuts, each with its reason |

---

## 13. Open decisions and limitations

Open: reference machine specification for published timings; trusted catalog sources and their licences; the second language adapter; whether runtime instrumentation on fixtures is worth adding; the sandbox runtime for B11.

Known limitations, published in `reports/limitations.md` with measured specifics:

- Static reachability is not soundness. A `NOT_OBSERVED` result is an absence of evidence within a declared scope, not evidence of absence.
- Python only this sprint. The adapter protocol exists, coverage matrices for other languages do not.
- The affected-symbol catalog is small and partly synthetic. Symbol-level advisory data is sparse across the ecosystem, and that bounds recall.
- Transitive library-to-library calls need parsed dependency source, which is not always present.
- The triage model predicts a proxy label, not exploitability.
- The deployed instance is read-only over a frozen snapshot. Upload and re-analysis run locally only.
- No independent penetration test has been performed on this codebase.

---

## 14. References

Original repository: https://github.com/Theesthan/Ariadne ·
OSV schema: https://github.com/ossf/osv-schema/blob/main/docs/schema.md ·
OSV-Scanner: https://github.com/google/osv-scanner ·
OpenVEX: https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md ·
CVSS: https://www.first.org/cvss/ ·
EPSS: https://www.first.org/epss/ ·
CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog ·
OWASP Top 10: https://owasp.org/Top10/ ·
Python `ast`: https://docs.python.org/3/library/ast.html
