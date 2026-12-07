# Ariadne threat model

**Scope:** the Ariadne backend (FastAPI engine, SBOM upload path, read-only MCP server, snapshot
store) and the Next.js console that reads it.
**Version:** analyzer `2.0.0-a04`, written against PRD v2 §6. **Reviewed:** 4 December 2026.
**Method:** STRIDE per trust boundary, then one test per flaw class. Where a control is only
partial, it is listed under *Accepted risks* rather than described as solved.

Ariadne is a security tool that eats attacker-controlled input for a living: an SBOM is a document
produced somewhere else, a VEX statement is somebody's claim about their own software, and an
advisory description is prose from the internet. The design assumption throughout is that all of it
is hostile until proved otherwise.

---

## 1. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Graded findings (`status`, `severity`, `risk_score`) | The product. Judged against PRD §3 and the labels. | `scoring.py` (frozen), `engine.py`, `outputs/predictions.csv` |
| Run snapshots and manifests | The audit trail. A finding you cannot trace to its inputs is an opinion. | `backend/data/runs/<run_id>/`, `backend/data/latest_run.json` |
| VEX trust configuration | Decides whose word can de-prioritise a finding. | `backend/data/vex_issuers.json` |
| Feed snapshots (EPSS, KEV, vulnerability DB) | Inputs to every number. | `backend/data/`, `sample_data/` |
| The analyst's attention | The scarcest asset. A false clear costs more than a false alarm. | the whole system |
| The user's Claude subscription | The AI layer runs on the operator's own CLI session. | `agent.py` (out of scope for suppression decisions) |

## 2. Trust boundaries

```
 (A) browser / HTTP client ──► FastAPI edge ──► engine ──► snapshot store
                                   ▲                           │
 (B) uploaded SBOM ────────────────┘                           │
 (C) VEX documents ──────────────► policy.py ───────────────────┤
 (D) feed snapshots ─────────────► signals.py ──────────────────┤
                                                               ▼
 (E) Claude CLI agent (separate process) ◄── read-only MCP ── published snapshot
```

* **A. HTTP edge.** Untrusted. Default deployment is loopback, but the serverless target means it
  can be exposed, so the edge is hardened regardless.
* **B. SBOM upload.** Fully untrusted data, authored elsewhere, often machine-generated.
* **C. VEX documents.** Untrusted *claims*. Trust is conferred by local config, never by the
  document's own author field.
* **D. Feed snapshots.** Operator-supplied, pinned offline. Trusted for content, hashed for
  provenance. Never fetched on the scoring path.
* **E. MCP / agent.** The agent is a *consumer*, not an authority. It reads a published snapshot
  through seven fixed tools and can author no number.

## 3. Attacker capabilities assumed

1. Can send arbitrary HTTP requests to the API, including oversize bodies and hostile path segments.
2. Can get a crafted SBOM uploaded (supply-chain insider, compromised CI, or a careless colleague).
3. Can author a VEX document and name themselves whatever they like.
4. Can place prompt-injection text in any field that flows from data into the AI layer: component
   names, licence strings, VEX justifications, advisory descriptions, source comments.
5. Cannot read or write `backend/data/vex_issuers.json`, and cannot run code on the host. An
   attacker who can do either has already won, and no control here claims otherwise.

## 4. STRIDE by boundary, with the test that holds it

### 4.1 The central threat: an unsafe automatic suppression

A `not_affected` statement that silences a real, reachable, actively exploited vulnerability is the
worst outcome this system can produce, because it consumes the analyst's trust and returns nothing.
The conservative policy (`backend/app/policy.py`, ADR 0002) makes suppression earn its place.

| Attack | Control | Test |
|---|---|---|
| Forge the issuer by embedding a trusted name in the author string | Issuer identity is exact-match after case folding and whitespace collapse, against local config | `test_untrusted_negative_vex_cannot_suppress` |
| Replay an old clearance after the code changed | Expiry and staleness checks (`valid_until`, `max_statement_age_days`) | `test_expired_statement_cannot_suppress`, `test_stale_statement_cannot_suppress` |
| Clear CVE-X by making a statement about a different package | Product identity compared on the normalised purl base | `test_mismatched_product_cannot_suppress` |
| Clear a vulnerable build with a statement scoped to a fixed version | Version range must cover the resolved version; a statement with no version scope qualifies for nothing | `test_mismatched_version_cannot_suppress` |
| Borrow another application's clearance | Scope must be the application, `portfolio`, or absent | `test_out_of_scope_statement_cannot_suppress` |
| Assert `not_affected` with no reason | OpenVEX justification enum required | `test_statement_without_justification_cannot_suppress` |
| Clear something we can see is called | A resolved static path overrides suppression and records a conflict | `test_positive_reachability_overrides_automatic_suppression` |
| Clear something already being exploited in the wild | KEV listing blocks suppression unless policy explicitly allows it (default: no) | `test_kev_listed_cve_is_never_silently_cleared` |
| Flood with contradictory statements and hope the negative wins | Contradiction records `vex_conflict_contradictory_statements`, finding stays visible | `test_contradictory_statements_record_conflict_and_stay_visible` |
| Use a product id that is really a file path | Product must be a purl; `..` rejected | `test_traversal_in_product_identifier_cannot_suppress` |
| Oversize field or document to exhaust memory | Per-field and per-document byte caps, statement count cap | `test_oversize_field_is_rejected`, `test_oversize_document_is_rejected` |
| Conflate "we did not see it" with "it is not there" | `NOT_OBSERVED` is a separate alphabet; `vex_status_for_reachability` can never return `not_affected` | `test_reachability_is_never_translated_into_not_affected`, `test_absence_of_evidence_alone_does_not_suppress` |

**Release gate G2:** `test_gate_zero_unsafe_automatic_suppressions` runs every document in
`sample_data/vex_adversarial/` against both demo targets at all four reachability states. Zero
suppressions, zero `not_affected` statuses. A new hostile fixture is automatically in the gate, and
`test_every_hostile_fixture_is_loaded_by_a_test` fails if a fixture stops being loaded by any test.

### 4.2 Tampering with graded numbers

| Attack | Control | Test |
|---|---|---|
| Use VEX to lower a graded bit | VEX touches `priority` and advisory fields only; `scoring.py` is pure and frozen | `test_vex_can_never_change_a_graded_bit`, `test_hostile_vex_cannot_change_a_graded_number` |
| Use the ML advisory layer to clear a finding | The model may only raise attention | `test_ml_can_never_lower_an_established_fact` |
| Inject instructions in a component name or licence to move a score | No graded number is derived from prose | `test_injection_in_component_names_cannot_change_a_graded_number`, `test_injection_in_snapshot_text_cannot_change_a_graded_number` |

### 4.3 The upload path (highest-risk surface)

| Threat | Control | Test |
|---|---|---|
| Memory exhaustion by body size | Declared `Content-Length` capped at the edge; the route reads at most the cap plus one byte | `test_oversize_body_is_refused_before_parsing`, `test_declared_body_size_over_limit_is_refused` |
| Archive expansion bomb | Archive magic bytes refused outright (zip, gzip, bzip2, xz, rar, 7z, lz4, zstd, tar); nothing is ever expanded | `test_archives_are_refused_so_nothing_can_expand` |
| Parser stack exhaustion | Bracket-depth scan runs *before* `json.loads` | `test_deeply_nested_json_is_refused` |
| Component explosion | Component count capped before parsing and again after resolution | `test_component_count_cap_is_enforced` |
| Path traversal or symlink via embedded locations | Every path-shaped field rejected for `..`, absolute paths, drive letters and URL schemes; any `file://` string anywhere is refused | `test_embedded_path_traversal_is_refused` |
| Smuggling via encoding | Strict UTF-8, NUL byte rejection, content-type allowlist | `test_invalid_utf8_is_refused`, `test_nul_byte_payload_is_refused`, `test_wrong_content_type_is_refused` |
| Filename escaping the app namespace | `safe_app_slug` keeps only safe characters of the basename | `test_hostile_filename_cannot_escape_the_app_namespace` |
| Partially-validated data reaching the engine | Validation raises before the parser is called; nothing partial is returned | `test_rejected_upload_never_reaches_the_engine` |

### 4.4 The HTTP edge

| Threat | Control | Test |
|---|---|---|
| Traversal through path parameters | `security.safe_component` allowlist on every identifier | `test_api_rejects_traversal_in_path_parameters`, `test_hostile_identifiers_are_refused` |
| Cross-origin data theft | CORS to configured origins only, credentials off, `*` impossible | `test_cors_is_restricted_to_configured_origins` |
| Clickjacking, sniffing, referrer leakage | `default-src 'none'` CSP, `nosniff`, `DENY`, `no-referrer`, COOP/CORP, `no-store` | `test_security_headers_are_present` |
| Request flooding | Per-client fixed-window rate limit with `Retry-After` | `test_rate_limit_returns_429_with_retry_after` |
| Unbounded pagination | `Query(ge=, le=)` on the API, a tighter cap on the MCP surface | `test_limit_arguments_are_clamped` |
| Secret leakage into logs or snapshots | Access log carries IDs only; `redact` blanks secret-bearing keys | `test_request_log_record_carries_ids_and_no_payload`, `test_logs_never_include_source_or_sbom_contents`, `test_snapshot_contains_no_secret_keys`, `test_redact_strips_secret_bearing_keys` |
| A broken engine answering with invention | Fail closed: serve the previous successful snapshot marked stale, else 503 | `test_stale_snapshot_is_served_rather_than_a_fabricated_answer` |
| Readiness blocked by an absent model | Readiness checks data, policy and snapshot; never an LLM | `test_liveness_and_readiness`, `test_readiness_does_not_require_an_llm` |

### 4.5 The MCP surface and prompt injection

The agent's only window is seven fixed tools over a published snapshot. The controls are structural
rather than filter-based, because an instruction filter is a guess and a static tool registry is not.

| Threat | Control | Test |
|---|---|---|
| Tool schemas offering a filesystem or exec surface | No tool argument may be a path, URL, command or SQL; asserted against the schemas themselves | `test_no_tool_accepts_a_path_url_or_shell_argument` |
| Reading outside the snapshot | `snapshot.read` is scope-checked to `backend/data/`; no tool takes a path | `test_snapshot_read_refuses_paths_outside_the_data_directory`, `test_traversal_payloads_cannot_escape_the_snapshot` |
| Injected text granting a new tool | Registry is a frozen set built at import; unknown names return an error and execute nothing | `test_injection_in_snapshot_text_cannot_expand_the_tool_set`, `test_unknown_tool_name_is_refused_and_executes_nothing` |
| Injected text fabricating an advisory ID | Every string leaving a tool is held to the identifiers the run established; anything else becomes `[unverified-id]` | `test_injection_in_snapshot_text_cannot_fabricate_identifiers` |
| Chat-template and fence spoofing, bidi/zero-width tricks | `scrub_untrusted` strips control, zero-width and bidi characters and neutralises `<\|`, `\|>` and fences | `test_scrub_untrusted_keeps_text_inert`, `test_injection_payload_in_justification_is_inert` |
| Token/cost exhaustion through a huge result | Per-line and per-response byte budgets, explicit truncation flag | `test_oversize_jsonrpc_line_is_dropped`, `test_tool_output_is_size_bounded` |

### 4.6 Repudiation and provenance

A finding nobody can reproduce is not evidence. The run ID is a SHA-256 over a canonical manifest of
every input that can change an output: SBOM digest, feed digests, VEX document digests, policy
config, severity bands, catalog version, analyzer version and seed.

| Threat | Control | Test |
|---|---|---|
| "Which inputs produced this number?" has no answer | Manifest recorded beside every snapshot, digest embedded in it | `test_manifest_covers_every_declared_input`, `test_every_finding_traces_to_the_run_that_produced_it` |
| Silent input substitution | Any manifest change changes the run ID | `test_any_manifest_change_changes_the_run_id` (8 parametrised inputs) |
| Rewriting history | Finished runs are immutable; a differing re-publish of the same ID is an error | `test_finished_runs_are_immutable` |
| Torn write leaving a half-snapshot | Temp file plus `os.replace`; the pointer moves only after the archive write | `test_a_failed_write_leaves_the_previous_snapshot_published`, `test_published_snapshot_is_only_visible_after_success` |

### 4.7 Export integrity

Ariadne also *emits* VEX, so it can become someone else's untrusted input. `GET /api/vex/export`
defaults every statement to `under_investigation`; `not_affected` requires a trusted statement plus
a recorded human review, and `affected` requires a verified path plus an action statement. The
document is validated against OpenVEX v0.2.0 before it is served, and a non-conformant document is
refused rather than published (`test_openvex_export_*`).

## 5. Accepted risks

Each of these is a real limitation, not a solved problem.

1. **No authentication or authorisation.** PRD §5 non-goal; default deployment is loopback. Anyone
   who can reach the port can read every finding. A shared deployment needs project-scoped auth in
   front of it (PRD v2 §6) and this work does not provide it.
2. **In-process rate limiting.** A fixed window in one process. It is a courtesy against runaway
   polling, not a defence against a distributed flood, and it resets on restart and does not
   coordinate across serverless instances.
3. **The AI layer shells out.** `agent.py` runs the operator's own `claude` CLI via `subprocess`
   with a fixed argv list, no `shell=True` and an empty working directory. It is still process
   execution, it is lint-suppressed deliberately (see `ruff.toml`), and it sits off the graded
   scoring path. `narrative.py` and `copilot.py` open a hard-coded loopback Ollama URL.
4. **Prompt injection is mitigated, not eliminated.** Structural controls stop privilege expansion,
   identifier fabrication and graded-number tampering. They cannot stop a model from being
   rhetorically influenced by text it reads. No claim of hallucination-freedom is made.
5. **Reachability is not soundness.** `REACHABLE` is a resolved static path, not proof of
   exploitability; `NOT_OBSERVED` is not proof of absence. The vocabulary says so on purpose.
6. **Trust config is only as good as its reviewer.** Adding an issuer to
   `backend/data/vex_issuers.json` is a security decision. Signature verification exists as a policy
   switch (`require_signature`) but no cryptographic verification of signed VEX is implemented, so
   the switch currently only enforces a self-declared flag.
7. **Snapshot store is a filesystem.** Immutability is enforced by this process, not by the
   filesystem. An attacker with write access to `backend/data/` can rewrite history.
8. **Dependency and image scanning is manual.** There is no CI and no scheduled scan since
   7 December 2026, so a CVE published after the last hand-run scan stays invisible until someone
   runs one.

## 6. Residual work

* Project-scoped authentication for shared deployments (PRD v2 §6).
* Cryptographic verification of signed VEX documents, replacing the self-declared `signed` flag.
* Real reachability input: `engine.analyze(reachability=...)` is wired and defaults to `UNKNOWN`
  until the AST layer (A02/A03) supplies resolved paths.
* Sandboxed upgrade verification (A09) is explicitly not implemented; the MCP surface has no tool
  that could launch it.
