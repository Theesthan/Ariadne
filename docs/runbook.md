# Ariadne runbook

Operating notes for the engine: how to run it, what the gates mean, how to read a run back, and
what to do when something is red. Written for whoever is on the keyboard, including future you.

* Analyzer: `2.0.0-a04` (`backend/app/engine.py:ANALYZER_VERSION`)
* Reference host for the timings below: Windows 11, Python 3.12.10, dependencies pre-installed
* Everything here works offline, with no API key

---

## 1. Run it

```bash
# backend
cd backend
uv venv --python 3.12 && uv pip install -e ".[ml,dev]"
.venv/Scripts/python -m uvicorn app.main:app --port 8000 --app-dir .

# dashboard (new terminal)
cd frontend && npm install && npm run dev

# prove the numbers
python -m pytest backend/tests -q -c backend/pyproject.toml
python scripts/self_evaluation.py sample_data outputs/predictions.csv
```

`python scripts/self_evaluation.py` needs `outputs/predictions.csv` to exist. Produce it from the
deterministic backbone, or hit `GET /api/predictions.csv` once:

```bash
python -c "import sys; sys.path.insert(0,'backend'); from app import engine; engine.write_predictions(engine.analyze('sample_data'))"
```

## 2. Health and readiness

| Endpoint | Meaning | Use it for |
|---|---|---|
| `GET /api/health/live` | The process is up. No disk, no engine, no model. | container liveness probe |
| `GET /api/health/ready` | We can serve deterministic answers: data directory present, VEX policy loadable, a snapshot available. **An LLM is never part of readiness.** | load-balancer readiness probe |
| `GET /api/health` | Which brain is answering (agent / ollama / grounded). | demo and debugging |

`ready` returns 503 with a per-check breakdown when something is missing, and carries a `stale`
flag. `stale: true` means a re-analysis failed and you are looking at the previous successful run.

## 3. Configuration

Set through the environment; every value has a safe default and nothing is required.

| Variable | Default | Effect |
|---|---|---|
| `ARIADNE_DATA` | `sample_data/` | Dataset directory the engine analyses |
| `ARIADNE_ALLOWED_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | CORS allowlist, comma separated. `*` is ignored on purpose, and if the list ends up empty the default is used. |
| `ARIADNE_MAX_UPLOAD_BYTES` | `8388608` | Whole-request body cap for `/api/upload` |
| `ARIADNE_MAX_COMPONENTS` | `10000` | Component cap, checked before parsing and again after resolution |
| `ARIADNE_RATE_LIMIT` | `600` | Requests per client per 60 s window |

VEX trust lives in `backend/data/vex_issuers.json`, not in the environment, because it is reviewed
configuration rather than deployment plumbing. See §6.

## 4. Reading a run back

Every analysis publishes two things:

* `backend/data/latest_run.json`: the pointer the dashboard and the MCP server read.
* `backend/data/runs/<run_id>/{snapshot.json,manifest.json}`: the immutable archive.

The run ID is `sha256(canonical(manifest))[:16]`, so it is a claim about the inputs. To see exactly
what a run committed to:

```bash
python -c "import json,sys; print(json.dumps(json.load(open('backend/data/runs/<run_id>/manifest.json')), indent=2))"
```

The manifest covers the SBOM digest, the three feed digests (vulnerability DB, EPSS, KEV), every
VEX document digest, the policy fingerprint, the severity bands, the catalog version, the analyzer
version and the seed. If two runs of the same inputs produce different IDs, the manifest is wrong,
not the data: that is what `test_run_id_is_stable_for_identical_inputs` and
`test_analysis_is_deterministic_across_processes` check.

`ImmutableRunError` on publish means the same run ID produced different evidence. Treat it as a
provenance bug: some input is changing an output without being in the manifest. Do not delete the
archive to make it go away.

## 5. The gates, and what a failure means

| Gate | Command | A failure means |
|---|---|---|
| G1 regression | `pytest backend/tests` + `scripts/self_evaluation.py` | A graded number moved. Stop and revert; PRD §0 directive 9. |
| G2 suppression | `pytest backend/tests/test_vex_conflicts.py` | A hostile VEX document can now hide a finding. This is the one that must never be amber. |
| G5 provenance | `pytest backend/tests/test_provenance.py` | A run can no longer be traced to its inputs, or a snapshot write is not atomic. |
| G6 security | `pytest backend/tests/test_security.py backend/tests/test_mcp_scope.py` | A scope, traversal, injection or resource-limit control regressed. |

There is no CI: the GitHub Actions workflows were removed on 7 December 2026. Run G1, G2, G5 and G6
before pushing; all four are part of `pytest backend/tests`. Bandit, semgrep, pip-audit, npm audit
and trivy are run by hand, and nothing schedules them.

**If a scanner reports a dependency CVE:** upgrade the dependency. If no fix exists, the
decision is a judgement call that belongs in `docs/THREAT_MODEL.md` §5 with a date, not in a scanner
ignore file.

**If G2, G5 or G6 goes red:** do not weaken the test. Find which control changed. The reason code
in the failure output names it: `vex_untrusted_issuer`, `vex_conflict_kev` and friends are defined in
`backend/app/policy.py:R`.

## 6. Changing VEX trust

`backend/data/vex_issuers.json` decides whose word can de-prioritise a finding. Adding an issuer is a
security decision.

1. Confirm the issuer identity you are adding is the exact `author` string their documents carry.
   Matching is exact after case folding and whitespace collapse: a substring does not match, which
   is what stops the `forged_issuer` attack.
2. Add it, run `pytest backend/tests/test_vex_conflicts.py`, and check the adversarial gate is still
   green.
3. The policy fingerprint is part of the run manifest, so every run after the change gets a new run
   ID. That is correct: the trust model is an input.

To see a trusted suppression work end to end, copy the shipped example over the loaded file:

```bash
cp backend/data/vex_example_trusted.json backend/data/vex.json
# GET /api/vex/policy now lists one suppressed finding with its provenance
```

`backend/data/vex.json` ships empty on purpose: a document in the repository must never quietly
reduce the numbers a reviewer sees.

## 7. Inspecting a policy decision

| Endpoint | Shows |
|---|---|
| `GET /api/vex/policy` | The trust model in force, every reason code, and the current conflicts and suppressions with their `dep_id`, CVE and purl |
| `GET /api/vex/export` | This run's position as schema-valid OpenVEX (`under_investigation` unless evidence justifies otherwise) |
| `GET /api/summary` | `vex_conflicts` and `vex_suppressed` counts alongside the usual KPIs |

Each finding carries `vex`, `vex_conflict`, `vex_suppressed`, `vex_reasons` and `reachability`. None
of those is graded; the graded fields remain `status`, `severity` and `risk_score`.

## 8. Common failures

| Symptom | Cause | Action |
|---|---|---|
| `GET /api/summary` → 503 "engine unavailable" | First analysis failed and there is no previous run to serve | Check `ARIADNE_DATA` points at a directory with `applications.json`, `sbom_dependencies.csv`, `vulnerability_db.json`, `license_rules.json` |
| Responses carry `stale: true` | A re-analysis failed; you are seeing the last good run | Read the server log for the failing request ID, then `POST /api/analyze` once the input is fixed |
| Upload → 415 "archive uploads are refused" | A `.zip`/`.tgz` was sent | Send the SBOM JSON document itself. Nothing is ever expanded on this host. |
| Upload → 413 | Body or component count over the cap | Raise `ARIADNE_MAX_UPLOAD_BYTES` / `ARIADNE_MAX_COMPONENTS` deliberately, or split the SBOM |
| Upload → 400 "out-of-scope file path" | The SBOM declares an absolute path, a `..` segment or a `file://` URL in an evidence location | Fix the generator; a path like that has no business in an SBOM we ingest |
| 429 with `Retry-After` | Per-client rate limit | Back off, or raise `ARIADNE_RATE_LIMIT` for a polling dashboard |
| MCP tool returns `rejected argument` | An identifier failed the allowlist | Expected. Identifiers are `[A-Za-z0-9._:@+-]` only, no `..` |
| MCP result contains `[unverified-id]` | Text in the snapshot referenced an advisory ID this run never produced | Expected, and worth investigating: it usually means injected prose |
| `GET /api/vex/export` → 500 "refusing to emit a non-conformant OpenVEX document" | We would have published something we would reject on the way in | Bug in the export path. Read the named error; do not relax the validator. |

## 9. Logs

One structured JSON line per request on logger `ariadne.access`:

```json
{"event":"http_request","method":"POST","path":"/api/upload","status":200,"duration_ms":41.2,"request_id":"9f3c…","run_id":"e3b2e6fc8baa81e2"}
```

Request ID is also returned as the `X-Request-Id` header, so a user-reported problem can be tied to
a log line. **Bodies, headers, SBOM contents and source text are never logged.** When you need to
quote a value in an issue, redact it with `security.redact` first.
