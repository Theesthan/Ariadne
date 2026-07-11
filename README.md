# Ariadne — Software Supply-Chain Risk Intelligence

> *Follow the thread from a buried CVE to every exposed application.*
> Société Générale × PSG — iHackplace Cyber Security Hackathon, **PS 02 (SBOM Analyzer, Option A)**

Log4Shell proved organisations could not answer one question: **which of our applications use the
vulnerable library, how deep is it buried, and what do we patch first?** Ariadne answers it — with a
deterministic engine you can audit, and an AI layer that explains, prioritises, and converses.

---

## Run it (cold start ≈ 25 s · no API key · no cloud)

```bash
# 1 — engine
cd backend
uv venv --python 3.12 && uv pip install -e ".[ml,dev]"
.venv/Scripts/python -m uvicorn app.main:app --port 8000 --app-dir .   # → http://127.0.0.1:8000

# 2 — dashboard  (new terminal)
cd frontend
npm install && npm run dev                                             # → http://localhost:3000

# 3 — prove the numbers
cd backend && .venv/Scripts/python -m pytest -q                        # 20 passed
cd .. && python scripts/self_evaluation.py sample_data outputs/predictions.csv   # 6/6 PASS, exit 0
```

### The AI layer — no API key, ever

Ariadne picks the best brain available and degrades cleanly:

| | how | when it's used |
|---|---|---|
| **Agent** | the local **Claude Code CLI** (your own subscription) driving Ariadne's **MCP tools** | automatically, if `claude` is on `PATH` |
| **Ollama** | local `llama3.1`, for narratives | if the daemon is up |
| **Grounded retrieval** | deterministic query over the findings | always available, needs no model at all |

The agent is a genuine tool-caller: it decides which of the seven engine tools to call
(`query_findings`, `contagion`, `remediation_plan`, `compliance_report`, …) and answers only from what
they return. **It never computes a number** — it asks the deterministic engine for one.

Before a demo, cache the answers so nothing is slow on stage:

```bash
python scripts/prewarm_agent.py     # ~$0.30, then every demo question answers in ~200 ms
```

Cost is engineered down hard: an empty working directory (no project context), `--system-prompt` to
replace the CLI's default, `--tools ""` to drop every built-in, and a content-hashed `run_id` so the
answer cache survives restarts. That took a call from **44k tokens → 22k**, and repeat questions to zero.

## The results

```
Vulnerability detection       100.0%   target >85%      PASS
Transitive resolution         100.0%   target 100%      PASS
License conflict detection    100.0%   target >90%      PASS
False positive rate             0.0%   target <20%      PASS
Risk-score within +/-10       100.0%   target >=90%     PASS
Severity accuracy             100.0%   target >=80%     PASS
```

The gate **exits non-zero** if any target regresses, and `backend/tests/` fails the build if the
transitive-resolution metric ever drops below 100 %.

## The one architectural rule

**A deterministic backbone produces every graded number. The AI layer sits on top and may never
become the sole source of one.**

```
  SBOM ─┬─ ingest → purl → NetworkX DAG ─┬─ CVE match (purl + version ranges)
        │                                ├─ licence matrix
        │                                └─ staleness
        │                                           ↓
        │                        multi-signal score:  CVSS 4.0 + EPSS + CISA KEV + VEX
        │                                           ↓
        │                          ◄── DETERMINISTIC · GRADED · TESTED ──►
        │                                           ↓
        └─────────────────────────► AI LAYER (advisory only)
                                    · tool-calling agent  (Claude CLI -> MCP -> these same facts)
                                    · grounded narratives (claude | ollama | templated)
                                    · ML classifier       (blinded to the CVE columns)
                                    · remediation planner (typed tools do the maths)
```

Three tests enforce it: a hostile VEX document cannot suppress a finding, the ML model cannot lower an
established fact, and no labelled transitive vulnerability may ever be missed. The agent physically
*cannot* invent a number — its only window onto the data is the MCP tool surface, which returns the
engine's own rows.

## What's in the box

| | |
|---|---|
| **Portfolio board** | 10 apps ranked by `risk × business criticality`; scanline scan, severity bars |
| **App detail** | radial risk gauge, dependency-depth rings, every finding with its **traced path** `app → A → B → log4j` |
| **Contagion** | detonate a component, watch risk propagate along real transitive edges — `log4j-core` lights **3 apps at depth 3** |
| **Remediation** | ranked by risk removed per action — *one bump clears 3 findings across 3 apps* |
| **Copilot** | a **tool-calling agent** — watch it choose `query_findings`/`contagion` and answer from the result; still answers with **no model installed** |
| **Report** | DORA / EU-CRA control mapping + the Art. 14 24-hour reportable list; browser print = PDF |
| **Upload** | real **CycloneDX / SPDX** SBOMs run through the identical engine |

## The modern method (bank-grade, not a vulnerability grep)

CVSS alone over-reports. Ariadne scores the way 2025 practice actually does: **CVSS 4.0** (severity)
+ **EPSS** (30-day exploit probability, act at ≥ 0.088) + **CISA KEV** (confirmed exploitation —
overrides CVSS) + **VEX/reachability** (kills false positives). Mapped to **DORA** Art. 8 / 10 / 28-30
and **EU CRA** Annex I §2(1) / Art. 14.

## Layout

```
backend/app/   ingestion · graph · matching · signals(EPSS/KEV/VEX) · licensing · maintenance
               scoring(pure) · engine · remediation · reporting
               narrative · copilot · agent · snapshot · ml · cyclonedx
backend/mcp_server.py   the 7 tools the agent is allowed to call
backend/tests/ the metrics are the test suite
frontend/src/  app/(portfolio · apps/[id] · contagion · remediation · copilot · report)
               components/(AppTable · RiskGauge · DepGraph · Contagion · FindingCard · Copilot · Upload)
scripts/       generate_sample_data.py · self_evaluation.py
docs/          PRD · DATA_NOTES · DEMO · DESIGN_DOC_Dashboard · DESIGN_UNIQUENESS_AND_MOTION · MASTERPLAN
```

`sample_data/` is a **synthetic** fixture (see `docs/DATA_NOTES.md`) matching the documented schema, so
the engine could be built and calibrated before the real files were available. Swap the real files in;
`backend/app/ingestion.py:ALIASES` absorbs column-name drift.

## Stack

Python 3.12 · FastAPI · NetworkX · pydantic v2 · scikit-learn · Next.js 16 · React 19 · Tailwind v4 · GSAP.
No cloud, no auth, no database cluster, no API key. `docs/DEMO.md` is the three-minute script.
