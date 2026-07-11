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

Optional, for live LLM narratives instead of templated ones: install [Ollama](https://ollama.com) and
`ollama pull llama3.1`. **Everything works without it** — the health badge just reads `templated`.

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
                                    · grounded narratives (templated | local Ollama)
                                    · streaming copilot   (deterministic retrieval)
                                    · ML classifier       (blinded to the CVE columns)
                                    · remediation planner (typed tools do the maths)
```

Three tests enforce it: a hostile VEX document cannot suppress a finding, the ML model cannot lower an
established fact, and no labelled transitive vulnerability may ever be missed.

## What's in the box

| | |
|---|---|
| **Portfolio board** | 10 apps ranked by `risk × business criticality`; scanline scan, severity bars |
| **App detail** | radial risk gauge, dependency-depth rings, every finding with its **traced path** `app → A → B → log4j` |
| **Contagion** | detonate a component, watch risk propagate along real transitive edges — `log4j-core` lights **3 apps at depth 3** |
| **Remediation** | ranked by risk removed per action — *one bump clears 3 findings across 3 apps* |
| **Copilot** | streaming, grounded Q&A; answers correctly with **no model installed** |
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
               scoring(pure) · engine · remediation · reporting · narrative · copilot · ml · cyclonedx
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
