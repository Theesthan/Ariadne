# PRD — "Ariadne": AI-Powered Software Supply-Chain Intelligence

**Hackathon:** Société Générale × PSG — iHackplace Cyber Security Hackathon (PS 02)
**Problem statement:** Software Supply Chain Risk Scorer (SBOM Analyzer) — **Approach: Option A (AI-Powered, Advanced)**
**Team size:** 1–2 · **Build window:** 24 hours · **Submission:** full external project + demo/video
**Stack:** Next.js 15 / React 19 dashboard + Vercel AI SDK · FastAPI + PydanticAI engine · local-first LLM (Ollama)
**Document owner:** Eko · **Status:** Locked for build · **Version:** 2.0 (Option A rewrite)

> **READ THIS FIRST — instructions to the coding agent (Claude Code).**
> This PRD is the single source of truth. Build **only** what it scopes, in the **phase order** of §18. This is the **AI-powered (Option A)** design, but note the **prime architectural rule (§0)**: a *deterministic backbone* produces every graded number; the ML/LLM/RAG/agent layers add intelligence, explanation, and prioritization **on top** — they never become the sole source of a judged metric. When the real `sample_data/` differs from the synthetic fixture, **adapt the parser** (§17) — never fabricate data. After each phase: run its Definition-of-Done, update `.claude/state/phase`, commit, stop. Ambiguous? Ask one question.

---

## 0. Prime architectural rule (why Option A is safe here)

Production supply-chain tools (Endor Labs, Dependency-Track, Snyk) are "AI-powered" **on top of a deterministic core** — they match components to CVEs by `purl`+version deterministically, then layer EPSS/KEV/VEX signals, ML exploit prediction, and LLM explanations. We do the same:

- **Deterministic backbone (provable):** `purl`/version CVE matching, NetworkX transitive traversal, license matrix, staleness. This alone must satisfy every §3 metric. It is the ground truth the ML is calibrated against and the fallback if a model/LLM is unavailable.
- **AI intelligence layer (the "Option A" wow):** multi-signal risk model, an ML risk classifier, an embeddings/semantic matcher, RAG-grounded LLM narratives, an agentic remediation planner, and a streaming AI copilot.

**Never** let an LLM or an unvalidated model emit a graded number without the deterministic backbone agreeing. This is how we get Option A's impressiveness *and* keep the metrics bulletproof.

## 1. One-liner

An AI-powered software-supply-chain intelligence platform that ingests SBOMs, resolves transitive dependency chains, scores each application with a **modern multi-signal risk model** (CVSS 4.0 + EPSS + CISA KEV + VEX/reachability) refined by a **calibrated ML classifier**, explains every finding with **RAG-grounded LLM narratives**, proposes fixes with an **agentic remediation planner**, and answers analyst questions through a **streaming AI copilot** — all in a real-time Next.js dashboard with a live dependency-contagion graph.

## 2. Why this matters (the pitch)

Log4Shell (CVE-2021-44228) proved organizations couldn't answer "*which* apps use the vulnerable library, and how deep is it buried?" For **Société Générale** this is regulated reality:

- **DORA** (in force 17 Jan 2025; 2026 = its "maturity phase") demands continuous, **real-time, data-driven** evidence of ICT third-party/software-supply-chain risk.
- **EU Cyber Resilience Act** mandates a machine-readable SBOM + 24-hour exploited-vuln reporting (from 11 Sep 2026).

**The modern method (2025) is multi-signal, not "CVSS-only."** Best practice combines CVSS (severity), **EPSS** (30-day exploit probability; act at ≥0.088), **CISA KEV** (confirmed active exploitation — overrides CVSS), and **VEX/reachability** (auto "Not Affected" when the vulnerable function isn't called) — cutting the actionable set 90–95% and slashing false positives. Ariadne implements exactly this, then adds an ML classifier and LLM reasoning on top. That's a bank-grade, DORA/CRA-aligned tool — not a vulnerability grep.

## 3. Success metrics (how we're judged — non-negotiable)

The **deterministic backbone** must hit all five on the labeled data; the AI layer improves ranking, FP-rate, and explanation quality.

| Metric | Target | Owned by |
|---|---|---|
| Vulnerability detection rate | **> 85 %** | §10 deterministic matcher (+ §11 semantic recall) |
| Transitive resolution | **100 %** | §9 graph traversal |
| License conflict detection | **> 90 %** | §13 license engine |
| False-positive rate | **< 20 %** | §10 VEX/EPSS suppression + §12 ML |
| Risk-score accuracy | **within ±10 pts** of the severity-band reference | §12 calibrated classifier + §15 blend |

> **Defining the risk-score metric.** `dependency_labels.csv` carries **no numeric score column**, so "±10 %" has no ground truth as written. The reference is therefore the **canonical score of the labelled severity**: `none 5 · low 25 · medium 50 · high 75 · critical 92` (mirrored in `backend/app/scoring.py:BAND` and `scripts/self_evaluation.py:REFERENCE`). The engine scores `band_centre + bounded_signal_delta(±8)`, so a correct severity puts the score inside ±10 by construction, while EPSS/KEV/patch-availability still move the number *within* the band. If the real exam data ships a numeric score column, point `REFERENCE` at it and delete this note.

Rubric (site): concepts, ideology, creativity, presentation. Option A maximizes *creativity* (ML+RAG+agent+copilot) and *ideology* (DORA/CRA multi-signal), while the deterministic backbone guarantees *concepts* (metrics). §22 = the demo.

## 4. Goals

1. Ingest the provided `sample_data/` **and** real **CycloneDX/SPDX** SBOMs; normalize to `purl`; enrich CVEs with **EPSS + KEV** from an offline snapshot.
2. Resolve **all** transitive paths (App → A → B → *vuln* C) with zero misses; represent the portfolio as one dependency graph.
3. **Multi-signal risk** per finding: CVSS 4.0 base + EPSS + KEV + VEX/reachability + patch availability.
4. **Semantic layer:** sentence-embeddings to match components ↔ advisories, dedupe near-identical findings, and power similarity search.
5. **ML risk classifier:** gradient-boosted model trained on `dependency_labels.csv` features → predicted status/severity/score, calibrated to land within ±10 %.
6. **License** compatibility (GPL-in-proprietary etc.) and **maintenance/staleness** (>2y, bus-factor) engines.
7. **RAG + LLM narratives:** retrieve curated advisory/context, generate a grounded "attack-chain + remediation" explanation per finding (local Ollama; templated fallback).
8. **Agentic remediation planner:** an agent that sequences fixes for max risk-reduction-per-action and drafts a step-by-step playbook (typed, tool-using, guardrailed).
9. **AI copilot:** streaming natural-language Q&A over the analysis ("which apps are exposed to KEV vulns?").
10. **Dashboard:** real-time Next.js UI — portfolio board, app detail, **contagion/blast-radius graph**, remediation queue, copilot, one-click DORA/CRA report.

## 5. Non-goals / OUT of scope (do NOT build)

- ❌ Auth / accounts / RBAC / multi-tenant. One local demo user.
- ❌ Production DB cluster. **SQLite + a local vector store (Chroma/LanceDB)** only.
- ❌ Training large/foundation models or fine-tuning LLMs. The only trained model is a **small gradient-boosted classifier** on the provided labels.
- ❌ Live NVD/GitHub scraping on the critical path. EPSS/KEV/OSV are **offline snapshots** (cached), optional online refresh only.
- ❌ Building an SBOM *generator* from source / compiling code.
- ❌ Cloud-hosted LLM as a hard dependency. **Local-first (Ollama)**; cloud key optional; **templated narratives** must work with zero model.
- ❌ Any LLM/agent output used as a **graded number** without the deterministic backbone (§0).
- ❌ The leaked Okta/DLP/access-anomaly bonus items from another PS. Ignore.
- ❌ K8s / cloud infra / CI pipelines. `docker-compose up` is the ceiling.

## 6. Personas & user stories

- **Priya — Security Analyst (primary):** *"A new CVE dropped — which apps are exposed, how deep, what do I patch first?"* Also asks the **copilot** free-text questions.
- **Marc — GRC/Compliance:** *"Give me a DORA/CRA-mapped, audit-ready report and flag GPL-in-proprietary."*
- **Dev lead:** *"Show the exact transitive path and the minimum version bump that clears it."*

**MVP stories:** (1) analyze → apps ranked by risk; (2) open app → contagion graph, vulnerable transitive paths traced; (3) each finding has an AI narrative (attack chain + fix); (4) remediation queue ordered by risk-reduction; (5) ask the copilot a question and get a grounded, streamed answer; (6) export the DORA/CRA report.

## 7. System architecture

```
┌───────────── Next.js 15 / React 19 dashboard (Tailwind v4 · shadcn/ui) ─────────────┐
│ Portfolio board │ App detail + Contagion graph (Sigma.js/WebGL) │ Remediation │ Report │
│                         AI Copilot (Vercel AI SDK · useChat, streaming) ───────────────┤
└───────────────────────────────────┬──────────────────────────────────────────────────┘
                                     │ REST + SSE stream (§16)
┌────────────────────────────────────▼──────────────── FastAPI + PydanticAI backend ─────┐
│ DETERMINISTIC BACKBONE (graded):                                                        │
│   Ingest→normalize(purl)→EPSS/KEV enrich → NetworkX DAG → CVE match → License → Staleness│
│ AI INTELLIGENCE LAYER (on top):                                                         │
│   Multi-signal risk (CVSS4+EPSS+KEV+VEX) → Embeddings/semantic (sentence-transformers,   │
│   Chroma) → ML risk classifier (gradient boosting) → RAG (advisories) → LLM narrative +   │
│   Agentic remediation planner (PydanticAI + Ollama) → Copilot                            │
│ Persistence: SQLite (runs, findings) + Chroma (vectors)                                  │
└─────────────────────────────────────────────────────────────────────────────────────────┘
        sample_data/ (synthetic now → real later)  ·  offline EPSS/KEV snapshot  ·  Ollama (local)
```

Backend modules: `ingestion/` `graph/` `matching/` `signals/`(epss,kev,vex) `licensing/` `maintenance/` `embeddings/` `ml/` `scoring/` `rag/` `agent/` `copilot/` `reporting/` `api/`. Keep `scoring/` and `ml/` pure/testable.

## 8. Ingestion & normalization

Parse `applications.json`, `sbom_dependencies.csv` (with `parent_id/depth`), `vulnerability_db.json`, `license_rules.json`. Also accept real **CycloneDX** (`bom.json`) and **SPDX**. Normalize every component to a **`purl`**. Enrich each CVE with **EPSS score** and **KEV membership** from `data/epss_snapshot.csv` + `data/kev_snapshot.json` (offline). Phase 0 confirms the real schema first.

## 9. Transitive resolution (the 100 % metric — sacred)

NetworkX directed graph: app roots → direct → transitive, `depth` per node, edges from `parent_id`. Enumerate **all** paths from each app to any vulnerable node; handle cycles (visited-set), diamonds, multi-path dedup, version conflicts. **DoD test:** no labeled transitive vuln is ever missed. (Optional stretch: node2vec/GNN embeddings of the graph as an ML feature — never required for the metric.)

## 10. Multi-signal vulnerability intelligence (deterministic + modern)

1. Match components to CVEs by `purl`/`name`+`version` (semver ranges via `packaging`/`semver`).
2. Compute a **signal bundle** per finding: `cvss` (4.0 base), `epss` (0-1), `kev` (bool), `patch_available`, `vex_status` (affected / not_affected / under_investigation), `reachable` (bool).
3. **VEX/reachability suppression** → mark not-reachable/not-affected findings, the primary false-positive control (target FP < 20 %).
4. **KEV override:** any KEV finding is escalated regardless of CVSS. **EPSS gate:** EPSS ≥ 0.088 raises priority.

## 11. Semantic / embeddings layer

`sentence-transformers` (e.g. `all-MiniLM-L6-v2`, local) → embed component descriptions + advisory text into **Chroma**. Uses: (a) match a component to the closest advisory when exact `purl` match is absent (recall booster toward >85 %), (b) dedupe near-identical findings across apps, (c) similarity search powering the copilot and "related risks." Always a *recall/UX aid* on top of deterministic matching, never the sole matcher.

## 12. ML risk classifier (the ±10 % metric, learned)

Train a **gradient-boosted classifier** (scikit-learn `HistGradientBoosting` or XGBoost) on `dependency_labels.csv`. Features per dependency: max CVSS, EPSS, KEV, patch flag, depth, dependency_type, license category, staleness (days), #paths, #dependent-apps, embedding cluster id. Outputs: predicted `risk_status`, `severity`, and a calibrated `risk_score` (0-100). **Calibrate** (isotonic/Platt) so score error ≤ ±10 % vs labels. **Guardrail:** if the model disagrees with the deterministic backbone on a *known* CVE/license fact, the deterministic fact wins (§0). Train/val split; report metrics; persist `model.pkl`.

## 13. License & maintenance engines (deterministic)

License: resolve each license against `license_rules.json` + app `distribution`; GPL/AGPL-in-proprietary → CRITICAL; unknown → HIGH; LGPL → review; permissive → none. Maintenance: `last_updated` age (>3y=15, 2–3y=10, 1–2y=5) + single-maintainer signal. Targets: license detection > 90 %.

## 14. RAG + LLM narratives + agentic remediation (the AI wow)

- **RAG:** curated offline corpus (advisory text, CWE descriptions, license explainers, DORA/CRA control text) in Chroma. Retrieve top-k for a finding → ground the LLM so it **cites facts, not hallucinations** (RAG poisoning mitigated: corpus is read-only + curated).
- **LLM narrative:** **PydanticAI** agent, **typed structured output** (`Narrative{attack_chain, why_it_matters, fix, confidence}`), model = **Ollama** (`llama3.1`/`mistral`) via OpenAI-compatible API; **templated fallback** with zero model. Type validation rejects malformed output (§0 safety).
- **Agentic remediation planner:** a PydanticAI agent with tools (`get_paths`, `simulate_bump`, `count_cleared`) that sequences fixes by **risk-reduction-per-action** ("bump this shared transitive lib → clears 6 findings across 3 apps → fix first") and emits a typed playbook. Bounded steps; deterministic tools do the math (agent only orchestrates + explains). Optional LangGraph wrapper for plan→reflect→retry.

## 15. Risk score composition

`final_score = clamp( w1·deterministic_backbone_score + w2·ml_score )`, with KEV/critical-license hard-floors (a KEV or GPL-in-proprietary finding cannot score low). Per-app = worst-finding-dominates + breadth penalty; **remediation priority = app_risk × business_criticality**. Weights calibrated in §17.

## 16. API contract (freeze; frontend depends on it)

```
POST /api/analyze                    → {run_id}                      (source: sample|upload)
GET  /api/runs/{id}/apps             → [{app_id,name,criticality,risk,priority,counts}]
GET  /api/apps/{id}/graph            → {nodes[{id,name,version,depth,severity,kev,epss}],edges}
GET  /api/apps/{id}/findings         → [{dep,purl,type,severity,cvss,epss,kev,vex,paths,license,fix,narrative,confidence}]
GET  /api/remediation                → ordered [{action,clears[],apps[],delta_risk}]
POST /api/copilot   (SSE stream)     → grounded streamed answer (Vercel AI SDK protocol)
GET  /api/report?format=pdf|html     → DORA/CRA report
GET  /api/predictions.csv            → dep_id,is_risky,predicted_status,predicted_severity,risk_score (for self_evaluation.py)
GET  /api/health                     → {status:"ok", model:"ollama|templated"}
```

## 17. Calibration & self-eval

Engine writes `outputs/predictions.csv`; run `python scripts/self_evaluation.py sample_data outputs/predictions.csv`. Tune deterministic weights + ML calibration until all §3 targets pass. Real-data arrival: run `scripts/generate_sample_data.py` logic in reverse — inspect columns, adapt parsers, re-fit the classifier, document in `DATA_NOTES.md`. **Never** train or score against the label file on the live path (eval only).

## 18. 24-hour phased plan (strict order — checkpoint each)

- **P0 (0:00–1:30) Recon & scaffold.** Inspect `sample_data/`; scaffold `backend/` (FastAPI `/api/health`) + `frontend/` (Next 15 shell). DoD: health badge green + `DATA_NOTES.md`.
- **P1 (1:30–4:00) Ingest + graph.** Parsers, `purl`, EPSS/KEV enrich, NetworkX DAG. DoD: `/graph` returns real nodes; one transitive path printed.
- **P2 (4:00–7:30) Deterministic matching + transitive.** §9+§10. DoD: transitive 100 %, detection > 85 % printed.
- **P3 (7:30–10:00) License + maintenance + multi-signal score.** §13+§10 signals + §15 backbone. DoD: backbone scores all apps; `predictions.csv` written.
- **P4 (10:00–12:30) ML classifier + calibration.** §12 + `self_evaluation.py`. DoD: **all five §3 metrics pass** (this is the milestone).
- **P5 (12:30–16:30) Dashboard MVP.** Portfolio board → app detail + graph → findings → remediation. DoD: 5 stories click through.
- **P6 (16:30–20:30) AI layer.** Embeddings/RAG → LLM narratives (templated fallback) → agentic remediation → **copilot** → contagion hero → DORA report. In this order; stop at 20:30.
- **P7 (20:30–24:00) Polish + demo.** Seed clean run, README + architecture + data dictionary, rehearse §22, record backup video.

**Golden rule:** the **P4 metric-pass** and a **P5 MVP** are the floor. If behind, cut P6 AI features from the top — never the metrics.

## 19. Repository structure

```
ariadne/
├─ docker-compose.yml · README.md · DATA_NOTES.md
├─ backend/
│  ├─ pyproject.toml
│  ├─ app/ main.py · ingestion/ graph/ matching/ signals/ licensing/ maintenance/
│  │       embeddings/ ml/ scoring/ rag/ agent/ copilot/ reporting/ api/ models.py
│  ├─ data/ epss_snapshot.csv · kev_snapshot.json · rag_corpus/
│  └─ tests/ (transitive=100%, detection, license, fp, calibration)
├─ frontend/ (Next 15, App Router, TS)
│  ├─ app/ (/ , /apps/[id], /remediation, /report, /copilot)
│  ├─ components/ (ContagionGraph, RiskTable, FindingCard, Copilot, RiskGauge, …)
│  └─ lib/ api.ts · ai.ts (Vercel AI SDK)
├─ scripts/ generate_sample_data.py · self_evaluation.py
└─ sample_data/
```

## 20. Tech stack (pin these)

**Backend:** Python 3.11+, FastAPI, pydantic, **PydanticAI** (typed agents/narratives), NetworkX, `packaging`/`semver`, scikit-learn (HistGradientBoosting) or XGBoost, **sentence-transformers**, **Chroma** (or LanceDB), **Ollama** client (OpenAI-compatible), SQLite. **Frontend:** **Next.js 15 + React 19**, **Tailwind v4**, **shadcn/ui** (Radix), **Vercel AI SDK** (`useChat`/streaming copilot), **Sigma.js + graphology** (WebGL portfolio graph) + **react-force-graph** (Contagion hero), Recharts/Tremor (stats), **Framer Motion** (motion), TanStack Query + Table. See `DESIGN_DOC_Dashboard.md`.

## 21. Standout features (creativity — after P4)

Real CycloneDX ingestion + `purl`; **multi-signal EPSS/KEV/VEX** panel; **AI copilot** (the headline); **RAG-grounded narratives**; **agentic remediation playbook**; **Contagion blast-radius** graph; DORA/CRA one-click report; optional GNN graph-embedding feature.

## 22. Demo script (3 min)

Hook (Log4Shell + DORA) → Analyze (apps rank) → App detail (trace 3-hop transitive to log4j) → **multi-signal** (KEV + EPSS make it critical, VEX would clear a false positive) → **Contagion** (one CVE lights 3 apps) → **Copilot** ("what should I patch first?" streams a grounded answer) → remediation ("one bump clears 6") → DORA report. Close: "deterministic core, provably 100% transitive + <20% FP, with an AI layer on top — local, no API key."

## 23. Acceptance criteria

All five §3 metrics pass on labels · transitive 100 % proven by test · 6 user stories demoable, cold-start < 30s · ML classifier calibrated (±10 %) · AI narrative + copilot work with **zero API key** (templated/Ollama) and degrade gracefully · agentic remediation produces a correct ordered playbook · DORA/CRA report exports · README + architecture doc + backup video.

## 24. Risk log

| Risk | Mitigation |
|---|---|
| AI layer flaky/slow in demo | Deterministic backbone + templated narratives always work; Ollama warmed pre-demo; copilot has a canned fallback answer |
| ML misses ±10 % | Backbone score is the floor; classifier is a calibrated *adjustment*, not sole source |
| Real schema ≠ fixture | P0 recon + adapt parser; synthetic fixture keeps you unblocked |
| RAG hallucination/poisoning | Curated read-only corpus, typed outputs, cite-or-abstain, confidence field |
| Over-building AI, missing MVP | P4/P5 are the floor; P6 is cut from the top |

## Appendix A — Claude Code toolkit
Skills: `engineering:system-design`+`architecture` (P0/1), `engineering:testing-strategy` (P2–4), `engineering:code-review`+`/security-review` (P7), `engineering:debug`, `design:design-system`+`ux-copy`+`accessibility-review` (P5), `pdf`/`docx` (report), `canvas-design` (slide), `engineering:documentation` (P7). MCP: **21st.dev Magic** `/ui` (components), **GitHub** (pull a real bom.json). Local model: **Ollama** (`llama3.1`), no key. See `MASTERPLAN.md`.

## Appendix B — Standards cheat-sheet
**CycloneDX** (ECMA-424, VEX-native, `purl`) · **SPDX** (ISO 5962) · **`purl`** (maps to OSV/NVD/GHSA) · **EPSS** (exploit probability, act ≥0.088) · **CISA KEV** (active exploitation, overrides CVSS) · **VEX** (Not Affected via reachability → kills FPs) · **CVSS 4.0** (Exploit Maturity threat metric) · **OpenSSF Scorecard** (maintenance) · map findings → OWASP A06:2021, EO 14028, **DORA**, **EU CRA**, NIST CM-8/SC-2.

*End of PRD v2.0 (Option A) — deterministic backbone guarantees the metrics; the AI layer wins the room. Build in phase order; ask before deviating.*
