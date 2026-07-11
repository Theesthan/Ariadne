# Ariadne — Masterplan: building the AI-powered platform in Claude Code (Option A)

From this folder to a metric-passing, AI-powered, demo-ready platform in 24 hours. Copy-paste the prompts as you reach each step. **Golden rule:** the deterministic backbone (P0–P4) is the floor and guarantees the graded metrics; the AI layer (P6) is where you win the room but is cut from the top if you're behind.

---

## 0. Preflight — 20 minutes (once)

1. **Open the project:** `cd` into this folder, run `claude`. CLAUDE.md auto-loads; the SessionStart hook prints the rules + current phase. Don't run `/init`.
2. **Wire tools** (`.claude/setup-tools.sh`):
   - `export TWENTY_FIRST_API_KEY=…` (free, enables Magic `/ui`).
   - **Install Ollama** and `ollama pull llama3.1` (local LLM for narratives + copilot; no API key).
   - Authorize the **GitHub** MCP; `/plugin install engineering design pdf-viewer`.
   - Verify: `claude mcp list` shows `magic`; `ollama list` shows a model.
3. **Data's already there:** `sample_data/` is the synthetic fixture (`docs/DATA_NOTES.md`). Swap in the real files inside the exam later. Drop an offline **EPSS/KEV snapshot** into `backend/data/` when scaffolded.
4. `git init && git add -A && git commit -m "chore: docs + claude config + synthetic sample_data"`.

## 1. THE MASTER START PROMPT (paste this first — or type `/kickoff`)

```
You are building Ariadne — an AI-powered software supply-chain intelligence platform
(PS-02, Option A). Read CLAUDE.md and docs/PRD_SBOM_Risk_Scorer.md (v2.0) in full,
then docs/DATA_NOTES.md. Do NOT write any code yet.

Absorb the ONE architectural rule: a deterministic backbone (purl/version CVE matching,
NetworkX transitive traversal, license matrix, staleness) produces every graded number
and must hit all five success metrics on its own; the AI layer (multi-signal EPSS/KEV/VEX,
ML classifier, embeddings, RAG, LLM narratives, agentic remediation, copilot) sits ON TOP
and never becomes the sole source of a judged metric. Local-first: Ollama + a templated
fallback, zero API key.

Then give me, without coding:
(1) a one-paragraph restatement of the goal + the five success metrics (PRD §3),
(2) your Phase 0 plan with the exact files you'll create for backend/ and frontend/,
(3) anything in ./sample_data whose real schema you'd confirm first.
Use the engineering:system-design skill to sanity-check the backbone↔AI module seam.
Wait for my "go", then build phase by phase per docs/MASTERPLAN.md, committing at each
green Definition-of-Done. Never let an LLM/agent emit a graded number.
```

Approve the plan, then let it build. This front-loads the spec, the safety rule, and the phase discipline.

## 2. Operating rhythm

- **One phase at a time**, in **Plan mode** (`Shift+Tab` → plan): it proposes → you approve → it executes. Keep Plan mode ON for P2–P4 (the graded logic) and P6 (the AI layer).
- **Checkpoint every phase:** `/verify-metrics` or `/phase`, review `git diff`, commit. Never start P(n+1) until P(n)'s DoD is green.
- **Re-anchor if it drifts:** *"Stop — re-read CLAUDE.md §0. Deterministic backbone owns the metric; AI is on top. We're on Phase X; do only its DoD."*
- Specialists: `metric-verifier` subagent after any scoring/ML change; `/design-pass <screen>` for UI; `engineering:debug` for graph/version/calibration bugs.

## 3. Phase-by-phase prompts (paste each when the previous DoD is green)

**P0 — recon & scaffold**
```
Execute Phase 0 (PRD §18). Inspect ./sample_data and confirm the schema in DATA_NOTES.md
(esp. parent_id/depth edges + epss/kev fields). Scaffold backend/ (FastAPI, /api/health,
the module folders from PRD §19) and frontend/ (Next.js 15 + React 19 + Tailwind v4 +
shadcn/ui, a health badge calling /api/health). Add backend/data/ for EPSS/KEV snapshots.
Give me the dev commands. DoD: health badge green + DATA_NOTES confirmed. Commit "phase 0".
```

**P1 — ingest + graph**
```
Execute Phase 1. Parse all sample_data into pydantic models, normalize every component to
purl, enrich CVEs with EPSS + KEV from backend/data snapshots. Build the NetworkX DAG
(apps→direct→transitive) with depth from parent_id. Expose /api/apps/{id}/graph. Test that
prints one full transitive path. DoD + commit "phase 1: ingest + graph".
```

**P2 — deterministic matching + transitive (test first)**
```
Execute Phase 2. TDD: write the test asserting EVERY labeled transitive vuln is found (100%).
Implement purl/version CVE matching (packaging/semver, no hand-rolling) + traversal of all
paths to vulnerable nodes (cycles, diamonds, multi-path dedup). Print detection rate. DoD:
transitive 100% + detection >85%. Commit "phase 2".
```

**P3 — license + maintenance + multi-signal score**
```
Execute Phase 3. Implement the license matrix (§13), staleness (§13), and the multi-signal
bundle per finding (CVSS4 + EPSS + KEV override + VEX/reachability suppression, §10) feeding
the deterministic backbone score (§15). Write outputs/predictions.csv. DoD: backbone scores
all 10 apps. Commit "phase 3".
```

**P4 — ML classifier + calibration (THE milestone)**
```
Execute Phase 4. Engineer features (PRD §12), train a gradient-boosted classifier on
dependency_labels.csv (train/val split), calibrate the risk_score (isotonic) to ±10%. The
deterministic backbone remains the floor; the model is a calibrated adjustment and must not
override a known CVE/license fact. Run scripts/self_evaluation.py and use the metric-verifier
subagent. DoD: ALL FIVE §3 metrics pass. Commit "phase 4: metrics green".
```

**P5 — dashboard MVP**
```
Execute Phase 5 per docs/DESIGN_DOC_Dashboard.md. Build lib/api.ts (typed, matches PRD §16),
then the portfolio board (KPIs + ranking table), app detail (findings + dependency graph),
and remediation queue, wired to the live backend. Enforce "colour = risk" + monospace
numerics. DoD: 5 user stories click through. Commit "phase 5".
```

**P6 — AI layer (only after P4 metrics are green; in this order)**
```
Execute Phase 6 in order, checking time after each: (1) embeddings + Chroma + RAG corpus,
(2) RAG-grounded LLM narratives via PydanticAI + Ollama with a TEMPLATED fallback (typed
output, cite-or-abstain), (3) the agentic remediation planner (typed tools do the math,
agent sequences fixes by risk-reduction), (4) the streaming AI copilot (Vercel AI SDK
useChat + SSE), (5) the Contagion blast-radius graph (DESIGN_UNIQUENESS_AND_MOTION.md §6),
(6) the DORA/CRA report export (pdf skill). Commit after each. STOP adding features at P7.
```

**P7 — polish + demo**
```
Execute Phase 7. Warm Ollama, seed one clean run. Run engineering:code-review and
/security-review (include prompt-injection/RAG review). Write README + architecture doc +
data dictionary. Rehearse the PRD §22 demo, record a backup capture, make 3 slides with
canvas-design. Commit "phase 7".
```

## 4. The 24-hour clock

| Time | Phase | Outcome |
|---|---|---|
| 0:00–0:20 | Preflight | tools + Ollama, git init |
| 0:20–1:30 | 0 | scaffold |
| 1:30–4:00 | 1 | graph + EPSS/KEV enrich |
| 4:00–7:30 | 2 | **transitive 100%, detection >85%** |
| 7:30–10:00 | 3 | multi-signal backbone score |
| 10:00–12:30 | 4 | **all metrics green** ← milestone |
| 12:30–16:30 | 5 | dashboard MVP (the floor) |
| 16:30–20:30 | 6 | AI: RAG + narratives + agent + **copilot** + Contagion |
| 20:30–24:00 | 7 | demo rehearsed, backup recorded |

Protect **hour-12.5 (metrics green)** and **hour-16.5 (MVP demoable)** — you have a winning submission even if some P6 AI gets cut.

## 5. Team of 2 — split at the API contract (PRD §16)
- **Person A — engine + AI:** P0–P4 (ingest, graph, matching, multi-signal, ML) then P6 backend (RAG, narratives, agent, copilot). Owns the metrics.
- **Person B — experience:** scaffolds `frontend/` in P0, builds against mocked §16 responses, then live; owns P5 dashboard, the Contagion hero, the copilot UI, and the demo.

## 6. Guardrails — intervene if Claude Code:
lets an LLM/agent emit a graded number (violates §0); makes a cloud key a hard dependency; trains a big model; builds AI before the P4 metrics pass; skips the transitive test; or gold-plates. Reset line: *"Re-read CLAUDE.md §0 — deterministic backbone owns the metric; we're on Phase X."*

## 7. Fallback (check at hour 18)
Freeze P6, cut AI from the top: drop GNN embeddings → agentic planner → RAG → keep templated narratives (no model) + the Contagion + copilot only if already working. The deterministic backbone + calibrated ML + dashboard + rehearsed demo is a complete, winning submission on its own.

## 8. Demo (last 2 hours)
Rehearse PRD §22 ×3. Beats: Log4Shell+DORA hook → analyze → trace the 3-hop transitive log4j → **multi-signal** (KEV+EPSS = critical; VEX clears a false positive) → **Contagion** (one CVE lights 3 apps) → **copilot** ("what do I patch first?" streams grounded) → remediation ("one bump clears 6") → DORA report. Close: *"deterministic core — provably 100% transitive, <20% FP — with a local AI layer on top. No API key."*

---

**TL;DR:** preflight+Ollama (20 min) → paste the master start prompt (§1) → approve → run P0–P7 one at a time, committing at each green DoD → protect hour-12.5 (metrics) and hour-16.5 (MVP) → spend the rest on the AI copilot + Contagion + a tight demo.
