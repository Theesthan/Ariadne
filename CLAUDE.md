# CLAUDE.md — Ariadne (AI-Powered SBOM Intelligence · Option A)

> **Ariadne** — *follow the thread from a buried CVE to every exposed application.*
> AI-Powered Software Supply-Chain Intelligence Platform for the **Société Générale × PSG** hackathon (PS 02, **Option A**).
> This is your always-on memory. Read it, then `docs/PRD_SBOM_Risk_Scorer.md` (v2.0) before doing anything.
> **New session? Run `/kickoff`, or follow `docs/MASTERPLAN.md`** — preflight, per-phase prompts, 24-hour schedule.

---

## 0. Prime directives (do not violate)

1. **The PRD is law.** `docs/PRD_SBOM_Risk_Scorer.md` v2.0 is the single source of truth. Build **only** what it scopes, in the **phase order** of §18.
2. **Deterministic backbone under the AI (the golden rule of §0).** A deterministic core (`purl`/version CVE matching, NetworkX transitive traversal, license matrix, staleness) produces every graded number and must hit all five §3 metrics on its own. ML / embeddings / RAG / LLM / agent add intelligence **on top** — they never become the sole source of a judged metric. If a model disagrees with a known CVE/license fact, the fact wins.
3. **Local-first AI, zero-key demo.** LLM = **Ollama** (local, OpenAI-compatible). Narratives have a **templated fallback** that needs no model. Never make a cloud key a hard dependency. No LLM/agent call on the critical scoring path.
4. **Modern multi-signal is the method.** Risk = CVSS 4.0 + **EPSS** + **CISA KEV** + **VEX/reachability** (offline snapshots), not CVSS-only. This is what makes it bank/DORA-grade and drives FP < 20 %.
5. **Respect the Non-Goals (PRD §5).** No auth, no DB cluster, no SBOM generator, no foundation-model training (only a small gradient-boosted classifier), no cloud infra, ignore the leaked Okta/DLP items.
6. **Don't chase numbers by redesigning.** Calibrate weights + ML calibration (§17). Ask before structural changes.
7. **Phase discipline.** After each phase: run its Definition of Done, update `.claude/state/phase`, commit, stop for review.
8. **Real data:** `sample_data/` is a **synthetic fixture** (see `docs/DATA_NOTES.md`). When the real files arrive, **adapt the parser + re-fit the classifier** — never fabricate. **Never read the label file on the live scoring path** (offline training + eval only).
9. **The graded metrics are green (6/6).** Nothing you add may un-green them. A VEX doc, an ML model, or an LLM must never flip a graded bit — they may only re-rank, explain, or de-prioritise. Run `python scripts/self_evaluation.py sample_data outputs/predictions.csv` (exits non-zero on failure) plus `pytest` in `backend/` after any engine change.

## 1. What this folder is

Project root (`ariadne`). Layout:

```
.
├─ CLAUDE.md · README.md · docker-compose.yml
├─ .mcp.json                 ← 21st.dev Magic MCP (/ui)
├─ .claude/ settings · hooks · commands (/phase /verify-metrics /design-pass /kickoff) · agents · state · setup-tools.sh
├─ docs/ PRD_SBOM_Risk_Scorer.md · DESIGN_DOC_Dashboard.md · DESIGN_UNIQUENESS_AND_MOTION.md · MASTERPLAN.md · DATA_NOTES.md
├─ scripts/ generate_sample_data.py · self_evaluation.py
├─ sample_data/              ← SYNTHETIC fixture (swap for real later)
├─ backend/  app/{ingestion,graph,matching,signals,licensing,maintenance,embeddings,ml,scoring,rag,agent,copilot,reporting,api} · data/{epss,kev,rag_corpus} · tests/
└─ frontend/ (Next 15 · app/ · components/ · lib/api.ts · lib/ai.ts)
```

## 2. Build workflow (summary — full detail in PRD §18, prompts in MASTERPLAN)

| Phase | Focus | Definition of Done |
|---|---|---|
| 0 | Recon & scaffold | Inspect `sample_data/`, FastAPI `/api/health` + Next 15 shell green; `DATA_NOTES.md` |
| 1 | Ingest + graph | `purl` normalize, EPSS/KEV enrich, NetworkX DAG; one transitive path printed |
| 2 | Deterministic match + transitive | Transitive 100 %; detection > 85 % |
| 3 | License + maintenance + multi-signal | Backbone scores all apps; `predictions.csv` |
| 4 | **ML classifier + calibration** | **All five §3 metrics pass** (the milestone) |
| 5 | Dashboard MVP | 5 stories demoable |
| 6 | AI layer | embeddings/RAG → narratives → agentic remediation → **copilot** → Contagion → DORA report |
| 7 | Polish + demo | Cold start < 30s; README + backup video |

`/phase` shows where you are. `/verify-metrics` runs `self_evaluation.py` (delegates to `metric-verifier`). Deterministic backbone first — P4 metric-pass and P5 MVP are the floor; cut P6 AI features from the top if behind.

## 3. Skills to use (verified present in this environment)

The `engineering:*` / `design:*` / `pdf` / `canvas-design` skills named in earlier drafts **do not exist here** (`/plugin install engineering` → *not found in any marketplace*). Use these instead:

- `superpowers:brainstorming` — before any new feature; `superpowers:systematic-debugging` — graph/version/calibration bugs.
- `tdd-workflow` + `python-testing` — P2–4 metric test suite (transitive=100 %, detection, FP).
- `/code-review` + `/security-review` — P7 sweep (incl. prompt-injection review of the AI layer).
- `frontend-design:frontend-design` + `dataviz` — P5 dashboard; `gsap-skills:*` — the motion + Contagion hero.
- `frontend-slides` — P7 pitch deck. `engineering:documentation` does not exist — write docs directly.

## 4. MCPs / models to use
- **The AI layer runs on the local Claude Code CLI** (`backend/app/agent.py`) — the user's own subscription, **no API key**. It drives `backend/mcp_server.py`, which exposes 7 read-only tools over the engine's snapshot. Provider order is `claude → ollama → templated`, and every step degrades cleanly.
- **Cost discipline is part of the design.** A CLI call costs ~22k tokens *before* your prompt, so: empty cwd (no project context), `--system-prompt` (replaces the CLI default), `--tools ""` (drops every built-in, and stops the model burning turns on ToolSearch), haiku, and a disk cache keyed by a **content-hashed `run_id`** so it survives restarts. Run `scripts/prewarm_agent.py` before any demo.
- **The agent may never author a number.** Its only window onto the data is the MCP tool surface, which returns the deterministic engine's own rows.
- **21st.dev Magic (`/ui`)** — optional; everything shipped is hand-built. **GitHub** — authorized, for pulling a real `bom.json` live.
- **Ollama** — optional local fallback; not installed on this machine.

## 6. UI & motion identity (see the two design docs)
`DESIGN_DOC_Dashboard.md` (structure) + `DESIGN_UNIQUENESS_AND_MOTION.md` (identity — **overrides on look/feel**):
- **"Colour = risk. Nothing else."** Near-black desaturated UI; saturation reserved for severity; crimson-on-black nods to SG.
- **Monospace numerics** (scores, versions, CVSS, EPSS, `purl`).
- **Signature hero = the "Contagion" blast-radius graph** — detonate `log4j-core@2.14.1`, risk propagates along the real transitive edges out to **3 apps at depth 3**.
- Motion budget: one cinematic moment (Contagion); everything else ≤ 250 ms; honour `prefers-reduced-motion`.

## 7. Repo conventions (stack is LOCKED — do not add a second library for a job that is done)
- **Backend:** Python 3.12, FastAPI, pydantic v2, NetworkX, `packaging`. `scoring.py` stays pure (no I/O, no model, no LLM). Mandatory tests: transitive = 100 %, hostile-VEX cannot flip a graded bit.
- **Frontend:** Next.js 16 + React 19 + Tailwind v4 (installed). Graphs + Contagion = **hand-rolled SVG**; motion = **GSAP** (3.13, all plugins free). **Do NOT install** sigma, graphology, cytoscape, react-force-graph, framer-motion, TanStack Query or the shadcn CLI — every one of them is already covered.
- **Later (P6):** TF-IDF + cosine for the semantic layer (**not** sentence-transformers/Chroma — a 2 GB torch tree for a 700-row corpus breaks cold-start < 30 s).
- Commit after every phase.

## 8. Tooling setup
**Wired:** `.mcp.json` (Magic), `.claude/settings.json`, commands, `metric-verifier`, phase state, synthetic `sample_data/` + `scripts/`, `backend/.venv` (uv), `frontend/node_modules`.
**Optional:** `export TWENTY_FIRST_API_KEY` (Magic `/ui`); install **Ollama** + `ollama pull llama3.1` for live narratives. Everything works without both.

## 9. Definition of done (whole project)
All five PRD §3 metrics pass · transitive 100 % proven by a test · dashboard delivers 6 stories, cold-start < 30s · ML classifier calibrated (±10 %) · AI narrative + copilot work **zero-key** (Ollama/templated) and degrade gracefully · agentic remediation playbook correct · one-click DORA/CRA report · README + architecture doc + backup video.

**Golden rule:** if behind, cut AI features (P6) — never the §3 metrics (P4) or the MVP (P5). The deterministic backbone is sacred.
