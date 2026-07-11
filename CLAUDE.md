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
8. **Real data:** `sample_data/` is a **synthetic fixture** (see `docs/DATA_NOTES.md`). When the real files arrive, **adapt the parser + re-fit the classifier** — never fabricate. Never train/score on the label file (eval only).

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

## 3. Skills to use (installed in this environment)

- `engineering:system-design` + `engineering:architecture` — P0/1 module boundaries, ADRs (deterministic backbone vs AI layer seam).
- `engineering:testing-strategy` — P2–4 test suite (transitive=100 %, detection, FP, calibration).
- `engineering:code-review` + `/security-review` — P7 sweep (plus prompt-injection/RAG-poisoning review of the AI layer).
- `engineering:debug` — graph traversal / version ranges / model calibration issues.
- `design:design-system` + `design:ux-copy` + `design:accessibility-review` — P5 dashboard + copilot UX.
- `pdf` / `docx` — P6 DORA/CRA report export.
- `canvas-design` — P7 pitch slide.
- `engineering:documentation` — P7 README, architecture, data dictionary.

## 4. Plugins to use
`engineering` (workhorse), `design` (dashboard), `pdf-viewer` (report preview). Optional `figma`/`miro`. Install missing: `/plugin install engineering design pdf-viewer`.

## 5. MCPs / models to use
- **21st.dev Magic (`/ui`)** — declared in `.mcp.json`; generates bespoke React 19 + Tailwind v4 + shadcn components (risk gauge, finding card, copilot bubble). Needs `TWENTY_FIRST_API_KEY` (free).
- **GitHub** — authorize to pull a real `bom.json`/lockfile for a live demo.
- **Ollama** (local, no key) — `ollama pull llama3.1`; set as the narrative/copilot model. Templated fallback if absent.

## 6. UI & motion identity (see the two design docs)
`DESIGN_DOC_Dashboard.md` (structure, Next 15/Sigma.js/Vercel AI SDK) + `DESIGN_UNIQUENESS_AND_MOTION.md` (identity, overrides look/feel):
- **"Colour = risk. Nothing else."** Near-black desaturated UI; saturation reserved for severity; crimson-on-black nods to SG.
- **Monospace numerics** (scores, versions, CVSS, EPSS, `purl`).
- **Signature hero = the "Contagion" blast-radius graph** — detonate a CVE, risk propagates along transitive edges to every affected app (SVG + Framer Motion / react-force-graph).
- **AI copilot** = streaming (Vercel AI SDK `useChat`), grounded answers with citations.
- Motion budget: one cinematic moment (Contagion); everything else ≤ 250ms; honor `prefers-reduced-motion`. Use `/design-pass <screen>`.

## 7. Repo conventions
- **Backend:** Python 3.11+, FastAPI, **PydanticAI** (typed agents/narratives), NetworkX, `packaging`/`semver`, scikit-learn (HistGradientBoosting), sentence-transformers, Chroma, Ollama client, SQLite. Keep `scoring/` + `ml/` pure. Mandatory test: transitive = 100 %.
- **Frontend:** Next.js 15 (App Router, TS), React 19, Tailwind v4, shadcn/ui, **Vercel AI SDK**, Sigma.js/graphology + react-force-graph, Recharts/Tremor, Framer Motion, TanStack Query/Table. Typed `lib/api.ts` matching PRD §16.
- Commit after every phase.

## 8. Tooling setup (what's done vs. what you do)
**Wired:** `.mcp.json` (Magic), `.claude/settings.json` (perms + hooks), commands, `metric-verifier`, phase state, synthetic `sample_data/` + `scripts/`.
**You/Claude Code do (see `.claude/setup-tools.sh`):** `export TWENTY_FIRST_API_KEY`; install **Ollama** + `ollama pull llama3.1`; authorize GitHub MCP; `/plugin install engineering design pdf-viewer`; backend `pip` + frontend `npm` deps; drop an offline EPSS/KEV snapshot in `backend/data/`.

## 9. Definition of done (whole project)
All five PRD §3 metrics pass · transitive 100 % proven by a test · dashboard delivers 6 stories, cold-start < 30s · ML classifier calibrated (±10 %) · AI narrative + copilot work **zero-key** (Ollama/templated) and degrade gracefully · agentic remediation playbook correct · one-click DORA/CRA report · README + architecture doc + backup video.

**Golden rule:** if behind, cut AI features (P6) — never the §3 metrics (P4) or the MVP (P5). The deterministic backbone is sacred.
