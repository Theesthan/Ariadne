# Ariadne

**Evidence-grounded software supply-chain security intelligence.**
Follow the thread from a buried CVE to every exposed application, with the evidence attached.

> 564 backend tests · 6/6 evaluation gates · 10/10 reachability fixtures · conservative VEX policy with
> 20 named suppression invariants · zero API keys · zero running cost

---

## The problem

An application does not import a vulnerability. It imports a library, which imports a library,
which imports the one with the CVE. Scanners report that third-level package in every application
that transitively contains it, which is true and useless: a queue of hundreds of findings with no
basis for ordering gets ignored, and the one finding that mattered gets ignored with it.

Four different facts get conflated:

| Fact | What it actually means |
|---|---|
| The package is present | The SBOM lists a version inside an affected range |
| A static path exists | Application code can reach the affected symbol, on paper |
| The path runs | Instrumentation observed the call |
| It is exploitable here | Someone demonstrated it in this configuration |

None implies the next. Most tooling reports the first and lets you assume the fourth.

Ariadne separates them, says which one it actually has, and refuses to suppress a finding without
evidence that earns the suppression.

---

## What makes it different

**1. Code-level reachability, with file and line.**
A Python call graph built from the standard library `ast` module resolves imports, aliases, lexical
scope, relative imports and recursion from an entrypoint to a versioned vulnerable symbol. Four
states, and the distinction between them is the product:

| State | Meaning |
|---|---|
| `REACHABLE` | A resolved static path exists. Positive evidence, **not** proof of exploitability |
| `POTENTIALLY_REACHABLE` | A candidate chain with an ambiguous or unresolved hop. Stays in triage |
| `NOT_OBSERVED` | No path resolved inside the declared scope. **Suppresses nothing** |
| `UNKNOWN` | Missing source, mapping or version, or a budget was exceeded. Shown, with the reason |

**2. Suppression has to be earned.**
A VEX document saying `not_affected` is an assertion, not a fact. Every statement is validated for
issuer trust, product identity, version scope, expiry and staleness. An untrusted negative cannot
suppress. A positive static path overrides automatic suppression. A KEV-listed CVE is never
silently cleared. Contradictions record a conflict and stay visible. 20 invariants, each with a
named test, and a release gate that runs 12 hostile VEX documents against every reachability state.

**3. The deterministic backbone owns every graded number.**
Scoring is pure: no I/O, no model, no network. Retrieval, the triage model and the agent sit
strictly downstream and may re-rank or explain, never author a number. The proof is that the whole
AI layer can be switched off and the graded output is byte-identical, which is asserted by test.

---

## Run it

```bash
# engine
cd backend
pip install -e ".[ml,dev]"
python -m uvicorn app.main:app --port 8000

# console (new terminal)
cd frontend
npm install && npm run dev            # http://localhost:3000
```

The console proxies `/api/*` to the engine, so you only open the console.

### Prove the numbers yourself

```bash
python -m pytest backend/tests -q -c backend/pyproject.toml   # 564 passed, 2 skipped
python scripts/self_evaluation.py sample_data outputs/predictions.csv   # 6/6 PASS, exit 0
python scripts/evaluate_reachability.py                        # 10/10, precision and recall 1.00
python scripts/evaluate_retrieval.py                           # ablation table, G7 currently FAILS
python scripts/publish_snapshot.py --check                     # published run still reproduces
```

The console has its own checks, run with the dev server up (`npm run dev` in `frontend/`):

```bash
cd frontend
node --test src/lib/applications.test.mjs tests/dashboard-fetch.test.mjs   # sort, filter, one findings read
UI_BASE=http://localhost:3000 node --test tests/ui.test.mjs      # every route's contract
```

The second reads the server-rendered HTML of every route and checks what the design contract
promises: the shell, the KPI links, the KEV banner, URL-driven sort and search, no unicode glyphs
standing in for icons, and no em dashes in copy. Node's own test runner, so no new dependency.

The two skips need symlink privileges that Windows does not grant by default; they run on Linux and
macOS. There is no CI: the GitHub Actions workflows were removed on 7 December 2026, so these
commands are the gates, and they are run by hand before pushing.

---

## What the measurements actually say

Published in full in [`reports/limitations.md`](reports/limitations.md). The short version, including
what missed:

| Gate | Result |
|---|---|
| G1 v1 regression | PASS |
| G2 zero unsafe suppressions | PASS, across 12 hostile documents x 2 targets x 4 states |
| G3 resolver correctness | PASS, 10/10 |
| G4 reachability accuracy | PASS on 10 labelled cases, precision and recall 1.00. 95% CI 0.61 to 1.00 at n=6, so no real-world claim is made |
| G5 provenance | PASS, every positive trace resolves to file and line, reruns are deterministic |
| G6 security | PASS, scope, traversal, hostile VEX, injection and resource limits |
| G7 retrieval | **FAIL. Recall@5 82.1% against an 85% target.** Not retuned. Citation validity 100% |
| G8 triage model | **NOT SUPPORTED.** No independent labels exist, so the extractor ships and no score is served |
| G9 remediation sandbox | **NOT BUILT.** Cut deliberately: an unvalidated sandbox is a false guarantee |

Two of those are failures and one is a cut. They are in the README because a tool whose entire
claim is auditability does not get to publish only its wins.

---

## Security engineering

| Area | What is in the repo |
|---|---|
| Threat model | [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): trust boundaries, assets, attacker capabilities, accepted risks |
| OWASP Top 10 | Mapped control by control in [`docs/PRD_v3.md`](docs/PRD_v3.md) section 7, each with its test |
| Hostile input | SBOM upload caps size, content type, archive magic bytes, nesting depth, component count and every embedded path, before the parser runs |
| Prompt injection | Advisory text, component names, licence strings and VEX justifications are data, never instructions. Injection fixtures prove the agent cannot gain tools, fabricate IDs or move a number |
| Scope control | No route or MCP tool accepts a path, URL or shell argument. The one caller-supplied path (source excerpts) is resolved inside a bound snapshot or rejected |
| Supply chain | `pip-audit`, `npm audit`, `bandit` (`bandit.yaml`), `semgrep` (`.semgrep.yml`) and `trivy`, run by hand. Until 7 December 2026 a CI job also built and analysed a CycloneDX SBOM of Ariadne itself; nothing does now |
| Gates | No CI. `ruff check .`, the backend suite (which includes the security gate) and `scripts/self_evaluation.py`, run locally before pushing |

---

## The AI layer, and switching it off

Three modes, selected by `ARIADNE_AI_MODE`:

| Mode | Behaviour |
|---|---|
| `agent` | The local Claude Code CLI driving Ariadne's 8 read-only MCP tools. No API key: it uses your own subscription |
| `grounded` | Deterministic retrieval over the snapshot. No model, no key, no cost |
| `paused` | The model surface reports that AI is paused, as a designed UI state. Deterministic navigation intents keep working. **Deployed default** |

The agent is a real tool-caller: it decides which of the eight tools to call
(`query_findings`, `contagion`, `trace_ast_reachability`, `compliance_report`, and so on) and answers
only from what they return. It cites evidence IDs and the run ID, and it never computes a number.

Graded output is identical in all three modes, because no mode has the authority to produce one.

---

## Deployment

One Vercel project: the Next.js console plus the FastAPI engine as a Python serverless function at
`api/index.py`. Same ASGI app as local, so there is no second implementation of the contract. Full
instructions in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

The deployed instance is read only over a committed, hash-pinned run snapshot. Upload and
re-analysis return an explicit 503, because accepting arbitrary archives into a public function is
the exact integrity risk the threat model names.

A published run is identified by a SHA-256 over its full input manifest (dataset digests, feed
digests, config, analyzer version, runtime), so two runs with the same ID are the same run by
construction, and published runs are never rewritten.

---

## How the interface was designed

The console and landing page were designed with [Impeccable](https://github.com/pbakaus/impeccable),
an agent skill for design work. In short, it works in four steps:

1. **Context.** `impeccable init` interviews the project and writes [`PRODUCT.md`](PRODUCT.md): who
   the users are, what each page is for, and what the brand commits to.
2. **Direction.** Each surface gets a mode (the console is *operate*: a bank AppSec analyst finishing
   a task; the landing is *persuade*: a judge deciding whether to look closer). Impeccable then
   proposes several visual worlds as sketches. The user picked the category standard, a dark
   security console played straight at the craft level of Wiz, Snyk and Linear. The decision is
   written down as a contract in `.impeccable/surfaces/` (thesis, palette, type, first viewport,
   finish), so later edits are checked against it rather than against taste.
3. **Craft floor.** Before any edit the agent reads a list of bans and minimums: no labels above
   headings, no one-sided accent bars, no unicode characters standing in for icons, no invented
   data, contrast of at least 4.5:1, every state (hover, focus, loading, empty, error) designed.
4. **Review.** The build is screenshotted at the sizes it ships at, run through Impeccable's
   detector, and checked by a separate reviewer agent against the contract. The finished system is
   recorded in `DESIGN.md`.

What came from that here: severity is always a drawn shape and a word (critical diamond, high
triangle, medium square, low ring), never colour alone; every headline figure is a link to the rows
that prove it; sort, filter and search live in the URL; one motion moment, the guided walk through a
component's blast radius. Impeccable's per-edit hook is deliberately not installed, so no edit
waits on a design scan.

---

## Repository map

```
backend/app/
  engine.py scoring.py graph.py matching.py signals.py   deterministic backbone
  ast_graph.py symbol_resolution.py ast_reachability.py  code reachability
  sink_catalog.py evidence.py languages/                 versioned symbol catalog
  policy.py security.py snapshot.py published.py         VEX policy, hardening, provenance
  code_rag.py ml_exploitability.py artifacts.py          advisory layers
  routes_evidence.py main.py                             API surface
backend/mcp_server.py                                    8 read-only agent tools
frontend/src/                                            Next.js 16 console, hand-built SVG, GSAP
sample_data/repos/                                       9 reachability fixture families
scripts/                                                 evaluation, training, publishing
docs/                                                    PRD v3, threat model, ADRs, runbook, deployment
reports/                                                 measured results and limitations
```

## Documents

- [`docs/PRD_v3.md`](docs/PRD_v3.md): the specification, the scope decisions and the reasons for each cut
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`SECURITY.md`](SECURITY.md)
- [`docs/adr/`](docs/adr): why stdlib `ast` instead of tree-sitter, why conservative VEX, why no vector database
- [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) and [`docs/runbook.md`](docs/runbook.md)
- [`reports/limitations.md`](reports/limitations.md): what was measured, and what was missed
- [`docs/MODEL_CARD.md`](docs/MODEL_CARD.md) and [`docs/DATA_CARD.md`](docs/DATA_CARD.md)

---

Ariadne began as a hackathon entry for the Société Générale PS-02 SBOM analyzer problem. v3 is the
rebuild: code-level evidence, a conservative suppression policy, a secure SDLC, and published
numbers including the ones that missed.
