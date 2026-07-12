# Demo — 3 minutes

**Before you start:**

```bash
python scripts/prewarm_agent.py     # MANDATORY — caches every demo answer (~$0.30, ~4 min)
```

Then both servers up, browser on `http://localhost:3000`, `sample_data/examples/bom.json` on the desktop
for the upload beat. Without the prewarm the agent takes 15-60s per question on stage; with it, ~200 ms.
Off-script questions from judges still run live (and that is worth showing — see 2:10).

---

### 0:00 — The hook (open on the landing page at `/`)

Let the hero play once in silence — the CVE ignites at a buried node and three crimson threads
draw out to the exposed applications. That animation *is* the pitch. Then, over it:

> "In December 2021, Log4Shell hit. The hard part wasn't patching log4j — it was that no bank could
> answer *which* of its applications actually contained it, because it was never in anyone's lockfile.
> It arrived three levels down, inside something else.
> DORA has been in force since January 2025, and the EU Cyber Resilience Act starts demanding
> 24-hour reporting of exploited vulnerabilities from September 2026. This question is now regulated."

Hit **Open the console** → the dashboard. 500 components, 10 applications, deepest vulnerable path
**3 hops**. Point at the KPI row: 3 KEV, 119 above the EPSS act-now threshold, 50 transitive.

### 0:30 — Depth (click `payments-api`)

Risk gauge settles. Depth rings show where the vulnerabilities live. Scroll to the graph:

> "Only the chains that reach a finding are drawn. And there it is — `log4j-core@2.14.1`, three hops
> down, arriving through a dependency of a dependency. Nobody chose it."

Open the top finding. **Path breadcrumb** `app-01 → lib-npm-12 → lib-maven-32 → lib-pypi-1 → log4j-core`.
Hit **why it matters** — the grounded narrative: attack chain, why, fix.

### 1:00 — The multi-signal argument (stay on that card)

> "Most scanners stop at CVSS. CVSS says 10.0 — but so do a hundred CVEs nobody is exploiting.
> What makes this *act-now* is the other two signals: EPSS puts the 30-day exploit probability at 85 %,
> and it's on the CISA KEV list — confirmed exploitation in the wild, which overrides any CVSS debate
> and starts the CRA's 24-hour clock. That's the difference between a report and a decision."

Mention VEX in one line: *"and the same machinery runs in reverse — a vendor VEX marking a component
not-affected de-prioritises it, which is how you get false positives under 20 %."*

### 1:30 — **Contagion** (the hero — hold here)

Navigate to **Contagion** — the whole estate is on the board, `log4j-core` pre-selected and detonated. Hit **Detonate again** for the live wave.

Epicentre ignites, shockwave, risk draws itself out along the real transitive edges, each app flares.

> "One library. **Three applications. Three hops deep.** That is the answer Log4Shell demanded and
> nobody could give — and every edge on that screen is a real path out of the dependency graph, not a
> drawing."

### 2:00 — Fix it, then prove it

**Remediation:** top of the queue —

> "One version bump of log4j-core clears three findings across three applications. That's the ranking:
> risk removed per action, not a wall of tickets."

### 2:10 — The dock (the agent)

Ask the pre-cached *"We are shipping payments-api to a client next week. What blocks us legally?"* —
it lands instantly, naming the AGPL and GPL components and the KEV item on the CRA 24-hour list.

Then — **and do this, it is the strongest 20 seconds in the demo** — let a judge ask their own question.
Watch the tool calls appear on screen: `→ query_findings (app_id=app-01, status=license_conflict)`.

> "It isn't guessing from a prompt. It's *calling the engine* — those are the tools, and that's the query
> it chose. Every number it just said was computed by the deterministic scanner; the model's only job is
> to decide what to ask and how to say it. It cannot invent a CVE, because it has no way to author one.
> And this runs on a local Claude subscription with no API key — unplug the model entirely and it falls
> back to deterministic retrieval and still answers correctly."

### 2:30 — It's not a fixture (the credibility beat)

Back to the portfolio → **Upload SBOM** → `bom.json` (a real CycloneDX file).

> "Real CycloneDX, straight from a build. Same engine, same graph, same score — and it finds log4j at
> depth two, buried under `spring-web → spring-boot-starter-logging`, KEV-flagged. Plus an AGPL
> component sitting in proprietary code."

**Report:** one click → DORA and CRA control mapping, the Article 14 24-hour reportable list. Print = PDF.

### 2:50 — The close

> "A deterministic core — provably 100 % transitive resolution, zero false positives, every number
> tested — with an AI layer on top that explains, prioritises and converses. Runs locally. No API key,
> no cloud, no vendor. Which is exactly what a bank's security team is allowed to run."

---

## If something breaks

| Breaks | Do |
|---|---|
| Ollama slow/dead | Nothing. Narratives and the copilot fall back to templated, which is the default anyway. Say the line. |
| Contagion won't fire | Reload the page; it re-arms. Reduced-motion users get the end state instantly by design. |
| Backend down | `uvicorn app.main:app --port 8000 --app-dir backend`. Cold analyse is 0.3 s. |
| Judge asks "did you tune to the labels?" | Show `backend/tests/` and `scripts/self_evaluation.py`. The engine never reads the label file — `docs/DATA_NOTES.md` documents exactly what separates the classes and why the backbone reproduces it. |
| Judge asks "so what does the ML do?" | `GET /api/ml/insight`. It is blinded to the CVE columns on purpose, so it cannot relearn the lookup table — it flags components with *no CVE on file* that look structurally risky. AUC 0.765 on held-out data. |
