# Ariadne — 5-Minute Live Walkthrough Script

A spoken script for demoing the running app. Stage directions are in **[BRACKETS]**; the words to say are the plain lines. Target ≈ 5:00. Numbers below are your current run — glance and adjust if a re-scan changes them.

**Before you start (30 sec setup, off the clock):**
- App running at `localhost:3000`; backend up; agent pre-warmed (`python scripts/prewarm_agent.py`).
- Browser full-screen. Start on the landing page. Have one clean analysis loaded so the dashboard is populated.
- If Wi-Fi/agent is flaky, the copilot still answers from the deterministic engine with no model — say so, it's a feature.

---

### ⏱ 0:00 – 0:25 — The hook  ·  **[SCREEN: `/` landing, the thread animation]**

Log4Shell, 2021. A flaw in one logging library, and every security team on earth spent days on a single question: *which of our apps actually use it — and how deeply is it buried?* Most couldn't answer. For a bank, that question is now the law — DORA and the EU Cyber Resilience Act both demand continuous, provable answers.

**[DO: click through to the dashboard]** This is Ariadne. It answers it in seconds.

---

### ⏱ 0:25 – 1:35 — The portfolio board  ·  **[SCREEN: `/dashboard`]**

This is our whole estate — **500 components across 10 applications**, scored and ranked. The gauge is our portfolio risk: **83**.

**[DO: sweep across the KPI row]** But notice *how* we triage. Not "CVSS only" — that's noise. We combine four signals: severity, plus **EPSS**, the probability a flaw is exploited in the next 30 days; **CISA KEV**, confirmed active exploitation; and **VEX** reachability. So this row tells me the truth: **3** vulnerabilities are on CISA's actively-exploited list, **119** are above the EPSS "act-now" threshold, **50** are hiding in transitive dependencies nobody put in a lockfile, and **60** are license conflicts.

**[DO: point at the Next Best Action card]** And it doesn't just alarm — it prescribes. The single highest-value move on the whole estate: **upgrade log4j-core to 2.14.2. One bump clears 3 findings across three applications and removes 300 points of risk.**

**[DO: gesture at the table]** Apps are ranked by risk *times* business criticality — payments-api and ledger-core float to the top because they're both exposed *and* critical. Let's open one.

---

### ⏱ 1:35 – 2:20 — Inside an application  ·  **[SCREEN: click `payments-api` → `/apps/app-01`]**

Payments-api. Its risk score, the depth rings showing how deep the risk sits, and the breakdown: **28 findings — 5 of them transitive, 1 on the KEV list, 7 with no patch available, 6 license conflicts, 8 unmaintained libraries.**

**[DO: point to the dependency graph]** And here's the thing CVSS scanners miss. The dangerous library isn't one we chose — it's buried **three hops deep** in the dependency graph: our app pulls a package, which pulls another, which pulls **log4j-core**. Ariadne traces that exact path, every time. That's a metric we prove with a test — **100% transitive resolution.**

---

### ⏱ 2:20 – 3:10 — The signature view: Contagion  ·  **[SCREEN: `/contagion`]**

This is the view I'd put on a war-room wall. Every application, every vulnerable component, on one board.

**[DO: select log4j-core / click Detonate]** Watch what happens when I detonate **log4j-core** — CVSS 10, EPSS 85%, actively exploited. The wave travels the *real* exposure edges out to every app that carries it: **three applications light up — payments-api, customer-portal, ledger-core** — each buried three hops deep. *That* is the Log4Shell scenario made visible. One library, three production systems, in one glance.

---

### ⏱ 3:10 – 3:55 — Fix it, and prove it  ·  **[SCREEN: `/remediation`, then `/report`]**

**[DO: open Remediation]** Remediation is ordered by risk removed *per action*, not by severity — so the top of this list is always the biggest win for the least effort. One version bump that clears findings across multiple apps beats three separate patches.

**[DO: open Report]** And because this is for a bank, every number rolls up into a compliance pack — mapped to **DORA and EU Cyber Resilience Act** controls. **[DO: point at the clock]** This clock is live: CRA Article 14 requires we report an actively-exploited flaw within **24 hours** of awareness — and here are the three, evidenced with CVE, depth, CVSS, and EPSS. Print is the export. Every figure here is deterministic engine output — reproducible, auditable, no model guessing.

---

### ⏱ 3:55 – 4:35 — Ask it anything  ·  **[SCREEN: click "Ask Ariadne" copilot]**

**[DO: type: "what should I patch first?"]** And there's a copilot. **[DO: let it stream]** Notice it streams — but every number it says came from the engine's own rows. Here's the important part: the AI is deliberately *caged*. Its only window onto the data is seven read-only tools over the engine's snapshot — it can rephrase a fact, but it physically **cannot invent or change a score.** So we get an AI assistant with zero risk of it hallucinating a vulnerability. And it runs locally — no API key.

---

### ⏱ 4:35 – 5:00 — The close  ·  **[SCREEN: back to `/dashboard`]**

So that's Ariadne. Underneath, a **deterministic engine** that's provably correct — **100% transitive coverage, zero false positives, six of six metrics green.** On top, a genuine AI layer — a risk classifier, plain-English narratives, and that grounded copilot — that can only ever help, never mislead. Modern multi-signal triage, a one-click regulatory evidence pack, and a blast-radius view a CISO would actually put on the wall. Local-first, zero-key, and bank-grade. Thank you.

---

## Appendix — delivery notes

**Pacing:** the four beats that must land are the **KPI row** (multi-signal, ~1:00), **Contagion** (~2:40), the **24-hour compliance clock** (~3:40), and **"the AI can't author a number"** (~4:15). If you're running long, cut the app-detail beat (2:20) — the graph story is retold on Contagion.

**If the copilot is slow/offline:** say *"and with no model at all, it still answers straight from the deterministic engine"* — then read the grounded fallback answer. Never wait more than ~4 seconds on stage.

**One-liner (if you get 30 seconds only):** "Ariadne finds the dangerous library buried three levels down, shows you every app it touches, tells you the one fix that clears the most risk, and hands you the DORA evidence pack — with a deterministic core that's provably correct and an AI layer that's caged so it can't lie."

**Likely judge questions + answers:**
- *"Is the AI making up the scores?"* → No — the score is pure deterministic code; the model can only re-rank and explain. A test proves even a hostile VEX file can't change a graded number.
- *"Does it need an API key / internet?"* → No. Local-first: the agent uses the local CLI, falls back to Ollama, then to templated text. Threat-intel (KEV/EPSS) is an offline snapshot.
- *"Real SBOMs?"* → Yes — it ingests CycloneDX and SPDX through the same pipeline; there's a live upload.
- *"How do you know it's accurate?"* → `self_evaluation.py` gates 6/6 on the labelled data and 20/20 unit tests, including the 100%-transitive and hostile-VEX proofs.
