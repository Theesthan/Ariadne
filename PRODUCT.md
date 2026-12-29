# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Two audiences, split by surface (confirmed 2026-12-08):

- **Console pages** serve an application-security or ICT third-party-risk analyst at a bank. A CVE drops; they need to know which applications ship the vulnerable package, how deep it is buried, whether the vulnerable code is actually called, what to upgrade first, and what evidence to file for DORA and the EU Cyber Resilience Act. Repeated, daily, desk use on a large monitor.
- **The landing page** serves hackathon judges (Societe Generale x PSG, PS 02 Option A) who see the product once, for a few minutes, usually projected. They must grasp the mechanism and believe it within seconds.

## Product Purpose

Ariadne ingests SBOMs, resolves every transitive dependency path, matches components to advisories deterministically, scores each application with a multi-signal model (CVSS 4.0, EPSS, CISA KEV, VEX and static reachability) refined by a calibrated classifier, explains findings, sequences remediation, and produces a DORA/CRA evidence report. Success is the five graded metrics (detection > 85 %, transitive resolution 100 %, license conflicts > 90 %, false positives < 20 %, score within 10 points), all of which the deterministic engine meets on its own.

## Positioning

"Follow the thread from a buried CVE to every exposed application." The answer is a path you can follow, not a score you have to trust: every graded number comes from a deterministic engine, the AI layer may explain or re-rank but never authors a number, and the reachability analyser says UNKNOWN rather than guessing when it loses the thread.

## Operating Context

- Offline snapshots of EPSS and KEV; the engine runs locally with zero API keys and degrades AI features to templated text.
- Demo flow centrepiece: the Contagion blast radius, detonating `log4j-core@2.14.1` (CVE-2021-44228) and following real transitive edges to three applications at depth three.
- Deployed on Vercel (console plus Python engine); local dev on ports 3000 and 8000.

## Capabilities and Constraints

- Routes: landing, exposure dashboard, blast radius (Contagion), reachability evidence, remediation queue, audit report, application detail.
- Stack is locked: Next.js 16, React 19, Tailwind v4, GSAP 3.13 for motion, hand-rolled SVG for every chart and graph. Forbidden: sigma, graphology, cytoscape, react-force-graph, framer-motion, TanStack Query, shadcn CLI, any chart library.
- API contract is frozen (PRD section 16); the frontend reads it and computes nothing that is graded.
- Cold start under 30 s. Motion budget: one cinematic moment (Contagion), everything else at or under 250 ms, and `prefers-reduced-motion` honoured.
- No auth, no database, no SBOM generator.

## Brand Commitments

- Name: Ariadne, and the thread metaphor ("follow the thread").
- Voice: plain, exact, slightly dry; states what is known and what is not (see the existing landing copy and reports).
- Visual world (decided 2026-12-08): after a full Impeccable direction round the user chose the standing exit, the category standard: a dark security-posture console (sidebar, global search, KPI row, severity breakdown, shared exposures, findings table) executed at full craft, with the landing page in the same idiom. Craft bar: the best supply-chain and cloud security consoles (Wiz, Snyk) and Linear-level finish. Convention is the commitment: no smuggled quirk. Severity must be legible at a glance and never conveyed by colour alone.

## Evidence on Hand

- `sample_data/` is a synthetic fixture (10 applications, 500 components, 3 known-exploited findings); anything shown from it must be labelled as sample data.
- Held-out reachability evaluation, published as-is: `reports/reachability_real.md`, `eval/real_corpus/REPORT_NOTES.md`, `reports/limitations.md`.
- No customers, testimonials, benchmarks against competitors, or pricing exist. Do not invent them.

## Product Principles

1. Prove, don't claim: every number on screen traces to a deterministic source the user can open.
2. Paths over scores: show the chain from application to vulnerable function, not just a rating.
3. Honest abstention: UNKNOWN is a first-class answer, shown as such, never hidden or rounded to safe.
4. Works with no model: every surface is complete when the AI layer is off.
5. Evidence an auditor can keep: anything worth showing is worth exporting.

## Accessibility & Inclusion

Honour `prefers-reduced-motion` everywhere; the Contagion moment must have a static equivalent. Severity is never encoded by colour alone.
