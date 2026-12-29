---
version: 1
slug: "frontend-src-app-console-dashboard-page-tsx"
primary_target: "frontend/src/app/(console)/dashboard/page.tsx"
related_targets: ["frontend/src/app/(console)/layout.tsx","frontend/src/app/(console)/contagion/page.tsx","frontend/src/app/(console)/reachability/page.tsx","frontend/src/app/(console)/remediation/page.tsx","frontend/src/app/(console)/report/page.tsx","frontend/src/app/(console)/apps/[id]/page.tsx"]
---

Scope: the Ariadne console, every working route (Exposure dashboard, Blast radius, Reachability, Remediation, Report, application detail). Mode: operate.

Audience and task: a bank AppSec or ICT-risk analyst triaging supply-chain findings daily for DORA and CRA evidence. Task: see which known-exploited findings reach which applications, trust it, act on the fix that clears most, file the evidence. Constraints: locked stack (Next 16, React 19, Tailwind v4, GSAP, hand-rolled SVG), frozen API, the AI never authors a number, sample data labelled synthetic.

## Direction contract

THESIS: The category standard, played straight at full craft: a dark security-posture console the analyst already knows how to use, made better than its peers by proof, not novelty. Every figure opens to the path or evidence behind it.

OWN-WORLD: Ground #0D1117, panels #161B22 with 1px #30363D borders at 8px radius, text #E6EDF3, muted #8B949E. One accent, violet #6E56CF, for actions and selection only. Severity: critical #E5484D diamond, high #F76B15 triangle, medium #FFC53D square, low #8B949E hollow circle, always glyph plus word. Inter for UI and headings, JetBrains Mono for packages, versions and CVE ids, tabular numerals. Edges use an evidence vocabulary: solid line proven, dashed line possible, labelled. Motion: answers to clicks at 150 to 200ms ease-out; one orchestrated moment, the blast-radius walk.

STORY: The analyst sees which exploited findings reach which applications, opens any figure to its evidence, acts on the fix that clears the most, and exports the report.

FIRST VIEWPORT: Top bar: Ariadne mark, global search (slash to focus), data-source and engine pills. Left sidebar: five sections with drawn icons, sample-data note at the foot. Page header: title, scope line, Export report. KEV alert banner for log4j-core with Review fix. KPI row: Applications, Components, Known exploited, Likely exploited, each a link to its evidence. Then criticality breakdown, top shared exposures, and the Fix this first panel with the primary Open remediation; the Applications table below with sort tabs and criticality filter in the URL.

FORM: The category standard (canon card), chosen by the user from the direction round after first picking Evidence Binder. seed:94fd1015c62d3bc9

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
