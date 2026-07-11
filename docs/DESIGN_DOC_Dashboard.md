# Design Doc — "Ariadne" Dashboard

**Companion to:** `PRD_SBOM_Risk_Scorer.md` · **Stack:** Next.js (App Router, TypeScript) + Tailwind + shadcn/ui
**Purpose:** the exact visual + interaction spec so the dashboard is built once, fast, and demos like a product — not a hackathon prototype.

> **To the coding agent:** implement the tokens in §2 as CSS variables + Tailwind config first, then build screens in §4 order. Use the named libraries in §6 — do not substitute. The dependency graph (§5) is the demo centerpiece; give it the most polish budget. Match the API shapes from PRD §12.5.
>
> **Read `DESIGN_UNIQUENESS_AND_MOTION.md` alongside this file.** It overrides this doc on visual identity and motion: it imposes the "colour = risk" principle, replaces the plain force-graph with the animated **Contagion / blast-radius hero**, and gives drop-in GSAP code. This base doc is the structure; that supplement is what makes it *not generic*.

---

## 1. Design principles & vibe

**"Security Operations Command Center."** Think a bank SOC screen: dark, dense, calm, and authoritative — data-forward, not decorative. Every pixel should say *"this is production tooling a CISO would trust,"* which is the whole differentiator against toy hackathon UIs.

- **Dark-first.** Deep slate background; color is reserved almost entirely for **risk severity** so the eye goes straight to danger.
- **One accent, four severity colors.** Restraint reads as premium.
- **Evidence over decoration.** Show the *path*, the *CVE*, the *fix*. No stock illustrations.
- **Motion is functional.** Nodes pulse when risky; panels slide; nothing bounces for fun.
- **Legible on a projector.** High contrast, ≥14px base, generous hit targets — you're demoing on a shared screen.

## 2. Design tokens

### 2.1 Color — surfaces & text (dark theme)
| Token | Hex | Use |
|---|---|---|
| `--bg` | `#0B1120` | app background |
| `--surface` | `#111827` | cards, tables |
| `--surface-2` | `#1B2436` | raised panels, headers |
| `--border` | `#243043` | hairlines, dividers |
| `--text` | `#E6EDF6` | primary text |
| `--text-muted` | `#8A97AC` | secondary text, labels |
| `--accent` | `#3B82F6` | primary actions, links, focus ring |
| `--accent-quiet` | `#1E3A8A` | accent fills, selected row |

### 2.2 Color — risk severity (the semantic core; use ONLY for risk)
| Severity | Hex | Band (PRD §11.2) | Usage |
|---|---|---|---|
| Critical | `#F43F5E` | ≥ 75 | node glow, badges, top of queue |
| High | `#FB923C` | 50–74 | badges, bars |
| Medium | `#FACC15` | 25–49 | badges, bars |
| Low | `#38BDF8` | 1–24 | badges, bars |
| Clean / Safe | `#34D399` | 0 | "no issues" states |
| Unknown (license) | `#A78BFA` | n/a | missing/unknown license |

Each severity also needs a 12–15 %-opacity tint for backgrounds (e.g. Critical tint `rgba(244,63,94,0.12)`) and a solid for text/borders.

### 2.3 Typography
- **UI / body:** `Inter` (or `Geist`). Base 14px, line-height 1.5.
- **Numbers / scores / code / `purl` / CVE ids:** `JetBrains Mono` or `Geist Mono` — monospace makes risk scores and versions scannable.
- **Scale:** display 30 / h1 24 / h2 20 / h3 16 / body 14 / caption 12. Weights 400/500/600 only.

### 2.4 Spacing, radius, elevation
- Spacing scale: 4 · 8 · 12 · 16 · 24 · 32 · 48 (Tailwind default).
- Radius: `md 8px` cards, `lg 12px` panels, `full` badges/pills.
- Elevation: one soft shadow `0 1px 3px rgba(0,0,0,.4)` for cards; graph canvas gets an inset border, no shadow.
- Grid: 12-col, max content width 1440, 24px gutters. **Desktop-first** (demo target 1920×1080).

## 3. App shell & information architecture

```
┌───────────────────────────────────────────────────────────────────────────┐
│ TopBar: ◈ Ariadne   |  Run: sample_data ▾   [ Analyze ]   [Export ▾]  ●ok │
├────────────┬──────────────────────────────────────────────────────────────┤
│ Sidebar    │  <Route content>                                              │
│  ▸ Overview│                                                               │
│  ▸ Apps    │                                                               │
│  ▸ Blast   │                                                               │
│    Radius  │                                                               │
│  ▸ Remedi- │                                                               │
│    ation   │                                                               │
│  ▸ Report  │                                                               │
└────────────┴──────────────────────────────────────────────────────────────┘
```
**Routes:** `/` Overview · `/apps/[id]` App Detail · `/blast-radius` · `/remediation` · `/report`.
**TopBar** persists the analysis run, the primary **Analyze** action, export, and the engine health dot (green when `/api/health` ok).

## 4. Screens (build in this order)

### 4.1 Overview `/` — the portfolio risk board
The first thing judges see. Answer "how bad is it, across all 10 apps?" in one glance.
- **KPI strip (4 stat cards):** Portfolio Risk (0–100, big mono number + trend arrow), Apps at Critical/High (count), Total Findings, Transitive Vulns Found. Each card left-borders in the relevant severity color.
- **Severity donut** (Recharts): distribution of findings by severity, center label = total. Legend doubles as a filter.
- **App ranking table** — the hero element. Columns: `App` · `Criticality` (chip) · **Risk score** (mono, colored) · severity **mini-bar** (stacked crit/high/med/low) · `Findings` · `Priority` (PRD §11.4). Sortable, default sort = priority desc. Row hover raises to `--surface-2`; click → App Detail. Worst app row gets a subtle Critical left glow.
- **Empty state:** "No analysis yet — click Analyze to scan sample_data." **Loading:** skeleton rows + shimmer. **Post-analyze:** count-up animation on the KPIs (functional delight).

### 4.2 App Detail `/apps/[id]` — the depth story
Two-pane: **graph left (60%), findings right (40%).**
- **Header:** app name, criticality chip, big risk score with band label, "N findings (X critical)".
- **Left — Dependency graph** (§5): the app's DAG, vulnerable nodes glowing, transitive paths to vulns pre-highlighted. Controls: zoom, fit, "highlight vulnerable paths" toggle, depth filter.
- **Right — Findings list:** `FindingCard`s sorted by severity. Each card: severity badge · library@version · type (Vuln / License / Stale / Transitive) · CVE chips (CVSS) · **the resolved path** `app → A → B → C` rendered as breadcrumbs · license tag · **Fix:** "bump to x.y.z" · expandable **narrative** (AI/templated). Clicking a card focuses its node in the graph (bi-directional link — very demo-friendly).
- **Score breakdown popover:** hovering the risk score shows the §11.2 component contributions (vuln / license / maintenance / depth) as a tiny stacked bar — this is how you *prove* the score isn't hand-wavy.

### 4.3 Blast Radius `/blast-radius` — the money shot (standout §12.3)
Portfolio-wide force-directed graph: app nodes (large) + shared dependency nodes (small), edges = usage.
- **Interaction:** a CVE / vulnerable-library picker in a side rail. Select one → every app that transitively depends on it **lights up and pulses Critical**, unaffected nodes dim to 20%. A counter reads "3 of 10 apps exposed."
- This single view sells the "one library, many systems" insight that Log4Shell taught the industry. Give it real motion polish.

### 4.4 Remediation `/remediation` — the "fix this first" queue
Ordered list (PRD §11.5, by Δrisk-per-action):
- Each row: rank · **action** ("Upgrade lodash 4.17.19 → 4.17.21") · **clears** (badge: "6 findings") · **across** (app avatars) · **Δ risk** (−N, green bar). A "why this order" tooltip.
- Top card is visually elevated: "Do this first — biggest risk cut."

### 4.5 Report `/report` — audit-ready export
Preview of the compliance report (PRD §12.5). Framework-mapping table (OWASP A06 / EO 14028 / DORA / NIST), findings summary, per-app scorecard. **Export PDF / HTML** button (backend `pdf`/`docx` skill). Show the SG-relevant DORA/CRA framing at the top — that's the ideology point for judges.

## 5. Dependency-graph visualization spec (centerpiece — get this right)

**Two graphs, two libraries, two jobs:**

| View | Library | Layout | Why |
|---|---|---|---|
| App Detail DAG (§4.2) | **Cytoscape.js** + `cytoscape-dagre` | hierarchical top-down | dependency trees are directed & layered; dagre makes App→A→B→C read cleanly |
| Blast Radius (§4.3) | **react-force-graph** (2D) | force-directed | organic "constellation" that dramatizes shared exposure |

*(If time-pressed, react-force-graph can do both; Cytoscape+dagre is the better DAG.)*

**Node encoding:**
- Shape: application = rounded rect; library = circle.
- Fill = severity color (§2.2); clean = `--surface-2` with muted border.
- Size ∝ risk (or dependent-count in blast view).
- **Vulnerable nodes glow/pulse** (Critical/High only) — CSS/canvas shadow, ~1.6s ease loop.
- Label: `name@version` in mono; truncate, full on hover.

**Edge encoding:**
- Default: 1px `--border`. On a highlighted vuln path: 2px severity color with a subtle animated dash (flow direction).
- Direct-dependency edges slightly brighter than transitive.

**Interactions:** hover → tooltip (name, version, license, max CVSS, depth); click node → focus + sync the findings panel; "highlight vulnerable paths" → trace + color every route from root to a vuln; depth slider → collapse deep transitives; zoom/pan/fit buttons. Selection state is shared with the findings list (§4.2).

**Performance:** ≤ ~600 nodes total (10 apps × ~50 deps) — trivial for both libs; still, cap labels-visible to zoomed-in range to keep 60fps on the demo machine.

## 6. Component & library inventory

**UI kit:** `shadcn/ui` (Button, Card, Table, Badge, Dialog, Tabs, Tooltip, Sheet, Skeleton, Popover) + Tailwind. **Icons:** `lucide-react`. **Charts:** `recharts` (donut, mini bars, trend). **Graph:** `cytoscape` + `cytoscape-dagre`, `react-force-graph-2d`. **Data:** `@tanstack/react-query` for fetch/cache against PRD §12.5; typed client in `lib/api.ts`.

**Custom components:** `TopBar`, `SideNav`, `KpiCard`, `SeverityBadge`, `SeverityBar` (stacked mini), `RiskScore` (mono, colored, with breakdown popover), `AppRankingTable`, `DependencyGraph` (Cytoscape wrapper), `BlastRadiusGraph` (force wrapper), `FindingCard`, `PathBreadcrumbs`, `RemediationRow`, `FrameworkMapTable`, `EmptyState`, `LoadingSkeleton`.

## 7. States, motion, accessibility

- **Every data view has 3 states:** loading (skeleton/shimmer), empty (icon + one-line guidance + primary action), error (inline card, "retry", never a raw stack trace). Judges *will* trigger an empty state — make it look intentional.
- **Motion:** page/panel transitions 150–200ms ease-out; node pulse 1.6s; KPI count-up 600ms. Respect `prefers-reduced-motion`.
- **Accessibility:** never encode severity by color alone — always pair with the label/badge text and an icon (▲ critical, etc.). Contrast ≥ 4.5:1 (the palette in §2 clears AA on `--bg`). Full keyboard nav; visible `--accent` focus ring; graph has a table fallback for the findings so it's not the only path to the data. Run the `design:accessibility-review` skill before submission.

## 8. Demo storyboard → screen map

| Beat (demo §15) | Screen | The visual payoff |
|---|---|---|
| Hook + Scan | Overview `/` | KPIs count up, apps rank, worst app glows |
| Depth | App Detail | graph traces App→A→B→**Log4j** 3 hops deep |
| Blast radius | `/blast-radius` | select CVE → 3 apps pulse Critical |
| Fix | `/remediation` | "one bump clears 6 findings" |
| Compliance close | `/report` | DORA/CRA framework map + export |

## 9. Build order & time budget (dashboard = PRD Phase 5, 13:00–17:00)

1. Tokens + Tailwind config + app shell/nav (45m).
2. `lib/api.ts` typed client + react-query wiring to a running backend (30m).
3. Overview: KPIs + table + donut (60m).
4. App Detail: findings list first (data), then the Cytoscape graph (75m).
5. Remediation + Report preview (45m).
6. **Then** Phase 6 standouts: Blast Radius force graph, narrative expand, export polish.

*Ship the table-and-findings path before the fancy graph.* A judge can follow risk → app → finding → fix entirely through the panels; the graph is the amplifier, not the dependency.

*End of Design Doc v1.0 — dark SOC aesthetic, severity-driven color, graph is the hero.*
