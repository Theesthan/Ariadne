# Ariadne design system

Recorded from the shipped console (December 2026). The direction contract lives in
`.impeccable/surfaces/`; product context in [`PRODUCT.md`](PRODUCT.md). Tokens are defined once in
`frontend/src/app/globals.css` and exposed to Tailwind through `@theme`.

## World

The category standard for security posture consoles, played straight: dark ground, one sidebar,
global search, a KPI row, a severity breakdown, shared exposures, and a findings table. The craft
bar is Wiz, Snyk and Linear. The landing page uses the same idiom. Convention is the commitment;
there is no decorative motif.

## Colour

| Token | Value | Use |
|---|---|---|
| `--ink` | `#0d1117` | page ground |
| `--slab` / `--slab-2` | `#161b22` / `#1c2128` | panels / hover and selected rows |
| `--rule` / `--rule-strong` | `#30363d` / `#3d444d` | 1px borders and dividers |
| `--paper` / `--paper-2` / `--paper-3` | `#e6edf3` / `#9ea7b3` / `#8b949e` | text: primary, secondary, muted |
| `--accent` | `#6e56cf` | actions only (primary button, active nav fill) |
| `--accent-text` | `#a99bf0` | links |
| `--sev-4` | `#e5484d` | critical (marks, bars, large figures) |
| `--sev-4-text` | `#f2555a` | critical as body text (5.1:1 on slab) |
| `--kev-fill` | `#c9292f` | the solid KEV tag (white text 5.5:1) |
| `--sev-3` / `--sev-2` / `--sev-1` | `#f76b15` / `#ffc53d` / `#8b949e` | high / medium / low |
| `--ok` | `#3fb950` | engine verified, risk removed |
| `--series-1` | `#4493f8` | neutral measures such as dependency depth |

Rule: saturation belongs to risk. Depth, counts and other non-risk measures use the neutral series
colour. Violet is never data.

## Severity

Always a drawn shape and a word, never colour alone (`SeverityMark`, `SeverityGlyph`):
critical diamond, high triangle, medium square, low hollow ring, clean dash. KEV is the one solid red
tag on a page; EPSS is an outlined orange tag, because it is a probability.

## Type

Inter for interface text, JetBrains Mono (`.ident`) for package names, versions, CVE ids and
`purl`s. Tabular figures (`.tabular`) for every number in a column. Page title 26px bold; panel
titles 14px semibold; body 13px; nothing below 12px outside chart labels.

## Shape and density

Panels: `--slab` with a 1px `--rule` border at 8px radius, no shadow. Tables are ruled rows, 13px,
with the sort column marked `aria-sort`. Shell: 56px masthead, 220px sidebar; below `lg` the sidebar
becomes a horizontal strip.

## Components

`PageHeader`, `Panel`, `PanelHead`, `Kpi` (every headline figure is a link to its evidence),
`Banner` (the known-exploited alert, one line, one action), `LinkTabs` (sort and filter as links, so
state lives in the URL), `Button` (primary violet, quiet bordered), `Tag`, `Empty`, `Skeleton`.

## Evidence vocabulary

On reachability call paths a solid line is a call the analyser resolved and a dashed line is a
possible call (ambiguous or unresolved). On the blast-radius graph every edge is a dependency edge
resolved from the SBOM, so every edge is solid, and the legend says so.

## Motion

UI transitions 150 to 200ms ease-out. One authored moment: the guided walk through a component's
blast radius (Back and Next, or the arrow keys), which lights one hop at a time. Everything honours
`prefers-reduced-motion`.

## Refusals

No labels above headings, no one-sided accent bars, no unicode characters standing in for icons, no
fabricated sparklines or numbers, no gradient text, glass or glow, no em dashes in copy.
