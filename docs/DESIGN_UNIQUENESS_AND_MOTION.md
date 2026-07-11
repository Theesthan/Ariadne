# Design Supplement — Uniqueness & Motion

**Companion to** `DESIGN_DOC_Dashboard.md`. This file exists to answer one question: *"is the UI too generic, and how do we make it unmistakably ours?"*

> **To the coding agent:** treat this as an override on the base design doc where they differ. The base doc gives correct structure; this doc gives it a distinctive identity and the motion that makes it memorable. Build the deterministic engine first (per the PRD) — none of this matters if the numbers are wrong. Then apply this.

---

## 1. Honest verdict: yes, the base layout is generic (on purpose — now we fix it)

The Overview mock (KPI cards → severity bar → ranking table) is *competent but forgettable*. Every Snyk/Wiz/Dependabot clone looks like that; a judge has seen it 20 times. The **dependency graph is the only genuinely differentiated asset**, and described plainly (a static Cytoscape tree) even that reads as "another graph demo."

Uniqueness in a hackathon demo does **not** come from decorating every screen. It comes from three disciplined levers:

1. **One defining visual principle** that makes the whole app feel authored, not assembled.
2. **One unforgettable hero moment** the judges will describe to each other afterwards.
3. **Signature motion** on the 4–5 interactions that carry the story — and restraint everywhere else.

## 2. The defining principle — "Colour is risk. Nothing else."

Make a rule and hold it: **the entire interface is desaturated near-monochrome, and saturated colour is reserved exclusively for risk severity.** Danger literally glows out of a calm, colourless console. This one constraint instantly separates you from rainbow dashboards and looks intentional on a projector.

- **Canvas:** near-black, cool. `#0A0E14` page, `#111721` panels, `#1A2130` raised. Hairlines `#222C3A`.
- **UI/chrome:** greys only — text `#E6EDF6` / muted `#8593A8`. No blue buttons, no coloured icons in the chrome.
- **Risk = the only saturation:** Critical `#FF3B57` · High `#FF7A3D` · Medium `#F5B301` · Low `#38BDF8` · Clean `#2DD4A7`. These are the *only* saturated pixels in the product.
- **A subtle nod to the client:** Société Générale's brand is red-on-black. Leaning the critical/signal colour toward a confident crimson and keeping the canvas black reads as quietly *made for them* — a detail the panel will feel even if they don't name it. (Keep red strictly for Critical so it never competes with the interactive accent.)
- **Interactive accent (sparingly):** one cool electric tone `#5B8DEF` for focus rings, selection, links — never for data.
- **Numerics in monospace** (`JetBrains Mono`/`Geist Mono`): scores, versions, CVSS, `purl`. Mono numbers read as "instrument," not "marketing."

If you change one thing from the base doc, change this: **stop using colour decoratively.**

## 3. The hero moment — the "Contagion" blast-radius reactor

This replaces a static force-graph as the centerpiece. It turns the Log4Shell story into three seconds of cinema.

**Setup:** the portfolio graph sits calm and monochrome — apps as larger nodes, shared libraries as small nodes, a vulnerable transitive library (e.g. `log4j-core`) dim at the edge. The analyst picks a CVE and hits **Detonate**.

**The sequence (a single GSAP timeline):**
1. The vulnerable node **ignites** — snaps to crimson, pulses, and a **shockwave ring** expands from it.
2. Risk **flows along the dependency edges**: each transitive path *draws itself* outward from the epicenter (DrawSVG), turning crimson, with a **spark travelling along the path** (MotionPath).
3. As each path reaches an application, that app **flares** and a counter ticks: *"1… 2… 3 apps exposed."*
4. The portfolio-risk number **counts up** and a compact verdict lands: *"1 library · 3 systems · 2 transitive hops deep."*

No other team will have this. It's the visceral answer to "which apps are exposed, and how deep?" — the exact question the problem statement opens with. §6 has the code.

## 4. Signature components (build these instead of stock shadcn defaults)

- **Radial risk gauge** — the per-app score as an SVG arc that fills to the value and colours by band, mono number centered. Replaces "a number in a card." (Great `/ui` candidate.)
- **Dependency-depth rings** — concentric rings showing where vulns live: inner ring = direct, outer rings = transitive hops. Communicates "buried 3 levels deep" in one glance; nobody else will visualise depth this way.
- **The Contagion graph** (§3) — hand-built SVG/Canvas + GSAP, not an off-the-shelf graph widget, so you own every frame of the animation.
- **Scanline analyze** — hitting *Analyze* runs a scan sweep down the app table; rows resolve their score with a count-up and the severity bar wipes in. Makes a data load feel like a security scan.
- **Finding card** — severity chip, `lib@version` in mono, CVE pills, the resolved **path breadcrumb** `App → A → B → C`, expandable AI narrative. Dense, evidence-first.

## 5. Restraint guardrails (so "animated" doesn't become "amateur")

- **Motion budget:** exactly **one** cinematic moment (the Contagion). Everything else is ≤ 250ms functional easing (`power2.out`). No bouncing UI chrome.
- **Never animate on a loop in production views** except the single "live/scanning" pulse.
- **`prefers-reduced-motion`:** gate the hero timeline; fall back to an instant end-state. Non-negotiable for the a11y pass.
- **Performance:** the Contagion is ≤ ~40 animated nodes; keep it 60fps on the demo laptop, test on battery.
- Motion clarifies causality (risk flows *from* here *to* there). If an animation doesn't teach something, cut it.

## 6. GSAP motion spec (drop-in — GSAP + all plugins are now free)

Install: `npm i gsap` · plugins live in `gsap/DrawSVGPlugin`, `gsap/MotionPathPlugin`, `gsap/SplitText` (all free since Apr 2025).

```js
import gsap from "gsap";
import { DrawSVGPlugin } from "gsap/DrawSVGPlugin";
import { MotionPathPlugin } from "gsap/MotionPathPlugin";
gsap.registerPlugin(DrawSVGPlugin, MotionPathPlugin);
```

**6.1 KPI / score count-up (respect reduced-motion):**
```js
export const countUp = (el, to, dur = 1.1) => {
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) { el.textContent = to; return; }
  const o = { v: 0 };
  gsap.to(o, { v: to, duration: dur, ease: "power2.out",
    onUpdate: () => (el.textContent = Math.round(o.v)) });
};
```

**6.2 Scanline analyze + row stagger:**
```js
const tl = gsap.timeline();
tl.fromTo(".scanline", { yPercent: 0, opacity: .8 }, { yPercent: 100, duration: .7, ease: "none" })
  .from(".app-row", { opacity: 0, x: -16, stagger: .06, duration: .3 }, "<0.1")
  .from(".sev-bar > span", { scaleX: 0, transformOrigin: "left", stagger: .02 }, "<");
```

**6.3 Dependency graph self-assembly (App Detail):**
```js
gsap.set(".edge", { drawSVG: "0%" });
gsap.timeline()
  .from(".node", { scale: 0, transformOrigin: "center", stagger: .05, ease: "back.out(1.7)" })
  .to(".edge", { drawSVG: "100%", stagger: .04, duration: .5 }, "<0.2");
```

**6.4 The Contagion hero (blast radius):**
```js
export function detonate() {
  const rm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const tl = gsap.timeline({ defaults: { ease: "power2.out" } });
  if (rm) { gsap.set([".path-edge",".app-node","#epicenter"], { stroke:"#FF3B57", fill:"#FF3B57" }); exposed.textContent = "3"; return; }
  tl.to("#epicenter", { fill: "#FF3B57", scale: 1.4, transformOrigin: "center", yoyo: true, repeat: 1, duration: .25 })
    .fromTo("#shock", { attr:{ r:0 }, opacity:.6 }, { attr:{ r:130 }, opacity:0, duration:.9 }, "<")
    .to(".path-edge", { stroke: "#FF3B57", drawSVG: "100%", stagger: .12, duration: .4 }, "<0.1")
    .to(".spark", { motionPath: { path: (i)=>`#p${i+1}` }, autoRotate: true, duration: .5, stagger: .1 }, "<")
    .to(".app-node", { fill: "#FF3B57", scale: 1.25, transformOrigin: "center", stagger: .15, duration: .3 }, "-=0.2")
    .to({ v: 0 }, { v: 3, duration: .6, snap: "v",
        onUpdate() { exposed.textContent = Math.round(this.targets()[0].v); } }, "<");
}
```

**6.5 Radial risk gauge settle (elastic overshoot):**
```js
gsap.fromTo("#gauge-arc", { drawSVG: "0%" },
  { drawSVG: score + "%", duration: 1.1, ease: "elastic.out(1, 0.6)" });
```

**6.6 Findings stagger-in + remediation "clear":**
```js
gsap.from(".finding-card", { opacity: 0, y: 14, stagger: .05, duration: .35 });
// when previewing a fix, dim what it clears and drop the score:
gsap.timeline()
  .to(".cleared", { opacity: .25, height: 0, marginBottom: 0, stagger: .05, duration: .3 })
  .add(() => countUp(document.querySelector("#appRisk"), newScore, .8), "<");
```

## 7. Tooling path — how to actually generate the unique bits fast

**A. 21st.dev Magic MCP (the `/ui` component generator you asked about).**
Install once in Claude Code:
```bash
npx @21st-dev/cli@latest install claude --api-key YOUR_21ST_KEY
# (free key at 21st.dev; free tier is enough for a hackathon)
```
Then generate non-generic components by describing them — e.g.:
- `/ui a radial SVG risk gauge, arc fills 0–100, colour shifts crimson→amber→teal by band, centered monospace number, near-black theme`
- `/ui a dependency finding card: severity chip, lib@version in mono, CVE pills, a breadcrumb path App → A → B → C, expandable narrative row`
- `/ui a concentric "depth ring" chart, inner ring = direct deps, outer rings = transitive hops, dots sized by risk`
Magic emits React + TS + Tailwind + shadcn/Radix you can drop in, then you layer the §6 GSAP on top.

**B. GSAP** — the motion engine (free, incl. DrawSVG/MotionPath). Use it for §6; it's what makes the Contagion possible.

**C. Build the hero by hand, not with a graph library.** For the Contagion, a plain **SVG + GSAP** gives you frame-level control a force-graph lib won't. Keep Cytoscape+dagre only for the precise, static App-Detail tree.

**D. In this Cowork session** you also have the `web-artifacts-builder` skill (React/Tailwind/shadcn) to prototype a component before porting, and `canvas-design` to produce a title/identity slide for the pitch.

**E. Optional design-tool MCPs** (need authorising in your connector settings): **Magic Patterns**, **Figma**, **Replit** — only if you want to iterate on visuals outside code. Not required.

## 8. Demo re-map — which motion fires when

| Demo beat | Screen | Signature motion |
|---|---|---|
| Scan | Overview | scanline sweep + score count-ups (6.1–6.2) |
| Depth | App Detail | graph self-assembly + gauge settle (6.3, 6.5) |
| **Blast radius** | Contagion | **the Detonate hero (6.4) — hold on this** |
| Fix | Remediation | "clear" collapse + risk drop (6.6) |
| Compliance | Report | quiet — let the numbers speak |

**Bottom line:** keep the base layout, impose "colour = risk," build the Contagion hero, and spend your motion budget on the five beats above. That's the difference between "clean dashboard" and "the team with the exposure animation."
