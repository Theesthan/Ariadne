"use client";

import { useLayoutEffect } from "react";
import gsap from "gsap";
import { DrawSVGPlugin } from "gsap/DrawSVGPlugin";
import { MotionPathPlugin } from "gsap/MotionPathPlugin";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { SplitText } from "gsap/SplitText";

/**
 * The landing's only motion. Everything it animates is server-rendered in its final state; this
 * sets the starting frame, removes `data-armed` (which hid the intro elements until now, see
 * globals.css) and plays. With reduced motion it does nothing, so the final state simply stays.
 *
 * One authored moment: the detonation. The headline and actions arrive with it. Below the fold,
 * the pipeline's thread follows the scroll and each step plays once when the thread reaches it.
 */
const SEG = 0.3;
const ARRIVE = "expo.out";
const STAGE_GAP = 0.18;
// Past this, the CSS failsafe has already shown the final state, so replaying the intro would
// show it twice. A late mount keeps the final state and only arms Replay.
const LATE_MS = 2000;

function detonation(root: HTMLElement) {
  const q = gsap.utils.selector(root);
  const counter = q("[data-exposed]")[0] as HTMLElement | undefined;
  const tl = gsap.timeline({ defaults: { ease: "power2.out" } });

  if (counter) {
    gsap.set(counter, { textContent: "0" });
    tl.set(counter, { textContent: "0" }, 0);
  }
  tl.fromTo(q("[data-epicenter]"), { scale: 0.3, opacity: 0.2, transformOrigin: "50% 50%" }, { scale: 1, opacity: 1, duration: 0.5, ease: ARRIVE }, 0.1)
    .fromTo(q("[data-shock]"), { attr: { r: 6 }, opacity: 0.8 }, { attr: { r: 150 }, opacity: 0, duration: 1.2, ease: ARRIVE }, 0.15);

  q("[data-chain]").forEach((chain, i) => {
    const c = gsap.utils.selector(chain);
    const segments = Array.from(chain.querySelectorAll<SVGPathElement>("[data-burn]"));
    const lit = c("[data-lit]");
    const spark = c("[data-spark]")[0];
    const start = 0.45 + i * 0.22;
    tl.set(spark, { opacity: 1 }, start);
    // fromTo renders its starting frame at once, which is also the frame a replay returns to.
    segments.forEach((seg, k) => {
      const at = start + k * SEG;
      tl.fromTo(seg, { drawSVG: "0%" }, { drawSVG: "100%", duration: SEG, ease: "none" }, at)
        .to(spark, { motionPath: { path: seg, align: seg, alignOrigin: [0.5, 0.5] }, duration: SEG, ease: "none" }, at)
        .fromTo(lit[k], { opacity: 0 }, { opacity: 1, duration: 0.25 }, at + SEG);
    });
    const arrived = start + segments.length * SEG;
    tl.to(spark, { opacity: 0, duration: 0.2 }, arrived);
    if (counter) tl.set(counter, { textContent: String(i + 1) }, arrived);
  });
  return tl;
}

function intro(root: HTMLElement) {
  const q = gsap.utils.selector(root);
  const title = q("[data-intro-title]")[0];
  if (title) {
    // autoSplit re-splits if the web font swaps in after hydration, so lines never break wrongly.
    SplitText.create(title, {
      type: "lines",
      mask: "lines",
      autoSplit: true,
      onSplit: (self) => gsap.from(self.lines, { yPercent: 110, duration: 0.9, ease: ARRIVE, stagger: 0.07 }),
    });
  }
  gsap.from(q("[data-intro-fade]"), { opacity: 0, y: 10, duration: 0.6, ease: ARRIVE, stagger: 0.08, delay: 0.3 });
}

function stage(el: Element) {
  const q = gsap.utils.selector(el);
  const tl = gsap.timeline({ paused: true, defaults: { ease: ARRIVE } });
  switch ((el as HTMLElement).dataset.stage) {
    case "ingest": {
      const typed = q("[data-type]")[0] as HTMLElement | undefined;
      const chars = Number(typed?.style.getPropertyValue("--chars")) || 40;
      tl.from(q("[data-field]"), { opacity: 0, duration: 0.3, stagger: 0.06 }).fromTo(
        typed ?? [],
        { clipPath: "inset(0 100% 0 0)" },
        { clipPath: "inset(0 0% 0 0)", duration: Math.min(1.2, chars * 0.022), ease: `steps(${chars})` },
        "+=0.05",
      );
      break;
    }
    case "resolve":
      tl.from(q("[data-hop]"), { opacity: 0, x: -10, duration: 0.45, stagger: 0.09 });
      break;
    case "match":
      tl.from(q("[data-tag]"), { opacity: 0, x: -8, filter: "blur(4px)", duration: 0.45, stagger: 0.1 });
      break;
    case "score":
      tl.from(q("[data-bar]"), { scaleX: 0, duration: 0.9 })
        .from(q("[data-strike]"), { scaleX: 0, duration: 0.3, ease: "power2.inOut" }, "-=0.2")
        .from(q("[data-next]"), { opacity: 0, x: -6, duration: 0.35 }, "<0.15");
      break;
  }
  return tl;
}

function pipeline(root: HTMLElement) {
  const q = gsap.utils.selector(root);
  const track = q("[data-pipeline]")[0];
  if (!track) return;
  gsap.fromTo(
    q("[data-pipeline-thread] [data-draw]"),
    { scaleY: 0 },
    { scaleY: 1, ease: "none", scrollTrigger: { trigger: track, start: "top 85%", end: "bottom 85%", scrub: 0.5 } },
  );
  const steps = new Map<Element, gsap.core.Timeline>(q("[data-stage]").map((el) => [el, stage(el)]));
  // Steps that arrive together (a jump from the nav link) still play one after another, in order.
  ScrollTrigger.batch([...steps.keys()], {
    start: "top 85%",
    once: true,
    onEnter: (batch) => batch.forEach((el, i) => gsap.delayedCall(i * STAGE_GAP, () => void steps.get(el)?.play())),
  });
}

export function LandingMotion() {
  useLayoutEffect(() => {
    const root = document.querySelector<HTMLElement>("main[data-landing]");
    if (!root) return;
    gsap.registerPlugin(DrawSVGPlugin, MotionPathPlugin, ScrollTrigger, SplitText);
    const mm = gsap.matchMedia();

    mm.add(
      { motion: "(prefers-reduced-motion: no-preference)", wide: "(min-width: 640px)" },
      (ctx) => {
        const { motion, wide } = ctx.conditions as { motion: boolean; wide: boolean };
        if (!motion) return;
        const late = performance.now() > LATE_MS;
        if (!late) intro(root);
        const blast = wide ? detonation(root) : null;
        if (late) blast?.progress(1);
        pipeline(root);
        const replay = root.querySelector<HTMLButtonElement>("[data-replay]");
        const again = () => blast?.restart();
        if (replay && blast) {
          replay.hidden = false;
          replay.addEventListener("click", again);
        }
        return () => {
          replay?.removeEventListener("click", again);
          if (replay) replay.hidden = true;
        };
      },
      root,
    );
    // Every starting frame is set; only now may the armed state stop hiding the intro.
    root.removeAttribute("data-armed");
    return () => mm.revert();
  }, []);

  return null;
}
