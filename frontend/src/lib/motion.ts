"use client";
/** GSAP motion. Budget: one cinematic moment per surface (landing thread, Contagion detonate);
 *  everything else <=250ms functional. */
import gsap from "gsap";
import { DrawSVGPlugin } from "gsap/DrawSVGPlugin";
import { MotionPathPlugin } from "gsap/MotionPathPlugin";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { SplitText } from "gsap/SplitText";

if (typeof window !== "undefined") gsap.registerPlugin(DrawSVGPlugin, MotionPathPlugin, ScrollTrigger, SplitText);

export { ScrollTrigger, SplitText };

export const reduced = () =>
  typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export function countUp(el: HTMLElement | null, to: number, dur = 1.0, decimals = 0) {
  if (!el) return;
  if (reduced()) {
    el.textContent = to.toFixed(decimals);
    return;
  }
  const o = { v: 0 };
  gsap.to(o, {
    v: to,
    duration: dur,
    ease: "power2.out",
    onUpdate: () => (el.textContent = o.v.toFixed(decimals)),
  });
}

export { gsap };
