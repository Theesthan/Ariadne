"use client";
/** Shared interaction physics for Boot & Detonate: spotlight borders, scramble decode,
 *  magnetic pull. One module, one set of listeners — pages just add class names. */
import { gsap, reduced } from "@/lib/motion";

/** One global pointermove drives every .spot card's --mx/--my. No per-card listeners. */
export function initSpotlight(): () => void {
  const onMove = (e: PointerEvent) => {
    for (const el of document.querySelectorAll<HTMLElement>(".spot")) {
      const r = el.getBoundingClientRect();
      if (
        e.clientX < r.left - 80 ||
        e.clientX > r.right + 80 ||
        e.clientY < r.top - 80 ||
        e.clientY > r.bottom + 80
      )
        continue; // only cards near the cursor pay for a style write
      el.style.setProperty("--mx", `${e.clientX - r.left}px`);
      el.style.setProperty("--my", `${e.clientY - r.top}px`);
    }
  };
  window.addEventListener("pointermove", onMove, { passive: true });
  return () => window.removeEventListener("pointermove", onMove);
}

const GLYPHS = "ABCDEF0123456789#$%&@!<>[]{}";

/** Text-scramble decode: mono glyphs resolve left-to-right. <600ms, then the element is inert.
 *  Applied to .scramble elements when they first enter the viewport. */
export function initScramble(root?: HTMLElement): () => void {
  if (reduced()) return () => undefined;
  const seen = new WeakSet<Element>();
  const io = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting || seen.has(entry.target)) continue;
        seen.add(entry.target);
        const el = entry.target as HTMLElement;
        const original = el.textContent ?? "";
        if (!original.trim() || original.length > 48) continue;
        const state = { t: 0 };
        gsap.to(state, {
          t: 1,
          duration: Math.min(0.6, 0.18 + original.length * 0.018),
          ease: "power2.out",
          onUpdate: () => {
            const fixedUntil = Math.floor(state.t * original.length);
            el.textContent =
              original.slice(0, fixedUntil) +
              original
                .slice(fixedUntil)
                .split("")
                .map((c) => (c === " " ? " " : GLYPHS[Math.floor(Math.random() * GLYPHS.length)]))
                .join("");
          },
          onComplete: () => {
            el.textContent = original;
          },
        });
        io.unobserve(entry.target);
      }
    },
    { threshold: 0.4 }
  );
  for (const el of (root ?? document).querySelectorAll(".scramble")) io.observe(el);
  return () => io.disconnect();
}

/** Magnetic pull — for exactly ONE call-to-action per view. More than that is theatre. */
export function magnetize(el: HTMLElement | null, strength = 0.3): () => void {
  if (!el || reduced()) return () => undefined;
  const xTo = gsap.quickTo(el, "x", { duration: 0.35, ease: "power3.out" });
  const yTo = gsap.quickTo(el, "y", { duration: 0.35, ease: "power3.out" });
  const onMove = (e: PointerEvent) => {
    const r = el.getBoundingClientRect();
    const dx = e.clientX - (r.left + r.width / 2);
    const dy = e.clientY - (r.top + r.height / 2);
    const dist = Math.hypot(dx, dy);
    if (dist < 140) {
      xTo(dx * strength);
      yTo(dy * strength);
    } else {
      xTo(0);
      yTo(0);
    }
  };
  window.addEventListener("pointermove", onMove, { passive: true });
  return () => {
    window.removeEventListener("pointermove", onMove);
    xTo(0);
    yTo(0);
  };
}
