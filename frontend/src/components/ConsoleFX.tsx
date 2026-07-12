"use client";
/** Mounts the console's interaction layer: spotlight borders, scramble decode, and the
 *  context cursor label — an offset mono tag ("DETONATE", "TRACE") that follows the pointer
 *  over any element carrying data-cursor. The native cursor itself is never replaced. */
import { usePathname } from "next/navigation";
import { useEffect, useRef } from "react";
import { initScramble, initSpotlight } from "@/lib/fx";
import { gsap, reduced } from "@/lib/motion";

export function ConsoleFX() {
  const label = useRef<HTMLDivElement>(null);
  const pathname = usePathname();

  useEffect(() => {
    const offSpot = initSpotlight();
    const offScramble = initScramble();
    return () => {
      offSpot();
      offScramble();
    };
  }, [pathname]);

  useEffect(() => {
    const el = label.current;
    if (!el || reduced()) return;
    const xTo = gsap.quickTo(el, "x", { duration: 0.18, ease: "power2.out" });
    const yTo = gsap.quickTo(el, "y", { duration: 0.18, ease: "power2.out" });
    let visible = false;

    const onMove = (e: PointerEvent) => {
      const target = (e.target as HTMLElement)?.closest?.("[data-cursor]") as HTMLElement | null;
      const text = target?.dataset.cursor;
      if (text) {
        el.textContent = text;
        xTo(e.clientX + 18);
        yTo(e.clientY + 14);
        if (!visible) {
          visible = true;
          gsap.to(el, { opacity: 1, scale: 1, duration: 0.16, ease: "power2.out" });
        }
      } else if (visible) {
        visible = false;
        gsap.to(el, { opacity: 0, scale: 0.85, duration: 0.14, ease: "power2.in" });
      }
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => window.removeEventListener("pointermove", onMove);
  }, []);

  return (
    <div
      ref={label}
      aria-hidden
      className="num pointer-events-none fixed left-0 top-0 z-[80] rounded border border-hairline bg-raised/95 px-2 py-1 text-[10.5px] font-bold uppercase tracking-[0.18em] opacity-0"
      style={{ color: "var(--sev-critical)" }}
    />
  );
}
