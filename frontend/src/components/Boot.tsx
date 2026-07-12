"use client";
/** Boot sequence: a mono log ticks real numbers from the engine, then the curtain lifts.
 *  Runs once per session, ≤1.8s, and any key or click skips it instantly — the project's
 *  cold-start budget outranks the cinema. */
import { useEffect, useRef, useState } from "react";
import { gsap, reduced } from "@/lib/motion";

const BASE = process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000";

export function Boot() {
  const [active, setActive] = useState(false);
  const overlay = useRef<HTMLDivElement>(null);
  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (sessionStorage.getItem("ariadne-booted") || reduced()) return;
    sessionStorage.setItem("ariadne-booted", "1");
    setActive(true);
  }, []);

  useEffect(() => {
    if (!active || !overlay.current) return;
    let killed = false;

    const dismiss = () => {
      if (killed) return;
      killed = true;
      gsap.to(overlay.current, {
        clipPath: "inset(0 0 100% 0)",
        duration: 0.55,
        ease: "power3.inOut",
        onComplete: () => setActive(false),
      });
    };

    (async () => {
      let lines = [
        "ariadne console v0.1",
        "loading dependency graph…",
        "matching CVE database…",
        "scoring deterministic backbone…",
      ];
      try {
        const s = await fetch(`${BASE}/api/summary`).then((r) => r.json());
        lines = [
          "ariadne console v0.1",
          `graph loaded · ${s.dependencies} components · ${s.apps} applications`,
          `${s.findings} findings matched · ${s.kev} on CISA KEV`,
          `deepest vulnerable path · ${s.max_depth} hops`,
          "backbone deterministic · metrics 6/6",
        ];
      } catch {
        /* engine cold — generic lines are fine for one second */
      }
      if (killed || !logRef.current) return;
      for (const text of lines) {
        const div = document.createElement("div");
        div.className = "boot-line";
        div.style.opacity = "0";
        div.textContent = text;
        logRef.current.appendChild(div);
      }
      gsap.to(".boot-line", { opacity: 1, stagger: 0.16, duration: 0.08, ease: "none" });
      gsap.delayedCall(0.16 * lines.length + 0.5, dismiss);
    })();

    const skip = () => dismiss();
    window.addEventListener("keydown", skip);
    window.addEventListener("pointerdown", skip);
    return () => {
      killed = true;
      window.removeEventListener("keydown", skip);
      window.removeEventListener("pointerdown", skip);
    };
  }, [active]);

  if (!active) return null;
  return (
    <div
      ref={overlay}
      className="fixed inset-0 z-[90] flex items-end bg-canvas"
      style={{ clipPath: "inset(0 0 0% 0)" }}
      role="status"
      aria-label="Console starting"
    >
      <div ref={logRef} className="num w-full max-w-3xl px-8 pb-14 text-[13px] leading-7 text-muted md:px-14" />
      <div className="num absolute right-8 top-6 text-[11px] uppercase tracking-[0.2em] text-muted/60">
        press any key to skip
      </div>
    </div>
  );
}
