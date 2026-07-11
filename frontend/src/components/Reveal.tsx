"use client";
/** Scroll-reveal wrapper for server-rendered pages. Fades children up on first entry. */
import { useEffect, useRef } from "react";
import { gsap, reduced } from "@/lib/motion";

export function Reveal({ children, delay = 0, className }: { children: React.ReactNode; delay?: number; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (reduced() || !ref.current) return;
    const ctx = gsap.context(() => {
      gsap.from(ref.current, {
        y: 24,
        opacity: 0,
        duration: 0.6,
        delay,
        ease: "power2.out",
        scrollTrigger: { trigger: ref.current, start: "top 85%", once: true },
      });
    });
    return () => ctx.revert();
  }, [delay]);

  return (
    <div ref={ref} className={className}>
      {children}
    </div>
  );
}
