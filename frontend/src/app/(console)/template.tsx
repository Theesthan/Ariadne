"use client";
/** Route-change wipe: each console view enters under a 400ms clip-path reveal — mode changes
 *  on hardware, not page loads. template.tsx remounts per navigation, which is the whole trick. */
import { useEffect, useRef } from "react";
import { gsap, reduced } from "@/lib/motion";

export default function ConsoleTemplate({ children }: { children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (reduced() || !ref.current) return;
    const tween = gsap.fromTo(
      ref.current,
      { clipPath: "inset(0 0 100% 0)", y: 14 },
      { clipPath: "inset(0 0 0% 0)", y: 0, duration: 0.42, ease: "power3.out", clearProps: "clipPath,transform" }
    );
    return () => {
      tween.kill();
    };
  }, []);

  return <div ref={ref}>{children}</div>;
}
