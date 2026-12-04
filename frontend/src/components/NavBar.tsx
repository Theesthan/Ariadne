"use client";
/** The nav, rebuilt: full-bleed and quiet over the hero, then it detaches on scroll into a
 *  floating glass island (the Family/Linear school). A crimson-dot pill slides between routes,
 *  the wordmark draws its thread on hover, and ⌘K is a real button, not a hint. */
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { HealthBadge } from "@/components/HealthBadge";
import { gsap, reduced } from "@/lib/motion";

const NAV = [
  { href: "/dashboard", label: "Dashboard" },
  { href: "/contagion", label: "Contagion" },
  { href: "/reachability", label: "Reachability" },
  { href: "/remediation", label: "Remediation" },
  { href: "/report", label: "Report" },
];

export function NavBar() {
  const pathname = usePathname();
  const [scrolled, setScrolled] = useState(false);
  const listRef = useRef<HTMLElement>(null);
  const pill = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  // the active pill slides to the current route (and re-measures on resize / island toggle)
  useEffect(() => {
    const move = () => {
      const list = listRef.current;
      const el = list?.querySelector<HTMLAnchorElement>(`a[data-active="true"]`);
      if (!pill.current) return;
      if (!el || !list) {
        gsap.to(pill.current, { opacity: 0, duration: 0.15 });
        return;
      }
      const x = el.offsetLeft;
      const w = el.offsetWidth;
      if (reduced()) {
        gsap.set(pill.current, { x, width: w, opacity: 1 });
      } else {
        gsap.to(pill.current, { x, width: w, opacity: 1, duration: 0.35, ease: "power3.out" });
      }
    };
    move();
    window.addEventListener("resize", move);
    const t = setTimeout(move, 320); // after the island transition settles
    return () => {
      window.removeEventListener("resize", move);
      clearTimeout(t);
    };
  }, [pathname, scrolled]);

  return (
    <header className="fixed inset-x-0 top-0 z-30">
      <div
        className={`mx-auto flex items-center gap-8 transition-all duration-300 ${
          scrolled
            ? "glass mt-3 w-[min(64rem,calc(100%-2rem))] rounded-2xl px-5 py-2.5"
            : "w-full max-w-7xl border-b border-transparent bg-transparent px-6 py-4"
        }`}
        style={!scrolled ? { background: "linear-gradient(to bottom, color-mix(in srgb, var(--canvas) 85%, transparent), transparent)" } : undefined}
      >
        <Link href="/" className="group relative flex items-baseline gap-3">
          <span className="text-[16px] font-semibold tracking-[0.28em]">ARIADNE</span>
          <span className="hidden text-[11.5px] text-muted xl:inline">supply-chain risk intelligence</span>
          {/* the thread: draws under the wordmark on hover */}
          <span
            className="absolute -bottom-1 left-0 h-px w-0 transition-all duration-300 group-hover:w-[104px]"
            style={{ background: "var(--sev-critical)" }}
          />
        </Link>

        <nav ref={listRef} className="relative flex items-center gap-1" aria-label="Console">
          <span
            ref={pill}
            aria-hidden
            className="absolute left-0 top-0 h-full rounded-lg bg-raised/90 opacity-0"
            style={{ width: 0 }}
          />
          {NAV.map((n) => {
            const active = pathname === n.href || pathname.startsWith(n.href + "/") || (n.href === "/dashboard" && pathname.startsWith("/apps"));
            return (
              <Link
                key={n.href}
                href={n.href}
                data-active={active}
                className={`relative z-[1] flex items-center gap-2 rounded-lg px-3.5 py-2 text-[13.5px] transition-colors ${
                  active ? "text-text" : "text-muted hover:text-text"
                }`}
              >
                {active && (
                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: "var(--sev-critical)" }} />
                )}
                {n.label}
              </Link>
            );
          })}
        </nav>

        <div className="ml-auto flex items-center gap-4">
          <button
            onClick={() => window.dispatchEvent(new Event("ariadne-cmdk"))}
            className="num hidden items-center gap-2 rounded-lg border border-hairline bg-raised/60 px-2.5 py-1.5 text-[11.5px] text-muted transition-colors hover:border-accent hover:text-text md:flex"
            aria-label="Open command palette"
          >
            <span>⌘K</span>
            <span className="text-muted/70">search</span>
          </button>
          <span className="hidden sm:block">
            <HealthBadge />
          </span>
        </div>
      </div>
    </header>
  );
}
