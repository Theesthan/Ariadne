"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { NAV, activeSection } from "@/components/shell/nav";

/** The sections below the sidebar's breakpoint: a strip, because five destinations fit. */
export function MobileNav() {
  const current = activeSection(usePathname() ?? "");
  return (
    <nav
      aria-label="Sections, compact"
      className="fixed inset-x-0 top-[var(--topbar)] z-20 flex gap-1 overflow-x-auto [scrollbar-width:none] border-b border-rule bg-ink px-3 py-2 lg:hidden"
    >
      {NAV.map((item) => {
        const on = item.href === current;
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={on ? "page" : undefined}
            className={`shrink-0 rounded-[var(--r-sm)] px-3 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
              on ? "bg-[var(--accent-soft)] text-paper" : "text-paper-3 hover:text-paper"
            }`}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
