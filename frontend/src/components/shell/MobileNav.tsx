"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

/**
 * Navigation below the sidebar's breakpoint.
 *
 * A horizontal strip rather than a hamburger: there are five destinations, they all fit, and a
 * menu that hides five things hides the product. The current one is marked by a filled pill and a
 * brighter ink, never by colour alone.
 */
const NAV = [
  { href: "/dashboard", label: "Exposure" },
  { href: "/contagion", label: "Blast radius" },
  { href: "/reachability", label: "Reachability" },
  { href: "/remediation", label: "Remediation" },
  { href: "/report", label: "Report" },
];

export function MobileNav() {
  const pathname = usePathname() ?? "";
  return (
    <nav
      aria-label="Console"
      className="sticky top-[var(--topbar)] z-10 flex gap-1.5 overflow-x-auto border-b border-rule bg-[#0b0f1acc] px-4 py-2 backdrop-blur lg:hidden"
    >
      {NAV.map((item) => {
        const active = pathname.startsWith(item.href);
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? "page" : undefined}
            className={`shrink-0 rounded-full px-3 py-1.5 text-[13px] transition-colors ${
              active ? "bg-[#ffffff14] text-paper" : "text-paper-2 hover:bg-[#ffffff08]"
            }`}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
