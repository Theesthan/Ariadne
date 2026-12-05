"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

/**
 * Persistent navigation. A console is somewhere people stay, so the destinations stay on screen
 * rather than hiding behind a menu, and the current one is marked by a filled rail and a brighter
 * ink rather than by colour alone.
 *
 * The glyphs are drawn from the product's own vocabulary (a graph, a path, a patch) rather than a
 * generic icon set, which is why they are inline paths and not a dependency.
 */
const NAV = [
  {
    href: "/dashboard",
    label: "Exposure",
    hint: "Where risk sits",
    icon: (
      <>
        <circle cx="5" cy="5" r="2" />
        <circle cx="13" cy="4" r="2" />
        <circle cx="9" cy="13" r="2" />
        <path d="M5 7v2.5a1.5 1.5 0 0 0 1.5 1.5h1M13 6v3.5a1.5 1.5 0 0 1-1.5 1.5h-1" />
      </>
    ),
  },
  {
    href: "/contagion",
    label: "Blast radius",
    hint: "What one CVE touches",
    icon: (
      <>
        <circle cx="9" cy="9" r="2.2" />
        <circle cx="9" cy="9" r="5.5" opacity="0.5" />
        <circle cx="9" cy="9" r="8" opacity="0.25" />
      </>
    ),
  },
  {
    href: "/reachability",
    label: "Reachability",
    hint: "Does the code call it",
    icon: (
      <>
        <path d="M3 13.5c3 0 3-9 6-9s3 9 6 9" />
        <circle cx="3" cy="13.5" r="1.6" />
        <circle cx="15" cy="13.5" r="1.6" />
      </>
    ),
  },
  {
    href: "/remediation",
    label: "Remediation",
    hint: "The fix queue",
    icon: (
      <>
        <path d="M4 9.5 7.5 13 14 5.5" />
      </>
    ),
  },
  {
    href: "/report",
    label: "Report",
    hint: "Evidence for an auditor",
    icon: (
      <>
        <path d="M5 3h5l3 3v9a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Z" />
        <path d="M10 3v3h3" />
      </>
    ),
  },
];

export function Sidebar() {
  const pathname = usePathname() ?? "";

  return (
    <nav
      aria-label="Console"
      className="fixed inset-y-0 left-0 z-30 hidden w-[var(--shell)] flex-col border-r border-rule bg-[#0d121c] lg:flex"
    >
      <Link
        href="/"
        className="flex h-[var(--topbar)] items-center gap-2.5 border-b border-rule px-5 text-paper"
      >
        <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden>
          <path
            d="M10 2.5 3 17h3.1l1.3-3h5.2l1.3 3H17L10 2.5Zm0 5.2 1.7 4H8.3l1.7-4Z"
            fill="currentColor"
          />
        </svg>
        <span className="font-display text-[16px] font-semibold tracking-[-0.02em]">Ariadne</span>
      </Link>

      <ul className="flex-1 space-y-0.5 p-3">
        {NAV.map((item) => {
          const active = pathname.startsWith(item.href);
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`group relative flex items-start gap-3 rounded-[var(--r-md)] px-3 py-2.5 transition-colors ${
                  active ? "bg-[#ffffff0d] text-paper" : "text-paper-2 hover:bg-[#ffffff07] hover:text-paper"
                }`}
              >
                <span
                  aria-hidden
                  className={`absolute left-0 top-1/2 h-5 w-[2px] -translate-y-1/2 rounded-full transition-colors ${
                    active ? "bg-[var(--accent)]" : "bg-transparent"
                  }`}
                />
                <svg
                  width="18"
                  height="18"
                  viewBox="0 0 18 18"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinecap="round"
                  className={`mt-px shrink-0 ${active ? "text-[var(--accent)]" : "text-paper-3"}`}
                  aria-hidden
                >
                  {item.icon}
                </svg>
                <span className="min-w-0">
                  <span className="block text-[13.5px] leading-tight font-medium">{item.label}</span>
                  <span className="mt-0.5 block text-[11.5px] leading-tight text-paper-3">
                    {item.hint}
                  </span>
                </span>
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
