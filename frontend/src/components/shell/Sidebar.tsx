"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { NAV, activeSection } from "@/components/shell/nav";

/**
 * Persistent navigation. The current section is a filled row with brighter ink and a violet icon,
 * never a colour alone. The foot says what the reader is looking at: which data, and who made the
 * numbers.
 */
export function Sidebar({ synthetic }: { synthetic: boolean }) {
  const current = activeSection(usePathname() ?? "");
  return (
    <aside className="fixed bottom-0 left-0 top-[var(--topbar)] z-20 hidden w-[var(--shell)] flex-col border-r border-rule bg-ink px-3 py-4 lg:flex">
      <nav aria-label="Sections">
        <ul className="space-y-0.5">
          {NAV.map((item) => {
            const on = item.href === current;
            return (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={on ? "page" : undefined}
                  className={`flex items-center gap-2.5 rounded-[var(--r-sm)] px-2.5 py-2 text-[14px] font-medium transition-colors duration-150 ${
                    on ? "bg-[var(--accent-soft)] text-paper" : "text-paper-3 hover:bg-slab hover:text-paper"
                  }`}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    className={on ? "text-[var(--accent-text)]" : undefined}
                    aria-hidden
                  >
                    {item.icon}
                  </svg>
                  {item.label}
                </Link>
              </li>
            );
          })}
        </ul>
      </nav>
      <p className="mt-auto border-t border-rule px-2.5 pt-3 text-[12px] leading-relaxed text-paper-3">
        {synthetic ? "Sample data (synthetic)." : "Live data."} Every number comes from the
        deterministic engine.
      </p>
    </aside>
  );
}
