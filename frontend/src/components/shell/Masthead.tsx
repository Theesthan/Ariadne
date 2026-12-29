import Link from "next/link";
import { Suspense } from "react";
import { SearchBox, SearchBoxFallback } from "@/components/shell/SearchBox";
import type { Health } from "@/lib/api";

/**
 * The bar states what a reader needs before trusting anything below it: which dataset this is,
 * and whether the deterministic engine is answering with the published run. Both are words, not
 * a coloured dot on its own.
 */
export function Masthead({ health }: { health: Health | null }) {
  const engineUp = health !== null && health.engine !== false;
  const provenance = health?.provenance?.state;
  const engine = !engineUp
    ? { label: "Engine offline", tone: "var(--sev-4)", title: "The engine is not answering. No number in the console can be trusted." }
    : provenance === "divergent"
      ? { label: "Unpublished drift", tone: "var(--sev-2)", title: "The dataset changed since publication. Numbers are real but not attributable to the published run." }
      : provenance === "verified"
        ? { label: "Verified run", tone: "var(--ok)", title: "The engine is answering and what it serves matches the published run." }
        : { label: "Engine ready", tone: "var(--ok)", title: "The engine is answering." };

  return (
    <header className="fixed inset-x-0 top-0 z-30 flex h-[var(--topbar)] items-center gap-4 border-b border-rule bg-ink px-4 lg:px-0">
      <Link href="/" className="flex shrink-0 items-center gap-2.5 lg:w-[var(--shell)] lg:px-5">
        <span className="grid h-6 w-6 place-items-center rounded-[6px] bg-[var(--accent)]" aria-hidden>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2" strokeLinecap="round">
            <circle cx="6" cy="6" r="2" />
            <circle cx="18" cy="12" r="2" />
            <circle cx="8" cy="19" r="2" />
            <path d="M8 6h4a4 4 0 0 1 4 4M16.5 13.5 10 18" />
          </svg>
        </span>
        <span className="text-[16px] font-bold tracking-[-0.01em] text-paper">Ariadne</span>
      </Link>

      <Suspense fallback={<SearchBoxFallback />}>
        <SearchBox />
      </Suspense>

      <div className="ml-auto flex items-center gap-2 lg:pr-6">
        {health?.data ? (
          <span
            className="hidden h-7 items-center gap-1.5 rounded-full border border-rule bg-slab px-3 text-[12px] text-paper md:inline-flex"
            title="The dataset the engine is serving"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden className="text-paper-3">
              <ellipse cx="12" cy="6" rx="8" ry="3" />
              <path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6" />
            </svg>
            <span className="ident">{health.data}</span>
          </span>
        ) : null}
        <span
          className="inline-flex h-7 items-center gap-2 rounded-full border border-rule bg-slab px-3 text-[12px] text-paper"
          title={engine.title}
        >
          <span aria-hidden className="h-[7px] w-[7px] rounded-full" style={{ background: engine.tone }} />
          {engine.label}
        </span>
        {health?.posture?.ai_paused ? (
          <span
            className="hidden h-7 items-center rounded-full border border-rule px-3 text-[12px] text-paper-3 xl:inline-flex"
            title="The copilot is unavailable on this deployment. Every number comes from the deterministic engine and is unaffected."
          >
            Assistant paused
          </span>
        ) : null}
      </div>
    </header>
  );
}
