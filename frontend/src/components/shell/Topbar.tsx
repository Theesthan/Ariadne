"use client";

import { useEffect, useState } from "react";
import { MobileNav } from "@/components/shell/MobileNav";
import { api, type Health } from "@/lib/api";

/**
 * The bar states two things a reader needs before trusting anything below it: whether the
 * deterministic engine is answering, and whether what it serves can be traced to the published
 * run. Both are words, not a coloured dot on its own.
 */
export function Topbar({ title, children }: { title: string; children?: React.ReactNode }) {
  const [health, setHealth] = useState<Health | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    api
      .health()
      .then((h) => live && setHealth(h))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, []);

  const engineUp = health ? health.engine !== false : !failed;
  const provenance = health?.provenance?.state;
  const paused = health?.posture?.ai_paused === true;

  return (
    <>
    <header className="sticky top-0 z-20 flex h-[var(--topbar)] items-center gap-4 border-b border-rule bg-[#0b0f1acc] px-5 backdrop-blur lg:px-7">
      <h1 className="font-display truncate text-[17px] font-semibold">{title}</h1>

      <div className="ml-auto flex items-center gap-2.5">
        {children}

        <span
          className="hidden items-center gap-2 rounded-full border border-rule px-2.5 py-1 text-[12px] text-paper-2 sm:inline-flex"
          title={
            health === null && !failed
              ? "Checking whether the deterministic engine is answering."
              : !engineUp
                ? "The engine is not answering. No number on this page can be trusted."
                : provenance === "divergent"
                  ? "The dataset changed since publication. Numbers are real but not attributable to the published run."
                  : "The engine is answering and what it serves matches the published run."
          }
        >
          <span
            aria-hidden
            className="h-1.5 w-1.5 rounded-full"
            style={{
              background: !engineUp
                ? "var(--sev-4)"
                : provenance === "divergent"
                  ? "var(--sev-2)"
                  : "var(--series-3)",
            }}
          />
          {health === null && !failed
            ? "Checking engine"
            : !engineUp
              ? "Engine offline"
              : provenance === "divergent"
                ? "Unpublished drift"
                : "Engine ready"}
        </span>

        {paused ? (
          <span
            className="hidden rounded-full border border-rule px-2.5 py-1 text-[12px] text-paper-3 md:inline-flex"
            title="The copilot is unavailable on this deployment. Every number comes from the deterministic engine and is unaffected."
          >
            Assistant paused
          </span>
        ) : null}
      </div>
    </header>
    <MobileNav />
    </>
  );
}
