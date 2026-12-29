"use client";

import Form from "next/form";
import { useSearchParams } from "next/navigation";
import { useEffect, useRef } from "react";

const PLACEHOLDER = "Search applications, components, CVEs";

function Field({ value, inputRef }: { value?: string; inputRef?: React.Ref<HTMLInputElement> }) {
  return (
    <Form
      action="/dashboard"
      role="search"
      className="hidden h-[34px] w-full max-w-[440px] items-center gap-2 rounded-[var(--r-md)] border border-rule bg-slab px-3 text-paper-3 focus-within:border-[var(--accent)] sm:flex"
    >
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden>
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-4-4" />
      </svg>
      <label htmlFor="console-search" className="sr-only">
        {PLACEHOLDER}
      </label>
      <input
        ref={inputRef}
        id="console-search"
        name="q"
        type="search"
        defaultValue={value}
        placeholder={PLACEHOLDER}
        autoComplete="off"
        className="h-full min-w-0 flex-1 bg-transparent text-[13px] text-paper outline-none [&::-webkit-search-cancel-button]:hidden"
      />
      <kbd className="ident rounded-[4px] border border-rule px-1.5 text-[11px] leading-[18px] text-paper-3" aria-hidden>
        /
      </kbd>
    </Form>
  );
}

/**
 * Global search. A plain GET to the Exposure page, so a search is a URL that can be shared and the
 * results are filtered on the server. Slash focuses it from anywhere, as in every console that has
 * a search box worth the name.
 */
export function SearchBox() {
  const params = useSearchParams();
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable);
      if (e.key === "/" && !typing) {
        e.preventDefault();
        ref.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return <Field value={params.get("q") ?? undefined} inputRef={ref} />;
}

export function SearchBoxFallback() {
  return <Field />;
}
