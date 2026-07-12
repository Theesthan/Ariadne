"use client";
/** ⌘K — the console's one glass surface. Search applications, vulnerable components and CVEs;
 *  jump to an app, detonate a component in Contagion, or hand the query to the copilot. */
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type AppRisk, type ContagionTarget } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";

type Item = {
  key: string;
  kind: "app" | "component" | "cve" | "ask";
  label: string;
  hint: string;
  href: string;
  kev?: boolean;
};

export function CommandK() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [data, setData] = useState<{ apps: AppRisk[]; targets: ContagionTarget[] }>({ apps: [], targets: [] });
  const input = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const router = useRouter();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      }
      if (e.key === "Escape") setOpen(false);
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("ariadne-cmdk", onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("ariadne-cmdk", onOpen);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setCursor(0);
    Promise.all([api.apps(), api.contagionTargets(40)])
      .then(([apps, targets]) => setData({ apps, targets }))
      .catch(() => undefined);
    requestAnimationFrame(() => input.current?.focus());
    if (!reduced() && box.current) {
      gsap.fromTo(
        box.current,
        { y: 14, opacity: 0, scale: 0.985 },
        { y: 0, opacity: 1, scale: 1, duration: 0.22, ease: "power3.out" }
      );
    }
  }, [open]);

  const items = useMemo<Item[]>(() => {
    const q = query.trim().toLowerCase();
    const apps: Item[] = data.apps.map((a) => ({
      key: a.app_id,
      kind: "app",
      label: `${a.name}`,
      hint: `${a.app_id} · risk ${a.risk_score.toFixed(0)} · ${a.business_criticality}`,
      href: `/apps/${a.app_id}`,
    }));
    const comps: Item[] = data.targets.map((t) => ({
      key: `lib-${t.target}`,
      kind: "component",
      label: t.target,
      hint: `${t.apps.length} app(s) exposed · detonate in contagion`,
      href: `/contagion?target=${encodeURIComponent(t.target)}`,
      kev: t.kev,
    }));
    const cves: Item[] = data.targets.flatMap((t) =>
      t.cves.map((c) => ({
        key: `${c}-${t.target}`,
        kind: "cve" as const,
        label: c,
        hint: `${t.target} · ${t.apps.length} app(s)`,
        href: `/contagion?target=${encodeURIComponent(t.target)}`,
        kev: t.kev,
      }))
    );
    const all = [...apps, ...comps, ...cves];
    const filtered = q ? all.filter((i) => `${i.label} ${i.hint}`.toLowerCase().includes(q)) : all.slice(0, 9);
    if (q.length > 2) {
      filtered.push({
        key: "ask",
        kind: "ask",
        label: `Ask Ariadne: “${query.trim()}”`,
        hint: "answers or acts — opens the dock",
        href: `ask:${query.trim()}`,
      });
    }
    return filtered.slice(0, 10);
  }, [query, data]);

  const go = useCallback(
    (item: Item | undefined) => {
      if (!item) return;
      setOpen(false);
      if (item.href.startsWith("ask:")) {
        window.dispatchEvent(new CustomEvent("ariadne-ask", { detail: item.href.slice(4) }));
        return;
      }
      router.push(item.href);
    },
    [router]
  );

  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-[85] flex items-start justify-center bg-canvas/60 px-4 pt-[16vh] backdrop-blur-[3px]"
      onClick={() => setOpen(false)}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div ref={box} className="glass w-full max-w-xl overflow-hidden" onClick={(e) => e.stopPropagation()}>
        <input
          ref={input}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setCursor(0);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setCursor((c) => Math.min(items.length - 1, c + 1));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setCursor((c) => Math.max(0, c - 1));
            } else if (e.key === "Enter") {
              go(items[cursor]);
            }
          }}
          placeholder="Search apps, components, CVEs — or ask anything…"
          className="num w-full border-b border-hairline/70 bg-transparent px-5 py-4 text-[15px] outline-none placeholder:text-muted/60"
          aria-label="Search the console"
        />
        <ul className="max-h-[46vh] overflow-y-auto py-1.5">
          {items.length === 0 && <li className="px-5 py-4 text-[14px] text-muted">Nothing matches.</li>}
          {items.map((item, i) => (
            <li key={item.key}>
              <button
                onClick={() => go(item)}
                onPointerEnter={() => setCursor(i)}
                className={`flex w-full items-center gap-3 px-5 py-3 text-left transition-colors ${
                  i === cursor ? "bg-raised/80" : ""
                }`}
              >
                <span className="num w-[86px] shrink-0 text-[10.5px] uppercase tracking-[0.16em] text-muted/70">
                  {item.kind}
                </span>
                <span className="num flex-1 truncate text-[14px]">{item.label}</span>
                {item.kev && (
                  <span className="num text-[10px] font-bold" style={{ color: "var(--sev-critical)" }}>
                    KEV
                  </span>
                )}
                <span className="hidden truncate text-[12px] text-muted sm:inline">{item.hint}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="num flex items-center gap-4 border-t border-hairline/70 px-5 py-2.5 text-[11px] text-muted/70">
          <span>↑↓ navigate</span>
          <span>↵ open</span>
          <span>esc close</span>
        </div>
      </div>
    </div>
  );
}
