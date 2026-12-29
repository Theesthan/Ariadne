"use client";

/**
 * Pick a component, see everything it reaches.
 *
 * The list keeps the engine's ranking (known exploited first, then how many applications one
 * upgrade clears, then risk), the same order the dashboard shows. The selected component's paths
 * arrive with the page; selecting another fetches its paths and writes `?target=` into the URL,
 * so what is on screen is always a link someone else can open. Nothing is simulated.
 */
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { BlastRadius } from "@/components/charts/BlastRadius";
import { Panel, PanelHead, SeverityMark, Skeleton, Tag, severityOf } from "@/components/ui/primitives";
import { api, type AppRisk, type Contagion, type ContagionTarget } from "@/lib/api";

type Loaded = { data: Contagion | null; failed: boolean };

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function ContagionBoard({
  targets,
  apps,
  initialTarget,
  initial,
}: {
  targets: ContagionTarget[];
  apps: AppRisk[];
  initialTarget: string;
  initial: Contagion | null;
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(initialTarget);
  // Results are kept per target, so going back to a component is instant and a late answer for a
  // component no longer selected cannot overwrite the current one.
  const [results, setResults] = useState<Record<string, Loaded>>(() =>
    initial ? { [initialTarget]: { data: initial, failed: false } } : {},
  );

  const appNames = useMemo(() => new Map(apps.map((a) => [a.app_id, a.name] as const)), [apps]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? targets.filter((t) => t.target.toLowerCase().includes(q)) : targets;
  }, [targets, query]);

  useEffect(() => {
    if (!selected || results[selected]) return;
    let live = true;
    api
      .contagion(selected)
      .then((d) => live && setResults((r) => ({ ...r, [selected]: { data: d, failed: false } })))
      .catch(() => live && setResults((r) => ({ ...r, [selected]: { data: null, failed: true } })));
    return () => {
      live = false;
    };
  }, [selected, results]);

  const select = (target: string) => {
    setSelected(target);
    // The native history call is folded into the Next router: the URL becomes shareable without a
    // server round trip and without moving the scroll position.
    const params = new URLSearchParams(window.location.search);
    params.set("target", target);
    window.history.replaceState(null, "", `${window.location.pathname}?${params.toString()}`);
  };

  const current = targets.find((t) => t.target === selected);
  const loaded = results[selected];
  const data = loaded?.data ?? null;

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
      <Panel className="flex max-h-[70vh] flex-col overflow-hidden lg:sticky lg:top-[calc(var(--topbar)+16px)] lg:max-h-[calc(100vh-var(--topbar)-32px)]">
        <div className="px-3 pt-3 pb-2">
          <label htmlFor="target-search" className="sr-only">
            Search vulnerable components
          </label>
          <input
            id="target-search"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={`Search ${plural(targets.length, "component")}`}
            autoComplete="off"
            className="h-8 w-full rounded-[var(--r-sm)] border border-rule bg-ink px-3 text-[13px] text-paper transition-colors duration-150 placeholder:text-paper-3 focus:border-accent focus:outline-none"
          />
        </div>

        <ul className="min-h-0 flex-1 overflow-y-auto px-2 pb-2" aria-label="Vulnerable components">
          {shown.map((t) => {
            const on = t.target === selected;
            return (
              <li key={t.target}>
                <button
                  type="button"
                  onClick={() => select(t.target)}
                  aria-current={on ? "true" : undefined}
                  className={`w-full rounded-[var(--r-sm)] px-2.5 py-2 text-left transition-colors duration-150 ${
                    on ? "bg-[var(--accent-soft)]" : "hover:bg-slab-2"
                  }`}
                >
                  <span className="flex items-center gap-2">
                    <span className="ident min-w-0 flex-1 truncate text-[13px] text-paper">{t.target}</span>
                    {t.kev ? <Tag kind="kev" /> : null}
                  </span>
                  <span className="mt-0.5 flex items-baseline justify-between gap-2 text-[12px] text-paper-3">
                    <span className="ident min-w-0 truncate">
                      {t.cves.length === 1 ? t.cves[0] : plural(t.cves.length, "CVE")}
                    </span>
                    <span className={`tabular shrink-0 ${t.apps.length > 1 ? "text-paper-2" : ""}`}>
                      on {plural(t.apps.length, "app")}
                    </span>
                  </span>
                </button>
              </li>
            );
          })}
          {shown.length === 0 ? (
            <li className="px-3 py-6 text-center text-[13px] text-paper-3">No component matches that name.</li>
          ) : null}
        </ul>
      </Panel>

      <Panel className="min-w-0">
        <PanelHead
          title={current?.target ?? selected}
          hint={
            current
              ? `${plural(current.cves.length, "advisory", "advisories")} in ${plural(current.apps.length, "application")}`
              : undefined
          }
        >
          {current ? (
            <span className="flex items-center gap-3">
              {data ? <SeverityMark severity={severityOf(data.worst_severity)} /> : null}
              {current.kev ? <Tag kind="kev" /> : null}
            </span>
          ) : null}
        </PanelHead>

        {loaded?.failed ? (
          <p className="px-4 pb-4 text-[13px] text-paper-2">
            The engine did not return paths for this component. Reload, or pick another.
          </p>
        ) : data ? (
          <BlastRadius key={selected} data={data} appNames={appNames} />
        ) : (
          <div className="space-y-3 px-4 pb-4" aria-busy="true">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-[260px] w-full" />
          </div>
        )}

        {data && current ? (
          <dl className="grid gap-px border-t border-rule bg-rule sm:grid-cols-3">
            <div className="bg-slab px-4 py-3">
              <dt className="text-[12px] text-paper-3">Advisories</dt>
              <dd className="ident mt-1 text-[13px] leading-relaxed text-paper">{current.cves.join(", ") || "none"}</dd>
            </div>
            <div className="bg-slab px-4 py-3">
              <dt className="text-[12px] text-paper-3">Applications reached</dt>
              <dd className="mt-1 text-[13px] leading-relaxed">
                {current.apps.map((id, i) => (
                  <span key={id}>
                    {i > 0 ? ", " : null}
                    <Link href={`/apps/${id}`} className="font-medium text-accent-text hover:underline">
                      {appNames.get(id) ?? id}
                    </Link>
                  </span>
                ))}
              </dd>
            </div>
            <div className="bg-slab px-4 py-3">
              <dt className="text-[12px] text-paper-3">Combined risk of its advisory findings</dt>
              <dd className="tabular mt-1 text-[13px] font-semibold text-paper">{Math.round(current.total_risk)}</dd>
            </div>
          </dl>
        ) : null}
      </Panel>
    </div>
  );
}
