"use client";

/**
 * Pick a component, see everything it reaches.
 *
 * The list is ranked by how many applications a single upgrade would clear, because that is the
 * question a person actually arrives with. Selecting a target fetches its resolved paths and hands
 * them to the graph; nothing is simulated.
 */
import { useEffect, useMemo, useState } from "react";
import { BlastRadius } from "@/components/charts/BlastRadius";
import { Panel, PanelHead, SeverityMark, Skeleton, severityOf } from "@/components/ui/primitives";
import { api, type AppRisk, type Contagion, type ContagionTarget } from "@/lib/api";

export function ContagionBoard({
  targets,
  apps,
}: {
  targets: ContagionTarget[];
  apps: AppRisk[];
}) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(targets[0]?.target ?? "");
  // The fetch result carries the target it belongs to, so switching selection does not need a
  // reset pass: anything from the previous target is simply not the current one, and the loading
  // state falls out of that rather than being assigned.
  const [result, setResult] = useState<{ target: string; data: Contagion | null; failed: boolean } | null>(
    null,
  );

  const appNames = useMemo(
    () => new Map(apps.map((a) => [a.app_id, a.name] as const)),
    [apps],
  );

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    const ranked = [...targets].sort(
      (a, b) => b.apps.length - a.apps.length || b.total_risk - a.total_risk,
    );
    return q ? ranked.filter((t) => t.target.toLowerCase().includes(q)) : ranked;
  }, [targets, query]);

  useEffect(() => {
    if (!selected) return;
    let live = true;
    api
      .contagion(selected)
      .then((d) => live && setResult({ target: selected, data: d, failed: false }))
      .catch(() => live && setResult({ target: selected, data: null, failed: true }));
    return () => {
      live = false;
    };
  }, [selected]);

  const current = targets.find((t) => t.target === selected);
  const fresh = result?.target === selected ? result : null;
  const data = fresh?.data ?? null;
  const failed = fresh?.failed ?? false;

  return (
    <div className="grid items-start gap-5 lg:grid-cols-[320px_minmax(0,1fr)]">
      <Panel className="flex max-h-[76vh] flex-col overflow-hidden">
        <div className="p-4 pb-3">
          <label htmlFor="target-search" className="sr-only">
            Search components
          </label>
          <input
            id="target-search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={`Search ${targets.length} components`}
            className="h-9 w-full rounded-[var(--r-sm)] border border-rule bg-[#ffffff05] px-3 text-[13px] text-paper placeholder:text-paper-3 focus:border-[var(--accent)] focus:outline-none"
          />
        </div>

        <ul className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
          {shown.map((t) => {
            const on = t.target === selected;
            return (
              <li key={t.target}>
                <button
                  type="button"
                  onClick={() => setSelected(t.target)}
                  aria-current={on ? "true" : undefined}
                  className={`w-full rounded-[var(--r-sm)] px-3 py-2.5 text-left transition-colors ${
                    on ? "bg-[#ffffff0d]" : "hover:bg-[#ffffff07]"
                  }`}
                >
                  <span className="flex items-baseline justify-between gap-2">
                    <span className="ident truncate text-[13px] text-paper">{t.target}</span>
                    <span className="tabular shrink-0 text-[12px] text-paper-2">
                      {t.apps.length} {t.apps.length === 1 ? "app" : "apps"}
                    </span>
                  </span>
                  <span className="mt-1.5 flex items-center gap-2">
                    <span className="relative block h-1 flex-1 rounded-full bg-[#ffffff0a]">
                      <span
                        className="absolute inset-y-0 left-0 rounded-full"
                        style={{
                          width: `${(t.apps.length / Math.max(...targets.map((x) => x.apps.length))) * 100}%`,
                          background: t.kev ? "var(--sev-4)" : "var(--sev-2)",
                        }}
                      />
                    </span>
                    {t.kev ? (
                      <span className="shrink-0 text-[11px]" style={{ color: "var(--sev-4)" }}>
                        exploited
                      </span>
                    ) : null}
                  </span>
                </button>
              </li>
            );
          })}
          {shown.length === 0 ? (
            <li className="px-3 py-6 text-center text-[13px] text-paper-3">
              Nothing matches that name.
            </li>
          ) : null}
        </ul>
      </Panel>

      <Panel className="min-w-0">
        <PanelHead
          title={current?.target ?? "Select a component"}
          hint={
            current
              ? `${current.cves.length} ${current.cves.length === 1 ? "advisory" : "advisories"}, ${current.apps.length} applications affected`
              : undefined
          }
        >
          {current ? (
            <span className="flex items-center gap-3">
              {data ? <SeverityMark severity={severityOf(data.worst_severity)} /> : null}
              {current.kev ? (
                <span
                  className="rounded-full px-2.5 py-1 text-[11.5px]"
                  style={{ background: "#ff8a8e1f", color: "var(--sev-4)" }}
                >
                  Exploited in the wild
                </span>
              ) : null}
            </span>
          ) : null}
        </PanelHead>

        {failed ? (
          <p className="px-5 pb-5 text-[13px] text-paper-2">
            The engine did not return paths for this component. Reload, or pick another.
          </p>
        ) : data ? (
          <BlastRadius data={data} appNames={appNames} />
        ) : (
          <div className="space-y-3 px-5 pb-5">
            <Skeleton className="h-6 w-56" />
            <Skeleton className="h-[260px] w-full" />
          </div>
        )}

        {data && current ? (
          <div className="grid gap-px border-t border-rule bg-rule sm:grid-cols-3">
            {[
              { label: "Advisories", value: current.cves.join(", ") || "none" },
              { label: "Applications reached", value: String(current.apps.length) },
              { label: "Risk removed by upgrading", value: String(Math.round(current.total_risk)) },
            ].map((cell) => (
              <div key={cell.label} className="bg-slab px-5 py-3.5">
                <div className="text-[12px] text-paper-3">{cell.label}</div>
                <div className="ident mt-1 truncate text-[13px] text-paper">{cell.value}</div>
              </div>
            ))}
          </div>
        ) : null}
      </Panel>
    </div>
  );
}
