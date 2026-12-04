"use client";
/** The queue as a burndown, not a list: the top action is a command card, every action shows the
 *  cumulative share of removable risk it gets you to, and the rail on the left literally drains. */
import Link from "next/link";
import { useEffect, useMemo, useRef } from "react";
import { KevBadge } from "@/components/Chip";
import type { Action } from "@/lib/api";
import { countUp, gsap, reduced } from "@/lib/motion";

const KIND: Record<string, string> = {
  upgrade: "version bump",
  replace_license: "licence",
  refresh: "maintenance",
};

export function RemediationBoard({ actions }: { actions: Action[] }) {
  const root = useRef<HTMLDivElement>(null);
  const totalRef = useRef<HTMLSpanElement>(null);
  const total = useMemo(() => actions.reduce((s, a) => s + a.delta_risk, 0), [actions]);
  const cumulative = useMemo(() => {
    const totals: number[] = [];
    let run = 0;
    for (const a of actions) {
      run += a.delta_risk;
      totals.push(run);
    }
    return totals;
  }, [actions]);
  const [first, ...rest] = actions;
  const firstShare = total ? (first?.delta_risk ?? 0) / total : 0;
  const top3Share = total ? Math.round(((cumulative[2] ?? total) / total) * 100) : 0;

  useEffect(() => {
    countUp(totalRef.current, total, 1.1);
    if (reduced() || !root.current) return;
    const ctx = gsap.context(() => {
      gsap.from(".rq-card", { opacity: 0, y: 16, stagger: 0.05, duration: 0.35, ease: "power2.out" });
      gsap.from(".rq-cum", { scaleX: 0, transformOrigin: "left", stagger: 0.05, duration: 0.5, ease: "power2.out", delay: 0.2 });
    }, root);
    return () => ctx.revert();
  }, [actions, total]);

  if (!first) return <div className="panel p-6 text-[15px] text-muted">Nothing to fix. Enjoy it while it lasts.</div>;

  return (
    <div ref={root} className="flex flex-col gap-6">
      {/* the headline: what fixing everything is worth, and how front-loaded it is */}
      <div className="panel flex flex-wrap items-center gap-x-10 gap-y-4 px-7 py-5">
        <div>
          <span ref={totalRef} className="num text-4xl font-semibold" style={{ color: "var(--sev-critical)" }}>
            0
          </span>
          <p className="mt-1 text-[12px] uppercase tracking-[0.16em] text-muted">points of removable risk</p>
        </div>
        <div className="min-w-[220px] flex-1">
          <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-raised">
            {actions.slice(0, 12).map((a, i) => (
              <span
                key={i}
                className="rq-cum h-full border-r border-canvas/60 last:border-0"
                style={{
                  width: `${(a.delta_risk / total) * 100}%`,
                  background: i === 0 ? "var(--sev-critical)" : `color-mix(in srgb, var(--sev-critical) ${Math.max(15, 65 - i * 6)}%, var(--raised))`,
                }}
                title={`${a.library}: −${a.delta_risk.toFixed(0)}`}
              />
            ))}
          </div>
          <p className="num mt-2 text-[12px] text-muted">
            the first three actions remove {top3Share}% of it
          </p>
        </div>
      </div>

      {/* action №1: a command, not a row */}
      <article className="rq-card spot spot-critical relative overflow-hidden p-7">
        <div className="flex flex-wrap items-start gap-6">
          <div className="min-w-[280px] flex-1">
            <p className="num flex items-center gap-2.5 text-[11px] uppercase tracking-[0.2em]" style={{ color: "var(--sev-critical)" }}>
              <span className="live-dot relative h-1.5 w-1.5 rounded-full" style={{ background: "var(--sev-critical)", color: "var(--sev-critical)" }} />
              do this first
              {first.cves.includes("CVE-2021-44228") && <KevBadge />}
            </p>
            <h2 className="mt-3 text-2xl font-medium leading-snug">{first.action}</h2>
            <p className="num mt-3 text-[13.5px] text-muted">
              clears {first.clears.length} finding{first.clears.length > 1 ? "s" : ""} · {KIND[first.kind]} ·{" "}
              {first.cves.slice(0, 3).join(", ") || "no CVEs: legal exposure"}
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              {first.apps.map((a) => (
                <Link
                  key={a}
                  href={`/apps/${a}`}
                  data-cursor="TRACE"
                  className="num rounded-md border border-hairline bg-raised/70 px-2.5 py-1 text-[12.5px] text-muted transition-colors hover:border-accent hover:text-text"
                >
                  {a}
                </Link>
              ))}
            </div>
          </div>
          <div className="text-right">
            <div className="num text-6xl font-semibold leading-none" style={{ color: "var(--sev-critical)" }}>
              −{first.delta_risk.toFixed(0)}
            </div>
            <p className="mt-2 text-[11px] uppercase tracking-[0.16em] text-muted">
              {Math.round(firstShare * 100)}% of all removable risk
            </p>
          </div>
        </div>
      </article>

      {/* the rest: rank · action · burndown position */}
      <ol className="flex flex-col gap-2.5">
        {rest.map((a, i) => {
          const idx = i + 1;
          const pct = Math.round((cumulative[idx] / total) * 100);
          return (
            <li key={`${a.kind}-${a.library}-${idx}`} className="rq-card spot p-4">
              <div className="flex flex-wrap items-center gap-4">
                <span className="num w-7 text-center text-[15px] text-muted/70">{idx + 1}</span>
                <div className="min-w-[260px] flex-1">
                  <p className="text-[15px] leading-snug">{a.action}</p>
                  <p className="num mt-1 text-[12px] text-muted">
                    {KIND[a.kind]} · clears {a.clears.length} · {a.apps.join(", ")}
                    {a.cves.length > 0 && ` · ${a.cves.slice(0, 2).join(", ")}${a.cves.length > 2 ? " +" + (a.cves.length - 2) : ""}`}
                  </p>
                </div>
                <div className="flex items-center gap-5">
                  <div className="hidden w-36 md:block">
                    <div className="h-1 w-full overflow-hidden rounded-full bg-raised">
                      <div className="rq-cum h-full rounded-full" style={{ width: `${pct}%`, background: "color-mix(in srgb, var(--sev-critical) 55%, var(--raised))" }} />
                    </div>
                    <p className="num mt-1 text-right text-[10.5px] text-muted/70">{pct}% cleared by here</p>
                  </div>
                  <span className="num w-16 text-right text-xl font-semibold" style={{ color: "var(--sev-critical)" }}>
                    −{a.delta_risk.toFixed(0)}
                  </span>
                </div>
              </div>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
