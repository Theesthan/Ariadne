"use client";
import Link from "next/link";
import { useEffect, useRef } from "react";
import { SEV_COLOR, type AppRisk, type RiskStatus } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";

const STATUS_SEV: Record<string, keyof typeof SEV_COLOR> = {
  vulnerable: "critical",
  transitive_vuln: "high",
  license_conflict: "medium",
  unmaintained: "low",
  clean: "none",
};
const ORDER: RiskStatus[] = ["vulnerable", "transitive_vuln", "license_conflict", "unmaintained", "clean"];

function scoreColor(s: number) {
  return SEV_COLOR[s >= 85 ? "critical" : s >= 65 ? "high" : s >= 40 ? "medium" : s >= 15 ? "low" : "none"];
}

/** Scanline sweep + row stagger: loading the portfolio should feel like a security scan. */
export function AppTable({ apps }: { apps: AppRisk[] }) {
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (reduced() || !root.current) return;
    const ctx = gsap.context(() => {
      gsap
        .timeline()
        .fromTo(".scanline", { yPercent: -10, opacity: 0.9 }, { yPercent: 1000, opacity: 0, duration: 0.75, ease: "none" })
        .from(".app-row", { opacity: 0, x: -14, stagger: 0.05, duration: 0.28, ease: "power2.out" }, "<0.08")
        .from(".sev-seg", { scaleX: 0, transformOrigin: "left", stagger: 0.015, duration: 0.3 }, "<");
    }, root);
    return () => ctx.revert();
  }, [apps]);

  return (
    <div ref={root} className="panel relative overflow-hidden">
      <div className="scanline pointer-events-none absolute inset-x-0 top-0 h-16 bg-gradient-to-b from-accent/20 to-transparent" />
      <table className="w-full text-[15px]">
        <thead>
          <tr className="border-b border-hairline text-left text-[12px] uppercase tracking-[0.14em] text-muted">
            <th className="px-5 py-3.5 font-medium">Application</th>
            <th className="px-5 py-3.5 font-medium">Criticality</th>
            <th className="px-5 py-3.5 font-medium">Exposure</th>
            <th className="px-5 py-3.5 font-medium">Top finding</th>
            <th className="px-5 py-3.5 text-right font-medium">Risk</th>
          </tr>
        </thead>
        <tbody>
          {apps.map((a) => {
            const total = Object.values(a.counts).reduce((x, y) => x + (y ?? 0), 0) || 1;
            return (
              <tr key={a.app_id} data-cursor="TRACE" className="app-row border-b border-hairline/60 last:border-0 hover:bg-raised/60">
                <td className="px-5 py-4">
                  <Link href={`/apps/${a.app_id}`} className="hover:text-accent">
                    <div className="font-medium">{a.name}</div>
                    <div className="num mt-0.5 text-[12.5px] text-muted">{a.app_id} · {a.owner}</div>
                  </Link>
                </td>
                <td className="px-5 py-4 text-muted">{a.business_criticality}</td>
                <td className="px-5 py-4">
                  <div className="sev-bar flex h-2 w-44 overflow-hidden rounded-full bg-raised">
                    {ORDER.map((s) => {
                      const n = a.counts[s] ?? 0;
                      if (!n) return null;
                      return (
                        <span
                          key={s}
                          className="sev-seg h-full"
                          style={{ width: `${(n / total) * 100}%`, background: SEV_COLOR[STATUS_SEV[s]] }}
                          title={`${s}: ${n}`}
                        />
                      );
                    })}
                  </div>
                  <div className="num mt-1.5 text-[12.5px] text-muted">
                    {(a.counts.vulnerable ?? 0) + (a.counts.transitive_vuln ?? 0)} vulns ·{" "}
                    {a.counts.license_conflict ?? 0} licence · {a.counts.unmaintained ?? 0} stale
                  </div>
                </td>
                <td className="num px-5 py-4 text-[13.5px] text-muted">{a.top_finding ?? "—"}</td>
                <td className="px-5 py-4 text-right">
                  <span className="num text-2xl font-semibold" style={{ color: scoreColor(a.risk_score) }}>
                    {a.risk_score.toFixed(0)}
                  </span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
