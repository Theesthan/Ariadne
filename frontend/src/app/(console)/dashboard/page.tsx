import Link from "next/link";
import { AppTable } from "@/components/AppTable";
import { Reveal } from "@/components/Reveal";
import { RiskGauge } from "@/components/RiskGauge";
import { Upload } from "@/components/Upload";
import { api, type Action, type AppRisk } from "@/lib/api";

export const dynamic = "force-dynamic";

type Summary = {
  apps: number;
  dependencies: number;
  findings: number;
  kev: number;
  critical: number;
  transitive: number;
  license_conflicts: number;
  unmaintained: number;
  exploitable: number;
  portfolio_risk: number;
  max_depth: number;
};

async function fetchSummary(): Promise<Summary> {
  const res = await fetch(`${process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000"}/api/summary`, {
    cache: "no-store",
  });
  if (!res.ok) throw new Error("summary failed");
  return res.json();
}

function Kpi({ label, value, hint, tone }: { label: string; value: string | number; hint?: string; tone?: string }) {
  return (
    <div className="spot h-full px-5 py-4">
      <div className="text-[11px] uppercase tracking-[0.18em] text-muted">{label}</div>
      <div className="num mt-1.5 text-3xl font-semibold" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      {hint && <div className="mt-1 text-[12.5px] text-muted">{hint}</div>}
    </div>
  );
}

export default async function Portfolio() {
  let apps: AppRisk[];
  let s: Summary;
  let actions: Action[] = [];
  try {
    [apps, s, actions] = await Promise.all([api.apps(), fetchSummary(), api.remediation(1)]);
  } catch {
    return (
      <div className="panel p-6 text-[15px] text-muted">
        Engine offline. Start it with{" "}
        <code className="num text-text">uvicorn app.main:app --port 8000 --app-dir backend</code>.
      </div>
    );
  }
  const top = actions[0];

  return (
    <div className="flex flex-col gap-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="eyebrow scramble">Console</p>
          <h1 className="display mt-2 text-3xl font-light md:text-4xl">Portfolio exposure</h1>
          <p className="mt-2 text-[15px] text-muted">
            {s.dependencies} components across {s.apps} applications · deepest vulnerable path{" "}
            <span className="num text-text">{s.max_depth} hops</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Upload />
          <Link
            href="/contagion"
            className="rounded-md border border-hairline bg-raised px-3.5 py-2.5 text-[13px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text"
          >
            Open contagion view →
          </Link>
        </div>
      </header>

      <section className="grid gap-4 lg:grid-cols-[300px_1fr]">
        <Reveal className="panel flex flex-col items-center justify-center gap-2 px-6 py-8">
          <RiskGauge score={s.portfolio_risk} size={190} label="portfolio risk" />
          <p className="text-center text-[13px] leading-relaxed text-muted">
            mean of {s.apps} application scores —<br />
            worst finding dominates each
          </p>
        </Reveal>

        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
            <Reveal delay={0.05}>
              <Kpi label="Findings" value={s.findings} hint={`of ${s.dependencies} deps`} />
            </Reveal>
            <Reveal delay={0.1}>
              <Kpi label="KEV" value={s.kev} tone="var(--sev-critical)" hint="actively exploited" />
            </Reveal>
            <Reveal delay={0.15}>
              <Kpi label="EPSS ≥ 0.088" value={s.exploitable} tone="var(--sev-high)" hint="act-now threshold" />
            </Reveal>
            <Reveal delay={0.2}>
              <Kpi label="Transitive" value={s.transitive} tone="var(--sev-high)" hint="not in your lockfile" />
            </Reveal>
            <Reveal delay={0.25}>
              <Kpi label="Licence" value={s.license_conflicts} tone="var(--sev-medium)" hint="copyleft in proprietary" />
            </Reveal>
          </div>

          {top && (
            <Reveal delay={0.15}>
              <Link
                href="/remediation"
                className="spot spot-critical group flex flex-wrap items-center gap-5 px-6 py-5" data-cursor="FIX"
              >
                <div className="min-w-[240px] flex-1">
                  <p className="text-[11px] uppercase tracking-[0.18em] text-muted">Next best action</p>
                  <p className="mt-1.5 text-[16px] leading-snug">{top.action}</p>
                  <p className="num mt-1.5 text-[13px] text-muted">
                    clears {top.clears.length} finding{top.clears.length > 1 ? "s" : ""} across{" "}
                    {top.apps.join(", ")}
                  </p>
                </div>
                <div className="text-right">
                  <div className="num text-4xl font-semibold" style={{ color: "var(--sev-critical)" }}>
                    −{top.delta_risk.toFixed(0)}
                  </div>
                  <div className="text-[11px] uppercase tracking-wider text-muted">risk removed</div>
                </div>
                <span className="num text-[13px] text-accent opacity-0 transition-opacity group-hover:opacity-100">
                  queue →
                </span>
              </Link>
            </Reveal>
          )}
        </div>
      </section>

      <section>
        <h2 className="eyebrow scramble mb-3">Applications · ranked by risk × criticality</h2>
        <AppTable apps={apps} />
        <p className="mt-3 text-[13px] text-muted">Colour is severity — nothing else. Click a row to trace its graph.</p>
      </section>
    </div>
  );
}
