import Link from "next/link";
import { AppTable } from "@/components/AppTable";
import { Upload } from "@/components/Upload";
import { api, type AppRisk } from "@/lib/api";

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
    <div className="panel px-5 py-4">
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
  try {
    [apps, s] = await Promise.all([api.apps(), fetchSummary()]);
  } catch {
    return (
      <div className="panel p-6 text-sm text-muted">
        Engine offline. Start it with{" "}
        <code className="num text-text">uvicorn app.main:app --port 8000 --app-dir backend</code>.
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-7">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="display text-3xl font-light md:text-4xl">Portfolio exposure</h1>
          <p className="mt-2 text-[15px] text-muted">
            {s.dependencies} components across {s.apps} applications · deepest vulnerable path{" "}
            <span className="num text-text">{s.max_depth} hops</span>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Upload />
          <Link
            href="/contagion"
            className="rounded-md border border-hairline bg-raised px-3 py-2 text-[12px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text"
          >
            Open contagion view →
          </Link>
        </div>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <Kpi label="Portfolio risk" value={s.portfolio_risk.toFixed(0)} tone="var(--sev-critical)" hint="mean app score" />
        <Kpi label="Findings" value={s.findings} hint={`of ${s.dependencies} deps`} />
        <Kpi label="KEV" value={s.kev} tone="var(--sev-critical)" hint="actively exploited" />
        <Kpi label="EPSS ≥ 0.088" value={s.exploitable} tone="var(--sev-high)" hint="act-now threshold" />
        <Kpi label="Transitive" value={s.transitive} tone="var(--sev-high)" hint="buried, not in your lockfile" />
        <Kpi label="Licence" value={s.license_conflicts} tone="var(--sev-medium)" hint="copyleft in proprietary" />
      </section>

      <AppTable apps={apps} />

      <p className="text-[13px] text-muted">
        Ranked by <span className="num">app risk × business criticality</span>. Colour is severity — nothing else.
      </p>
    </div>
  );
}
