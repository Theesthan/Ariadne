import Link from "next/link";
import { DepGraph } from "@/components/DepGraph";
import { FindingList } from "@/components/FindingCard";
import { DepthRings, RiskGauge } from "@/components/RiskGauge";
import { api, type Severity } from "@/lib/api";

export const dynamic = "force-dynamic";

const RANK: Severity[] = ["none", "low", "medium", "high", "critical"];

export default async function AppDetail({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const [apps, findings, graph] = await Promise.all([api.apps(), api.findings(id), api.graph(id)]);
  const app = apps.find((a) => a.app_id === id);
  if (!app) return <div className="panel p-6 text-sm text-muted">Unknown application {id}.</div>;

  const byDepth: Record<number, { count: number; worst: Severity }> = {};
  for (const f of findings) {
    const cur = byDepth[f.depth] ?? { count: 0, worst: "none" as Severity };
    byDepth[f.depth] = {
      count: cur.count + 1,
      worst: RANK.indexOf(f.severity) > RANK.indexOf(cur.worst) ? f.severity : cur.worst,
    };
  }

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Link href="/" className="text-[11px] uppercase tracking-wider text-muted hover:text-accent">
            ← portfolio
          </Link>
          <h1 className="mt-1 text-xl font-semibold">{app.name}</h1>
          <p className="num mt-1 text-[12px] text-muted">
            {app.app_id} · {app.owner} · criticality {app.business_criticality}
          </p>
        </div>
      </header>

      <section className="grid gap-4 md:grid-cols-[auto_auto_1fr]">
        <div className="panel flex items-center justify-center p-4">
          <RiskGauge score={app.risk_score} />
        </div>
        <div className="panel flex items-center justify-center p-4">
          <DepthRings byDepth={byDepth} />
        </div>
        <div className="panel grid grid-cols-2 content-start gap-x-6 gap-y-3 p-5 text-sm sm:grid-cols-3">
          {(
            [
              ["Findings", findings.length],
              ["Transitive", findings.filter((f) => f.status === "transitive_vuln").length],
              ["KEV", findings.filter((f) => f.kev).length],
              ["No patch", findings.filter((f) => f.cve_id && !f.patch_available).length],
              ["Licence", findings.filter((f) => f.status === "license_conflict").length],
              ["Unmaintained", findings.filter((f) => f.status === "unmaintained").length],
            ] as const
          ).map(([k, v]) => (
            <div key={k}>
              <div className="text-[10px] uppercase tracking-[0.16em] text-muted">{k}</div>
              <div className="num mt-0.5 text-xl">{v}</div>
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-[11px] uppercase tracking-[0.18em] text-muted">Dependency paths to findings</h2>
        <DepGraph graph={graph} />
      </section>

      <section>
        <h2 className="mb-2 text-[11px] uppercase tracking-[0.18em] text-muted">
          Findings · ranked by priority
        </h2>
        <FindingList findings={findings} />
      </section>
    </div>
  );
}
