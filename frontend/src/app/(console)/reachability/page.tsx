import { EvidenceTrace, ReachabilityChip } from "@/components/EvidenceTrace";
import { Reveal } from "@/components/Reveal";
import { API_BASE } from "@/lib/api";
import { stateOf, type ReachabilityTrace } from "@/lib/reachability";

export const dynamic = "force-dynamic";

type Source = {
  app_id: string;
  family: string;
  description: string;
  notice: string;
  advisories: string[];
  cases: number;
};

async function sources(): Promise<Source[]> {
  const res = await fetch(`${API_BASE}/api/reachability/sources`, { cache: "no-store" });
  if (!res.ok) return [];
  return (await res.json()) as Source[];
}

async function trace(appId: string, cveId: string): Promise<ReachabilityTrace | null> {
  const params = new URLSearchParams({ app_id: appId, cve_id: cveId });
  const res = await fetch(`${API_BASE}/api/reachability?${params.toString()}`, { cache: "no-store" });
  if (!res.ok) return null;
  return (await res.json()) as ReachabilityTrace;
}

export default async function ReachabilityPage() {
  const rows = await sources();
  const traces = await Promise.all(
    rows.map(async (row) => ({ row, trace: await trace(row.app_id, row.advisories[0] ?? "") }))
  );

  return (
    <div className="flex flex-col gap-6">
      <header>
        <p className="num text-[11px] uppercase tracking-[0.2em] text-muted">Console</p>
        <h1 className="display mt-2 text-3xl font-light md:text-4xl">Code reachability</h1>
        <p className="mt-3 max-w-3xl text-[14.5px] leading-relaxed text-muted">
          A package being present is not the same as your code calling the vulnerable symbol. These
          source snapshots are parsed, never executed, and each one exercises a single resolver
          behaviour against a real advisory with a real affected version range. A verdict here is
          positive evidence of a static path, not a proof of exploitability.
        </p>
      </header>

      {rows.length === 0 && (
        <div className="panel p-6 text-[14px] text-muted">
          No source snapshots are bound in this deployment, so every finding reports UNKNOWN. That
          is the intended behaviour: the tool does not infer a path it did not resolve.
        </div>
      )}

      <div className="flex flex-col gap-4">
        {traces.map(({ row, trace: t }, i) => (
          <Reveal key={row.app_id} delay={i * 0.04}>
            <section className="panel p-5">
              <header className="flex flex-wrap items-center gap-2.5">
                <ReachabilityChip state={stateOf(t)} />
                <span className="num text-[15px] font-medium">{row.family}</span>
                <span className="num text-[11.5px] text-muted">{row.app_id}</span>
                {row.advisories.map((a) => (
                  <span
                    key={a}
                    className="num rounded border border-hairline bg-raised px-1.5 py-0.5 text-[11px] text-muted"
                  >
                    {a}
                  </span>
                ))}
                <span className="num ml-auto text-[11.5px] text-muted/70">
                  {row.cases} labelled case{row.cases === 1 ? "" : "s"}
                </span>
              </header>

              <p className="mt-2.5 text-[13.5px] leading-relaxed text-muted">{row.description}</p>

              <div className="mt-3.5">
                <EvidenceTrace trace={t} />
              </div>

              <p className="num mt-3 text-[10.5px] uppercase tracking-[0.14em] text-muted/50">
                {row.notice}
              </p>
            </section>
          </Reveal>
        ))}
      </div>
    </div>
  );
}
