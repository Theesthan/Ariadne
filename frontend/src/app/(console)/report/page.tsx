import { PrintButton } from "@/components/PrintButton";

export const dynamic = "force-dynamic";

type Report = {
  generated: string;
  run_id: string;
  portfolio: Record<string, number>;
  controls: { framework: string; ref: string; requirement: string; value: number | string }[];
  reportable_24h: {
    cve: string;
    component: string;
    app: string;
    cvss: number;
    epss: number;
    depth: number;
    reason: string;
  }[];
  apps: { app_id: string; name: string; risk_score: number; business_criticality: string }[];
  top_actions: { action: string; delta_risk: number; apps: string[] }[];
};

export default async function ReportPage() {
  const res = await fetch(`${process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000"}/api/report`, {
    cache: "no-store",
  });
  const r: Report = await res.json();

  return (
    <div className="flex flex-col gap-6 print:text-black">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="display text-3xl font-light md:text-4xl">DORA / EU-CRA evidence pack</h1>
          <p className="num mt-1 text-[12px] text-muted">
            generated {r.generated} · run {r.run_id}
          </p>
        </div>
        <PrintButton />
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {Object.entries(r.portfolio).map(([k, v]) => (
          <div key={k} className="panel px-4 py-3">
            <div className="text-[10px] uppercase tracking-[0.16em] text-muted">{k.replace(/_/g, " ")}</div>
            <div className="num mt-1 text-2xl font-semibold">{v}</div>
          </div>
        ))}
      </section>

      <section className="panel overflow-hidden">
        <h2 className="border-b border-hairline px-4 py-3 text-[11px] uppercase tracking-[0.18em] text-muted">
          Control mapping
        </h2>
        <table className="w-full text-sm">
          <tbody>
            {r.controls.map((c) => (
              <tr key={c.ref} className="border-b border-hairline/60 last:border-0">
                <td className="num w-24 px-4 py-3 text-[11px] text-muted">{c.framework}</td>
                <td className="w-64 px-4 py-3 text-[12px]">{c.ref}</td>
                <td className="px-4 py-3 text-[12px] text-muted">{c.requirement}</td>
                <td className="num px-4 py-3 text-right text-[12px]">{c.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="panel overflow-hidden">
        <h2 className="border-b border-hairline px-4 py-3 text-[11px] uppercase tracking-[0.18em] text-muted">
          CRA Art. 14 — reportable within 24h (actively exploited)
        </h2>
        {r.reportable_24h.length === 0 ? (
          <p className="px-4 py-3 text-[12px] text-muted">No KEV-listed exposure in this run.</p>
        ) : (
          <table className="w-full text-sm">
            <tbody>
              {r.reportable_24h.map((v) => (
                <tr key={`${v.cve}-${v.app}`} className="border-b border-hairline/60 last:border-0">
                  <td className="num px-4 py-3" style={{ color: "var(--sev-critical)" }}>
                    {v.cve}
                  </td>
                  <td className="num px-4 py-3 text-[12px]">{v.component}</td>
                  <td className="num px-4 py-3 text-[12px] text-muted">
                    {v.app} · depth {v.depth}
                  </td>
                  <td className="num px-4 py-3 text-[12px] text-muted">
                    CVSS {v.cvss} · EPSS {(v.epss * 100).toFixed(1)}%
                  </td>
                  <td className="px-4 py-3 text-[12px] text-muted">{v.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="panel overflow-hidden">
        <h2 className="border-b border-hairline px-4 py-3 text-[11px] uppercase tracking-[0.18em] text-muted">
          Recommended actions
        </h2>
        <ol className="divide-y divide-hairline/60">
          {r.top_actions.map((a, i) => (
            <li key={i} className="flex items-center gap-3 px-4 py-3 text-[13px]">
              <span className="num text-muted">{i + 1}</span>
              <span className="flex-1">{a.action}</span>
              <span className="num" style={{ color: "var(--sev-critical)" }}>
                −{a.delta_risk.toFixed(0)}
              </span>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
