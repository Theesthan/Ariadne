import { Topbar } from "@/components/shell/Topbar";
import { Panel, PanelHead } from "@/components/ui/primitives";
import { API_BASE } from "@/lib/api";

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

async function load(): Promise<Report | null> {
  try {
    const res = await fetch(`${API_BASE}/api/report`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as Report) : null;
  } catch {
    return null;
  }
}

const PORTFOLIO_LABEL: Record<string, string> = {
  applications: "Applications",
  components: "Components",
  findings: "Findings",
  vulnerabilities: "Vulnerabilities",
  transitive: "Nobody declared",
  kev: "Known exploited",
  licence_conflicts: "Licence conflicts",
  unmaintained: "Unmaintained",
  mean_app_risk: "Mean application risk",
};

export default async function ReportPage() {
  const report = await load();

  if (!report) {
    return (
      <>
        <Topbar title="Report" />
        <main className="p-7">
          <Panel className="p-8">
            <h2 className="text-[16px]">No report to build</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              The engine is not answering. Run an analysis and reload.
            </p>
          </Panel>
        </main>
      </>
    );
  }

  return (
    <>
      <Topbar title="Report" />
      <main className="space-y-5 p-5 lg:p-7">
        <Panel>
          <PanelHead
            title="Evidence for an auditor"
            hint={`Generated ${report.generated} from run ${report.run_id}`}
          />
          <dl className="grid grid-cols-2 gap-px border-t border-rule bg-rule sm:grid-cols-3 lg:grid-cols-5">
            {Object.entries(report.portfolio).map(([key, value]) => (
              <div key={key} className="bg-slab px-5 py-4">
                <dt className="text-[12px] text-paper-3">{PORTFOLIO_LABEL[key] ?? key}</dt>
                <dd className="tabular mt-1.5 text-[21px] font-medium">
                  {typeof value === "number" && !Number.isInteger(value)
                    ? value.toFixed(1)
                    : String(value)}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>

        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <Panel>
            <PanelHead
              title="Controls"
              hint="Each row names the framework clause it answers and the number that answers it"
            />
            <table className="w-full border-collapse">
              <thead>
                <tr className="border-y border-rule text-left text-[12px] text-paper-3">
                  <th className="px-5 py-2.5 font-normal">Framework</th>
                  <th className="px-3 py-2.5 font-normal">Requirement</th>
                  <th className="px-5 py-2.5 text-right font-normal">Value</th>
                </tr>
              </thead>
              <tbody>
                {report.controls.map((c) => (
                  <tr key={`${c.framework}-${c.ref}`} className="border-b border-rule/70 last:border-0">
                    <td className="px-5 py-3">
                      <span className="block text-[13px] text-paper">{c.framework}</span>
                      <span className="ident mt-0.5 block text-[11.5px] text-paper-3">{c.ref}</span>
                    </td>
                    <td className="px-3 py-3 text-[12.5px] text-paper-2">{c.requirement}</td>
                    <td className="tabular px-5 py-3 text-right text-[14px] text-paper">
                      {String(c.value)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Panel>

          <Panel>
            <PanelHead
              title="Reportable within 24 hours"
              hint="Actively exploited, present, and reachable from a running application"
            />
            {report.reportable_24h.length === 0 ? (
              <p className="px-5 pb-5 text-[13.5px] text-paper-2">
                Nothing in this run meets the threshold.
              </p>
            ) : (
              <ul className="divide-y divide-rule border-t border-rule">
                {report.reportable_24h.map((r) => (
                  <li key={`${r.cve}-${r.app}`} className="px-5 py-3.5">
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="ident text-[13.5px]" style={{ color: "var(--sev-4)" }}>
                        {r.cve}
                      </span>
                      <span className="ident text-[12.5px] text-paper-2">{r.component}</span>
                      <span className="tabular ml-auto text-[12px] text-paper-3">
                        CVSS {r.cvss.toFixed(1)}, EPSS {(r.epss * 100).toFixed(1)}%, {r.depth} hops
                      </span>
                    </div>
                    <p className="mt-1 text-[12.5px] text-paper-3">{r.reason}</p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        <Panel>
          <PanelHead title="What to do, in order" />
          <ol className="divide-y divide-rule border-t border-rule">
            {report.top_actions.map((a, i) => (
              <li key={i} className="flex items-baseline gap-4 px-5 py-3.5">
                <span className="min-w-0 flex-1 text-[13.5px] text-paper">{a.action}</span>
                <span className="tabular shrink-0 text-[13px]" style={{ color: "var(--series-3)" }}>
                  {Math.round(Math.abs(a.delta_risk))} pts
                </span>
              </li>
            ))}
          </ol>
        </Panel>
      </main>
    </>
  );
}
