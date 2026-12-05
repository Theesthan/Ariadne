import Link from "next/link";
import { Topbar } from "@/components/shell/Topbar";
import { DepthHistogram, SeverityBar } from "@/components/charts/primitives";
import {
  Panel,
  PanelHead,
  SeverityMark,
  severityOf,
  type Severity,
} from "@/components/ui/primitives";
import { api, type Finding } from "@/lib/api";

export const dynamic = "force-dynamic";

function group(findings: Finding[]) {
  const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, clean: 0 };
  const byDepth = new Map<number, number>();
  for (const f of findings) {
    severity[severityOf(f.severity)] += 1;
    if (f.cve_id) byDepth.set(f.depth, (byDepth.get(f.depth) ?? 0) + 1);
  }
  const depthBins = [...byDepth.keys()]
    .sort((a, b) => a - b)
    .map((depth) => ({
      depth,
      value: byDepth.get(depth) ?? 0,
      severity: (depth === 0 ? "medium" : depth === 1 ? "high" : "critical") as Severity,
    }));
  return { severity, depthBins };
}

export default async function AppDetail({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const [apps, findings] = await Promise.all([api.apps(), api.findings(id)]);
  const app = apps.find((a) => a.app_id === id);

  if (!app) {
    return (
      <>
        <Topbar title="Application" />
        <main className="p-7">
          <Panel className="p-8">
            <h2 className="text-[16px]">No application with that id</h2>
            <p className="mt-2 text-[13.5px] text-paper-2">
              <Link href="/dashboard" className="text-[var(--accent)]">
                Back to the estate
              </Link>
            </p>
          </Panel>
        </main>
      </>
    );
  }

  const { severity, depthBins } = group(findings);
  const ranked = [...findings]
    .filter((f) => f.cve_id || f.status !== "clean")
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 25);

  return (
    <>
      <Topbar title={app.name}>
        <SeverityMark severity={severityOf(app.business_criticality)} />
      </Topbar>

      <main className="space-y-5 p-5 lg:p-7">
        <div className="grid items-start gap-5 lg:grid-cols-3">
          <Panel>
            <PanelHead title="Severity of this application's components" />
            <div className="px-5 pb-5">
              <SeverityBar counts={severity} height={12} />
            </div>
          </Panel>

          <Panel>
            <PanelHead title="How deep they are buried" />
            <div className="px-5 pb-5">
              {depthBins.length > 0 ? (
                <DepthHistogram bins={depthBins} />
              ) : (
                <p className="text-[13px] text-paper-2">No vulnerable component in this application.</p>
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHead title="Ownership" />
            <dl className="space-y-3 px-5 pb-5 text-[13px]">
              <div className="flex justify-between gap-4">
                <dt className="text-paper-3">Owner</dt>
                <dd className="text-paper">{app.owner}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-paper-3">Identifier</dt>
                <dd className="ident text-paper">{app.app_id}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-paper-3">Risk score</dt>
                <dd className="tabular text-paper">{Math.round(app.risk_score)}</dd>
              </div>
            </dl>
          </Panel>
        </div>

        <Panel>
          <PanelHead
            title="Findings"
            hint={`${ranked.length} shown, ordered by the risk each one carries`}
          />
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] border-collapse">
              <thead>
                <tr className="border-y border-rule text-left text-[12px] text-paper-3">
                  <th className="px-5 py-2.5 font-normal">Component</th>
                  <th className="px-3 py-2.5 font-normal">Severity</th>
                  <th className="px-3 py-2.5 font-normal">Advisory</th>
                  <th className="px-3 py-2.5 font-normal">Depth</th>
                  <th className="px-3 py-2.5 font-normal">Fix</th>
                  <th className="px-5 py-2.5 text-right font-normal">Risk</th>
                </tr>
              </thead>
              <tbody>
                {ranked.map((f) => (
                  <tr key={f.dep_id} className="border-b border-rule/70 last:border-0 hover:bg-[#ffffff05]">
                    <td className="ident px-5 py-3 text-[13px] text-paper">
                      {f.library_name}
                      <span className="text-paper-3"> {f.version}</span>
                      {f.dependency_type === "transitive" ? (
                        <span className="ml-2 rounded-full bg-[#ffffff0a] px-2 py-0.5 text-[10.5px] text-paper-3">
                          undeclared
                        </span>
                      ) : null}
                    </td>
                    <td className="px-3 py-3">
                      <SeverityMark severity={severityOf(f.severity)} />
                    </td>
                    <td className="ident px-3 py-3 text-[12.5px]">
                      {f.cve_id ? (
                        <span style={{ color: f.kev ? "var(--sev-4)" : "var(--paper-2)" }}>
                          {f.cve_id}
                          {f.kev ? " (exploited)" : ""}
                        </span>
                      ) : (
                        <span className="text-paper-3">{f.status.replace(/_/g, " ")}</span>
                      )}
                    </td>
                    <td className="tabular px-3 py-3 text-[12.5px] text-paper-2">{f.depth}</td>
                    <td className="ident px-3 py-3 text-[12.5px] text-paper-2">
                      {f.fixed_version ?? "none published"}
                    </td>
                    <td className="tabular px-5 py-3 text-right text-[13.5px] text-paper">
                      {Math.round(f.risk_score)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </main>
    </>
  );
}
