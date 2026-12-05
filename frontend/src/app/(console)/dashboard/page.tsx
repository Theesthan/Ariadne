import Link from "next/link";
import { Topbar } from "@/components/shell/Topbar";
import { SharedExposure } from "@/components/charts/SharedExposure";
import { Arc, DepthHistogram, SeverityBar } from "@/components/charts/primitives";
import {
  Button,
  Panel,
  PanelHead,
  SeverityMark,
  severityOf,
  type Severity,
} from "@/components/ui/primitives";
import { API_BASE, type Action, type AppRisk, type ContagionTarget, type Finding } from "@/lib/api";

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

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

/**
 * Severity and depth distributions are computed from the findings themselves.
 *
 * There is no distribution endpoint, and the counts on `/api/summary` are status counts, not
 * severities: a licence conflict is not a "medium severity". Deriving one from the other would be
 * inventing a number, which is the one thing this product must never do, so the dashboard pays for
 * the real rows instead. Ten parallel reads against a local engine, on a page that is already
 * server-rendered per request.
 */
async function distributions(apps: AppRisk[]) {
  const perApp = await Promise.all(
    apps.map((a) => load<Finding[]>(`/api/apps/${a.app_id}/findings`, [])),
  );
  const findings = perApp.flat();

  const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, clean: 0 };
  const byDepth = new Map<number, number>();

  for (const f of findings) {
    severity[severityOf(f.severity)] += 1;
    if (f.cve_id) byDepth.set(f.depth, (byDepth.get(f.depth) ?? 0) + 1);
  }

  const depths = [...byDepth.keys()].sort((a, b) => a - b);
  const depthBins = depths.map((depth) => ({
    depth,
    value: byDepth.get(depth) ?? 0,
    // Deeper means nobody wrote it down, which is the harder case. The tone is a reading aid, and
    // the number above each bar is the value.
    severity: (depth === 0 ? "medium" : depth === 1 ? "high" : "critical") as Severity,
  }));

  return { severity, depthBins, counted: findings.length };
}

export default async function DashboardPage() {
  const [summary, apps, actions, targets] = await Promise.all([
    load<Summary | null>("/api/summary", null),
    load<AppRisk[]>("/api/apps", []),
    load<Action[]>("/api/remediation?limit=5", []),
    load<ContagionTarget[]>("/api/contagion?limit=10", []),
  ]);

  if (!summary) {
    return (
      <>
        <Topbar title="Exposure" />
        <main className="p-7">
          <Panel className="p-8">
            <h2 className="text-[16px]">The engine is not answering</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              Nothing on this page can be shown without it. Start the analyzer and reload:
              <code className="ident ml-1.5 text-paper">uvicorn app.main:app</code>
            </p>
          </Panel>
        </main>
      </>
    );
  }

  const { severity, depthBins, counted } = await distributions(apps);
  const top = actions[0];
  const worst = [...apps].sort((a, b) => b.risk_score - a.risk_score);

  const criticalityMix = apps.reduce<Record<Severity, number>>(
    (acc, a) => {
      acc[severityOf(a.business_criticality)] += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, clean: 0 },
  );
  const criticalApps = worst.filter((a) => a.business_criticality === "critical");

  // Whether every application carries the same component mix is a property of the dataset, and a
  // reader comparing ten near-identical rows deserves to be told which it is rather than left to
  // wonder whether the table is broken.
  const mixes = new Set(
    apps.map((a) =>
      [a.counts?.vulnerable, a.counts?.transitive_vuln, a.counts?.license_conflict].join("/"),
    ),
  );
  const uniform = mixes.size === 1 && apps.length > 1;

  return (
    <>
      <Topbar title="Exposure">
        <Button href="/contagion" variant="primary">
          Trace a component
        </Button>
      </Topbar>

      <main className="space-y-5 p-5 lg:p-7">
        {/* Hero: shared structure, which no arrangement of counters can show. */}
        <div className="grid gap-5 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
          <Panel>
            <PanelHead
              title="One component, several applications"
              hint={`${summary.dependencies} components across ${summary.apps} applications, ${summary.max_depth} hops at the deepest`}
            />
            <SharedExposure targets={targets} apps={apps} />
          </Panel>

          <div className="flex flex-col gap-5">
            {top ? (
              <Panel>
                <PanelHead title="Fix this first" hint="Largest risk removed for one upgrade" />
                <div className="px-5 pb-5">
                  <p className="ident text-[14.5px] text-paper">
                    {top.library} {top.from_versions[0]} to {top.to_version}
                  </p>
                  <p className="mt-2 text-[13px] text-paper-2">
                    Clears {top.cves.length} {top.cves.length === 1 ? "advisory" : "advisories"} in{" "}
                    {top.apps.length} {top.apps.length === 1 ? "application" : "applications"}.
                  </p>
                  <div className="mt-4 flex flex-wrap items-end gap-x-5 gap-y-3">
                    <div>
                      <div
                        className="tabular text-[30px] leading-none font-medium"
                        style={{ color: "var(--series-3)" }}
                      >
                        {Math.round(Math.abs(top.delta_risk))}
                      </div>
                      <div className="mt-1 text-[12px] text-paper-3">risk points removed</div>
                    </div>
                    <Button href="/remediation" className="ml-auto">
                      Open the queue
                    </Button>
                  </div>
                </div>
              </Panel>
            ) : null}

            <Panel className="flex-1">
              <PanelHead
                title="What is actually exploitable"
                hint={`of ${summary.findings} findings`}
              />
              <div className="flex items-start justify-around gap-3 px-5 pb-5">
                <Arc
                  value={summary.kev}
                  total={summary.findings}
                  label="on the exploited list"
                  tone="var(--sev-4)"
                />
                <Arc
                  value={summary.exploitable}
                  total={summary.findings}
                  label="likely to be attacked"
                  tone="var(--sev-3)"
                />
              </div>
            </Panel>
          </div>
        </div>

        <div className="grid items-start gap-5 lg:grid-cols-3">
          <Panel>
            <PanelHead
              title="How severe the findings are"
              hint={`${counted} components assessed`}
            />
            <div className="px-5 pb-5">
              <SeverityBar counts={severity} height={12} />
            </div>
          </Panel>

          <Panel>
            <PanelHead
              title="How deep they are buried"
              hint="Hops from the application to the vulnerable package"
            />
            <div className="px-5 pb-5">
              <DepthHistogram bins={depthBins} />
            </div>
          </Panel>

          <Panel>
            <PanelHead
              title="What the business depends on"
              hint="Criticality is set by the owning team, not by the scanner"
            />
            <div className="px-5 pb-5">
              <SeverityBar counts={criticalityMix} height={12} />
              <ul className="mt-4 space-y-1.5">
                {criticalApps.map((a) => (
                  <li key={a.app_id} className="flex items-center gap-2.5">
                    <SeverityMark severity={severityOf(a.business_criticality)} withLabel={false} />
                    <Link
                      href={`/apps/${a.app_id}`}
                      className="truncate text-[13px] text-paper-2 hover:text-[var(--accent)]"
                    >
                      {a.name}
                    </Link>
                    <span className="ident ml-auto shrink-0 text-[11.5px] text-paper-3">
                      {a.owner}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </Panel>
        </div>

        <Panel>
          <PanelHead
            title="Applications"
            hint="Ordered by risk, then by how much the business depends on them"
          />
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse">
              <thead>
                <tr className="border-y border-rule text-left text-[12px] text-paper-3">
                  <th className="px-5 py-2.5 font-normal">Application</th>
                  <th className="px-3 py-2.5 font-normal">Business criticality</th>
                  <th className="w-[32%] px-3 py-2.5 font-normal">
                    Components by state
                  </th>
                  <th className="px-3 py-2.5 font-normal">Worst component</th>
                  <th className="px-5 py-2.5 text-right font-normal">Risk</th>
                </tr>
              </thead>
              <tbody>
                {worst.map((a) => {
                  const c = a.counts ?? {};
                  const states = [
                    { key: "vulnerable", label: "Vulnerable", n: c.vulnerable ?? 0, tone: "var(--sev-4)" },
                    { key: "transitive_vuln", label: "Vulnerable and undeclared", n: c.transitive_vuln ?? 0, tone: "var(--sev-3)" },
                    { key: "license_conflict", label: "Licence conflict", n: c.license_conflict ?? 0, tone: "var(--series-1)" },
                    { key: "unmaintained", label: "Unmaintained", n: c.unmaintained ?? 0, tone: "var(--series-3)" },
                    { key: "clean", label: "Clean", n: c.clean ?? 0, tone: "var(--sev-0)" },
                  ].filter((s) => s.n > 0);
                  const total = states.reduce((sum, s) => sum + s.n, 0) || 1;
                  return (
                    <tr
                      key={a.app_id}
                      className="border-b border-rule/70 transition-colors last:border-0 hover:bg-[#ffffff05]"
                    >
                      <td className="px-5 py-3">
                        <Link href={`/apps/${a.app_id}`} className="group block">
                          <span className="block text-[13.5px] text-paper group-hover:text-[var(--accent)]">
                            {a.name}
                          </span>
                          <span className="ident mt-0.5 block text-[11.5px] text-paper-3">
                            {a.app_id}, {a.owner}
                          </span>
                        </Link>
                      </td>
                      <td className="px-3 py-3">
                        <SeverityMark severity={severityOf(a.business_criticality)} />
                      </td>
                      <td className="px-3 py-3">
                        {/* Component state, not severity: a licence conflict has no CVSS. */}
                        <span
                          className="flex h-2 w-full overflow-hidden rounded-full"
                          style={{ gap: 2 }}
                          role="img"
                          aria-label={states.map((s) => `${s.n} ${s.label}`).join(", ")}
                        >
                          {states.map((s) => (
                            <span
                              key={s.key}
                              title={`${s.label}: ${s.n}`}
                              style={{
                                width: `${(s.n / total) * 100}%`,
                                background: s.tone,
                                borderRadius: 999,
                              }}
                            />
                          ))}
                        </span>
                      </td>
                      <td className="ident px-3 py-3 text-[12.5px] text-paper-2">
                        {a.top_finding ?? "nothing outstanding"}
                      </td>
                      <td className="tabular px-5 py-3 text-right text-[15px] text-paper">
                        {Math.round(a.risk_score)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p className="border-t border-rule px-5 py-3 text-[12px] text-paper-3">
            Vulnerable, undeclared, licence and unmaintained are component states, not severity
            grades. Severity is in the chart above.
            {uniform
              ? " Every application in this dataset carries the same component mix, so these bars are alike by construction rather than by coincidence."
              : ""}
          </p>
        </Panel>
      </main>
    </>
  );
}
