import Link from "next/link";
import { PageHeader } from "@/components/shell/PageHeader";
import { DepthHistogram, SeverityBar } from "@/components/charts/primitives";
import {
  Banner,
  Button,
  Panel,
  PanelHead,
  SeverityMark,
  Tag,
  severityOf,
  type Severity,
} from "@/components/ui/primitives";
import { API_BASE, STATUS_LABEL, type AppRisk, type ContagionTarget, type Finding } from "@/lib/api";

export const dynamic = "force-dynamic";

/** The engine's own act-now line for exploit probability (backend/app/scoring.py, EPSS_ACT). */
const EPSS_ACT = 0.088;

const BACK = "/dashboard#applications";

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const pct = (p: number) => `${(p * 100).toFixed(1)}%`;

function group(findings: Finding[]) {
  const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, clean: 0 };
  const byDepth = new Map<number, number>();
  for (const f of findings) {
    severity[severityOf(f.severity)] += 1;
    if (f.cve_id) byDepth.set(f.depth, (byDepth.get(f.depth) ?? 0) + 1);
  }
  // Depth is a distance, not a risk, so its bars stay in the neutral series colour.
  const depthBins = [...byDepth.keys()].sort((a, b) => a - b).map((depth) => ({ depth, value: byDepth.get(depth) ?? 0 }));
  return { severity, depthBins };
}

function BackLink() {
  return (
    <Button href={BACK}>
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
        <path d="M15 18 9 12l6-6" />
      </svg>
      Back to applications
    </Button>
  );
}

/** A transitive finding's route in from the application, packages in order, chevrons drawn. */
function Via({ labels }: { labels: string[] }) {
  return (
    <span className="mt-1 flex flex-wrap items-center gap-x-1 gap-y-0.5 text-[12px] text-paper-3">
      via
      {labels.map((label, i) => (
        <span key={`${label}-${i}`} className="inline-flex items-center gap-1">
          {i > 0 ? (
            <svg width="8" height="8" viewBox="0 0 10 10" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden>
              <path d="m3.5 2 3 3-3 3" />
            </svg>
          ) : null}
          <span className="ident">{label}</span>
        </span>
      ))}
    </span>
  );
}

function Missing({ id, engineDown }: { id: string; engineDown: boolean }) {
  return (
    <>
      <PageHeader title="Application" scope={<span className="ident">{id}</span>}>
        <BackLink />
      </PageHeader>
      <main className="px-5 pb-10 lg:px-7">
        <Panel className="p-8">
          <h2 className="text-[16px] font-semibold text-paper">
            {engineDown ? "The engine is not answering" : "No application with that id"}
          </h2>
          <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
            {engineDown
              ? "Nothing about this application can be shown without it. Start the analyzer and reload."
              : "The engine has no application by this name in the current run. Pick one from the applications table."}
          </p>
          <p className="mt-4 text-[13.5px]">
            <Link href={BACK} className="font-medium text-accent-text hover:underline">
              Back to applications
            </Link>
          </p>
        </Panel>
      </main>
    </>
  );
}

export default async function AppDetail({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const [apps, findings, targets] = await Promise.all([
    load<AppRisk[] | null>("/api/apps", null),
    load<Finding[]>(`/api/apps/${encodeURIComponent(id)}/findings`, []),
    load<ContagionTarget[]>("/api/contagion?limit=40", []),
  ]);
  const app = apps?.find((a) => a.app_id === id);
  if (!app) return <Missing id={id} engineDown={apps === null} />;

  const { severity, depthBins } = group(findings);
  const rows = [...findings].filter((f) => f.cve_id || f.status !== "clean").sort((a, b) => b.risk_score - a.risk_score);
  const kev = rows.find((f) => f.kev);
  const shared = kev && targets.some((t) => t.target === kev.library_name);
  const c = app.counts ?? {};

  return (
    <>
      <PageHeader
        title={app.name}
        scope={
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="ident text-paper-2">{app.app_id}</span>
            <span aria-hidden className="h-3 w-px bg-rule-strong" />
            <span>Owned by {app.owner}</span>
            <span aria-hidden className="h-3 w-px bg-rule-strong" />
            <span className="inline-flex items-center gap-2">
              Criticality
              <SeverityMark severity={severityOf(app.business_criticality)} />
            </span>
          </span>
        }
      >
        <BackLink />
      </PageHeader>

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        {kev ? (
          <Banner
            action={
              <Link
                href={shared ? `/contagion?target=${encodeURIComponent(kev.library_name)}` : "/remediation"}
                className="text-[13px] font-medium text-accent-text hover:underline"
              >
                {shared ? "Open blast radius" : "Review fix"}
              </Link>
            }
          >
            <b className="ident font-medium">
              {kev.library_name} {kev.version}
            </b>{" "}
            is known exploited ({kev.cve_id}). It sits at depth {kev.depth} in this application
            {kev.fixed_version ? `, fixed in ${kev.fixed_version}` : ""}.
          </Banner>
        ) : null}

        <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)_minmax(0,1fr)]">
          <Panel className="lg:col-span-2 xl:col-span-1">
            <PanelHead title="Risk" hint="The engine's score and the findings behind it" />
            <div className="px-4 pb-4">
              <p className="tabular text-[32px] leading-[1.15] font-semibold tracking-[-0.02em] text-paper">
                {app.risk_score.toFixed(1)}
                <span className="ml-1.5 text-[13px] font-normal tracking-normal text-paper-3">of 100</span>
              </p>
              <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 border-t border-rule pt-3.5 sm:grid-cols-4 xl:grid-cols-2">
                {[
                  ["Vulnerable", c.vulnerable ?? 0],
                  ["Transitive", c.transitive_vuln ?? 0],
                  ["License", c.license_conflict ?? 0],
                  ["Unmaintained", c.unmaintained ?? 0],
                ].map(([label, n]) => (
                  <div key={label} className="flex items-baseline justify-between gap-3">
                    <dt className="text-[12.5px] text-paper-3">{label}</dt>
                    <dd className="tabular text-[15px] font-semibold text-paper">{n}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </Panel>

          <Panel>
            <PanelHead title="Findings by severity" hint={`${plural(findings.length, "component")} assessed`} />
            <div className="px-4 pb-4">
              <SeverityBar counts={severity} height={10} legend="list" />
            </div>
          </Panel>

          <Panel>
            <PanelHead title="How deep the advisories sit" hint="Hops from the application to the vulnerable package" />
            <div className="px-4 pb-4">
              {depthBins.length > 0 ? (
                <DepthHistogram bins={depthBins} />
              ) : (
                <p className="text-[13px] text-paper-2">No component in this application has a known advisory.</p>
              )}
            </div>
          </Panel>
        </div>

        <Panel>
          <PanelHead
            title="Findings"
            hint={`${plural(rows.length, "component")} need attention, highest risk first`}
          />
          {rows.length === 0 ? (
            <p className="border-t border-rule px-4 py-6 text-[13.5px] text-paper-2">
              Nothing outstanding: every component in this application is clean.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[960px] border-collapse text-[13px]">
                <thead>
                  <tr className="border-y border-rule text-left text-[12px] text-paper-3">
                    <th className="px-4 py-2 font-medium">Component</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Advisory</th>
                    <th className="px-3 py-2 text-right font-medium">EPSS</th>
                    <th className="px-3 py-2 text-right font-medium">Depth</th>
                    <th className="px-3 py-2 font-medium">Fixed in</th>
                    <th className="px-4 py-2 text-right font-medium" aria-sort="descending">
                      Risk score
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((f) => {
                    const path = f.dependency_type === "transitive" ? f.paths[0] : undefined;
                    const more = f.paths.length - 1;
                    return (
                      <tr key={f.dep_id} data-finding-row={f.dep_id} className="border-b border-rule align-top last:border-0 hover:bg-slab-2">
                        <td className="px-4 py-2.5">
                          <span className="ident text-paper">{f.library_name}</span>
                          <span className="ident ml-1.5 text-paper-2">{f.version}</span>
                          {path && path.labels.length > 1 ? <Via labels={path.labels.slice(0, -1)} /> : null}
                          {path && more > 0 ? (
                            <span className="mt-0.5 block text-[12px] text-paper-3">and {plural(more, "other path")}</span>
                          ) : null}
                        </td>
                        <td className="px-3 py-2.5">
                          <SeverityMark severity={severityOf(f.severity)} />
                        </td>
                        <td className="px-3 py-2.5">
                          {f.cve_id ? (
                            <span className="flex flex-wrap items-center gap-2">
                              <span className="ident text-[12.5px] text-paper">{f.cve_id}</span>
                              {f.kev ? <Tag kind="kev" /> : null}
                              {(f.epss ?? 0) >= EPSS_ACT ? <Tag kind="epss" /> : null}
                            </span>
                          ) : (
                            <span className="text-paper-2">{STATUS_LABEL[f.status] ?? f.status}</span>
                          )}
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">
                          {f.epss != null ? pct(f.epss) : <span className="text-paper-3">n/a</span>}
                        </td>
                        <td className="px-3 py-2.5 text-right">
                          <span className="tabular text-paper-2">{f.depth}</span>
                          <span className="ml-1.5 text-[12px] text-paper-3">{f.dependency_type === "direct" ? "declared" : "transitive"}</span>
                        </td>
                        <td className="ident px-3 py-2.5 text-[12.5px] text-paper-2">
                          {f.fixed_version ?? <span className="font-sans text-paper-3">{f.cve_id ? "none published" : "n/a"}</span>}
                        </td>
                        <td className="tabular px-4 py-2.5 text-right font-semibold text-paper">{f.risk_score.toFixed(1)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </main>
    </>
  );
}
