import Link from "next/link";
import { PageHeader } from "@/components/shell/PageHeader";
import { Panel, Tag } from "@/components/ui/primitives";
import { API_BASE, type Action, type AppRisk, type Health } from "@/lib/api";

export const dynamic = "force-dynamic";

type Report = {
  generated: string;
  run_id: string;
  portfolio: Record<string, number>;
  controls: { framework: string; ref: string; requirement: string; evidence?: string; value: number | string }[];
  reportable_24h: {
    cve: string;
    component: string;
    app: string;
    cvss: number;
    epss: number;
    depth: number;
    reason: string;
  }[];
  apps: AppRisk[];
  top_actions: Action[];
};

async function load<T>(path: string): Promise<T | null> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}

const PORTFOLIO_LABEL: Record<string, string> = {
  applications: "Applications",
  components: "Components",
  findings: "Findings",
  vulnerabilities: "Vulnerabilities",
  transitive: "Transitive findings",
  kev: "Known exploited",
  licence_conflicts: "License conflicts",
  unmaintained: "Unmaintained",
  mean_app_risk: "Mean application risk",
};

const figure = (v: number | string) => (typeof v === "number" && !Number.isInteger(v) ? v.toFixed(1) : String(v));

/** The engine puts an arrow between versions in action text; the page writes the word. */
const prose = (s: string) => s.replace(/\s*\u2192\s*/g, " to ");

/** A package URL fragment, `name@version`, set as two parts so the version can be scanned. */
function Component({ id }: { id: string }) {
  const at = id.lastIndexOf("@");
  const [name, version] = at > 0 ? [id.slice(0, at), id.slice(at + 1)] : [id, ""];
  return (
    <span className="ident whitespace-nowrap text-[12.5px]">
      <span className="text-paper">{name}</span>
      {version ? <span className="ml-1.5 text-paper-2">{version}</span> : null}
    </span>
  );
}

/** One section of the document: a ruled heading row, then its content edge to edge. */
function Section({ id, title, hint, children }: { id: string; title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section aria-labelledby={id} className="border-t border-rule">
      <header className="px-5 pt-4 pb-3">
        <h2 id={id} className="text-[14px] leading-tight font-semibold text-paper">
          {title}
        </h2>
        {hint ? <p className="mt-0.5 text-[12px] text-paper-3">{hint}</p> : null}
      </header>
      {children}
    </section>
  );
}

const TH = "px-3 py-2 font-medium";
const HEAD_ROW = "border-y border-rule text-left text-[12px] text-paper-3";
const ROW = "border-b border-rule align-top last:border-0";

export default async function ReportPage() {
  const [report, health] = await Promise.all([load<Report>("/api/report"), load<Health>("/api/health")]);

  if (!report) {
    return (
      <>
        <PageHeader title="Report" />
        <main className="px-5 pb-10 lg:px-7">
          <Panel className="p-8">
            <h2 className="text-[16px] font-semibold text-paper">No report to build</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              The engine is not answering, and every line of this report comes from it. Start the
              analyzer and reload.
            </p>
          </Panel>
        </main>
      </>
    );
  }

  const nameOf = new Map(report.apps.map((a) => [a.app_id, a.name]));
  const data = health?.data ?? null;
  const synthetic = (data ?? "").includes("sample");

  return (
    <>
      <PageHeader title="Report" scope={`DORA and EU CRA evidence, generated ${report.generated}`}>
        <a
          href="/api/report"
          download={`ariadne-report-${report.run_id}.json`}
          className="inline-flex h-8 items-center justify-center gap-2 rounded-[var(--r-sm)] border border-rule bg-slab px-3.5 text-[13px] font-medium text-paper transition-colors duration-150 hover:border-rule-strong hover:bg-slab-2"
        >
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
            <path d="M12 4v11M7 10l5 5 5-5M5 20h14" />
          </svg>
          Download JSON
        </a>
      </PageHeader>

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        <Panel as="article">
          <header className="flex flex-wrap items-end gap-x-6 gap-y-3 px-5 pt-5 pb-4">
            <div className="min-w-0">
              <h2 className="text-[18px] leading-tight font-semibold text-paper">Software supply-chain evidence</h2>
              <p className="mt-1 max-w-[70ch] text-[13px] text-paper-2">
                What this portfolio ships, which framework clause each figure answers, and what to fix first.
                Every number is read from the deterministic engine for the run named here.
              </p>
            </div>
            <dl className="ml-auto grid grid-cols-[auto_auto] gap-x-4 gap-y-1 text-[12.5px]">
              <dt className="text-paper-3">Run</dt>
              <dd className="ident text-paper">{report.run_id}</dd>
              <dt className="text-paper-3">Generated</dt>
              <dd className="tabular text-paper">{report.generated}</dd>
              {data ? (
                <>
                  <dt className="text-paper-3">Data</dt>
                  <dd className="text-paper">
                    <span className="ident">{data}</span>
                    {synthetic ? <span className="ml-1.5 text-paper-3">Sample data (synthetic)</span> : null}
                  </dd>
                </>
              ) : null}
            </dl>
          </header>

          <Section id="portfolio" title="Portfolio" hint="Counts across every application in the run">
            <dl className="grid grid-cols-2 gap-x-6 gap-y-4 px-5 pb-5 sm:grid-cols-3 lg:grid-cols-5 2xl:grid-cols-9">
              {Object.entries(report.portfolio).map(([key, value]) => (
                <div key={key} className="flex min-w-0 flex-col-reverse justify-end gap-1">
                  <dt className="text-[12px] text-paper-3">{PORTFOLIO_LABEL[key] ?? key.replace(/_/g, " ")}</dt>
                  <dd className="tabular text-[22px] leading-none font-semibold text-paper">{figure(value)}</dd>
                </div>
              ))}
            </dl>
          </Section>

          <Section id="controls" title="Controls" hint="Each row names the clause it answers and the figure that answers it">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] border-collapse text-[13px]">
                <thead>
                  <tr className={HEAD_ROW}>
                    <th className="px-5 py-2 font-medium">Framework</th>
                    <th className={TH}>Clause</th>
                    <th className={TH}>Requirement</th>
                    <th className={TH}>Evidence</th>
                    <th className="px-5 py-2 text-right font-medium">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {report.controls.map((c) => (
                    <tr key={`${c.framework}-${c.ref}`} className={ROW}>
                      <td className="px-5 py-2.5 font-medium whitespace-nowrap text-paper">{c.framework}</td>
                      <td className="px-3 py-2.5 text-paper-2">{c.ref}</td>
                      <td className="px-3 py-2.5 text-paper-2">{c.requirement}</td>
                      <td className="ident px-3 py-2.5 text-[12px] text-paper-3">{c.evidence ?? ""}</td>
                      <td className="tabular px-5 py-2.5 text-right font-semibold text-paper">{figure(c.value)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>

          <Section
            id="reportable"
            title="Reportable within 24 hours"
            hint="Known exploited findings, which CRA Article 14 asks to be reported within 24 hours"
          >
            {report.reportable_24h.length === 0 ? (
              <p className="px-5 pb-5 text-[13.5px] text-paper-2">Nothing in this run meets the threshold.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[920px] border-collapse text-[13px]">
                  <thead>
                    <tr className={HEAD_ROW}>
                      <th className="px-5 py-2 font-medium">Advisory</th>
                      <th className={TH}>Component</th>
                      <th className={TH}>Application</th>
                      <th className={`${TH} text-right`}>CVSS</th>
                      <th className={`${TH} text-right`}>EPSS</th>
                      <th className={`${TH} text-right`}>Depth</th>
                      <th className="px-5 py-2 font-medium">Why it is reportable</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.reportable_24h.map((r) => (
                      <tr key={`${r.cve}-${r.app}`} className={`${ROW} hover:bg-slab-2`}>
                        <td className="px-5 py-2.5">
                          <span className="flex items-center gap-2">
                            <span className="ident text-[12.5px] text-paper">{r.cve}</span>
                            {/^CISA KEV/i.test(r.reason) ? <Tag kind="kev" /> : null}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <Component id={r.component} />
                        </td>
                        <td className="px-3 py-2.5">
                          <Link href={`/apps/${r.app}`} className="font-medium text-paper hover:text-accent-text">
                            {nameOf.get(r.app) ?? r.app}
                          </Link>
                          <span className="ident ml-2 text-[12px] text-paper-3">{r.app}</span>
                        </td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{r.cvss.toFixed(1)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{(r.epss * 100).toFixed(1)}%</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{r.depth}</td>
                        <td className="px-5 py-2.5 text-paper-2">{r.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          <Section id="actions" title="What to do, in order" hint="Ranked by the risk each change removes">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] border-collapse text-[13px]">
                <thead>
                  <tr className={HEAD_ROW}>
                    <th className="w-12 px-5 py-2 text-right font-medium">Rank</th>
                    <th className={TH}>Change</th>
                    <th className={TH}>Applications</th>
                    <th className="px-5 py-2 text-right font-medium" aria-sort="descending">
                      Risk removed
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {report.top_actions.map((a, i) => (
                    <tr key={`${a.library}-${i}`} className={ROW}>
                      <td className="tabular px-5 py-2.5 text-right text-paper-3">{i + 1}</td>
                      <td className="px-3 py-2.5 text-paper">
                        {prose(a.action)}
                        {a.cves.length ? (
                          <span className="ident mt-0.5 block text-[12px] text-paper-3">{a.cves.join(", ")}</span>
                        ) : null}
                      </td>
                      <td className="px-3 py-2.5 text-paper-2">
                        {a.apps.map((id, k) => (
                          <span key={id}>
                            {k > 0 ? ", " : null}
                            <Link href={`/apps/${id}`} className="hover:text-accent-text">
                              {nameOf.get(id) ?? id}
                            </Link>
                          </span>
                        ))}
                      </td>
                      <td className="tabular px-5 py-2.5 text-right font-semibold text-paper">
                        {Math.round(Math.abs(a.delta_risk))}
                        <span className="ml-1 font-normal text-paper-3">pts</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>
        </Panel>
      </main>
    </>
  );
}
