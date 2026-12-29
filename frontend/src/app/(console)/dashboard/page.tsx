import Link from "next/link";
import { PageHeader } from "@/components/shell/PageHeader";
import { SharedExposure } from "@/components/charts/SharedExposure";
import { DepthHistogram, SeverityBar } from "@/components/charts/primitives";
import {
  Banner,
  Button,
  Empty,
  Kpi,
  LinkTabs,
  Panel,
  PanelHead,
  SeverityMark,
  Tag,
  severityOf,
  type Severity,
} from "@/components/ui/primitives";
import { API_BASE, type Action, type AppRisk, type ContagionTarget, type Finding } from "@/lib/api";
import { filterApps, parseSort, sortApps, type SortKey } from "@/lib/applications";

export const dynamic = "force-dynamic";

type Summary = {
  apps: number;
  dependencies: number;
  findings: number;
  kev: number;
  exploitable: number;
  max_depth: number;
};

type Params = { [key: string]: string | string[] | undefined };

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const listOf = (items: string[]) => new Intl.ListFormat("en", { type: "conjunction" }).format(items);

/**
 * Everything the page draws that is not on `/api/summary` comes from the findings themselves.
 *
 * There is no distribution endpoint, and the summary's counts are status counts, not severities.
 * Deriving one from the other would be inventing a number, so the page reads the real rows: ten
 * parallel reads against a local engine, on a page that is already rendered per request.
 */
async function readFindings(apps: AppRisk[]) {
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
  // Depth is a distance, not a risk, so its bars stay in the neutral series colour.
  const depthBins = [...byDepth.keys()]
    .sort((a, b) => a - b)
    .map((depth) => ({ depth, value: byDepth.get(depth) ?? 0 }));

  // What the search box can find for each application: its packages and its advisories.
  const terms = Object.fromEntries(
    apps.map((a, i) => [
      a.app_id,
      perApp[i].flatMap((f) => (f.cve_id ? [f.library_name, f.cve_id] : [f.library_name])),
    ]),
  );

  return { severity, depthBins, counted: findings.length, terms, kev: worstKev(findings) };
}

/** The known-exploited component installed in the most applications, if there is one. */
function worstKev(findings: Finding[]) {
  const groups = new Map<string, Finding[]>();
  for (const f of findings.filter((x) => x.kev)) {
    const key = `${f.library_name}@${f.version}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const rows = [...groups.values()].sort((a, b) => b.length - a.length)[0];
  if (!rows) return null;
  const depths = [...new Set(rows.map((r) => r.depth))].sort((a, b) => a - b);
  return {
    library: rows[0].library_name,
    version: rows[0].version,
    cves: [...new Set(rows.map((r) => r.cve_id).filter((c): c is string => Boolean(c)))],
    apps: new Set(rows.map((r) => r.app_id)).size,
    depth: depths.length === 1 ? `${depths[0]}` : `${depths[0]} to ${depths[depths.length - 1]}`,
  };
}

function actionTitle(a: Action) {
  if (a.to_version) return `${a.kind === "upgrade" ? "Upgrade" : "Refresh"} ${a.library} ${a.from_versions[0]} to ${a.to_version}`;
  return a.action.split(":")[0];
}

function tableHref(p: { q: string; sort: SortKey; crit: string }) {
  const sp = new URLSearchParams();
  if (p.q) sp.set("q", p.q);
  if (p.sort !== "risk") sp.set("sort", p.sort);
  if (p.crit) sp.set("crit", p.crit);
  const s = sp.toString();
  return `/dashboard${s ? `?${s}` : ""}#applications`;
}

const SORT_LABEL: Record<SortKey, string> = {
  risk: "By risk score",
  criticality: "By criticality",
  owner: "By owner",
};
const CRITS = ["", "critical", "high", "medium", "low"];

export default async function DashboardPage({ searchParams }: { searchParams: Promise<Params> }) {
  const params = await searchParams;
  const q = first(params.q).trim().slice(0, 80);
  const sort = parseSort(params.sort);
  const crit = CRITS.includes(first(params.crit)) ? first(params.crit) : "";

  const [summary, apps, actions, targets] = await Promise.all([
    load<Summary | null>("/api/summary", null),
    load<AppRisk[]>("/api/apps", []),
    load<Action[]>("/api/remediation?limit=5", []),
    load<ContagionTarget[]>("/api/contagion?limit=10", []),
  ]);

  if (!summary) {
    return (
      <>
        <PageHeader title="Exposure" />
        <main className="px-5 pb-8 lg:px-7">
          <Panel className="p-8">
            <h2 className="text-[16px] font-semibold">The engine is not answering</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              Nothing on this page can be shown without it. Start the analyzer and reload:
              <code className="ident ml-1.5 text-paper">uvicorn app.main:app</code>
            </p>
          </Panel>
        </main>
      </>
    );
  }

  const { severity, depthBins, counted, terms, kev } = await readFindings(apps);
  const nameOf = new Map(apps.map((a) => [a.app_id, a.name]));
  const tiers = apps.reduce<Record<string, number>>(
    (acc, a) => ({ ...acc, [a.business_criticality]: (acc[a.business_criticality] ?? 0) + 1 }),
    {},
  );
  const [top, next] = actions;
  const rows = sortApps(filterApps(apps, { q, crit, cves: terms }), sort);
  const filtered = Boolean(q || crit);

  return (
    <>
      <PageHeader
        title="Exposure"
        scope={`${plural(summary.apps, "application")}, ${plural(summary.dependencies, "component")}`}
      >
        <Button href="/report">Export report</Button>
      </PageHeader>

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        {kev ? (
          <Banner action={<Link href="/remediation" className="text-[13px] font-medium text-accent-text hover:underline">Review fix</Link>}>
            <b className="ident font-medium">
              {kev.library} {kev.version}
            </b>{" "}
            is known exploited ({kev.cves.join(", ")}). It sits at depth {kev.depth} in{" "}
            {plural(kev.apps, "application")}.
          </Banner>
        ) : null}

        <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
          <Kpi
            id="applications"
            href="/dashboard?sort=criticality#applications"
            label="Applications"
            value={summary.apps}
            sub={`${tiers.critical ?? 0} critical, ${tiers.high ?? 0} high`}
          />
          <Kpi id="components" href="/report" label="Components" value={summary.dependencies} sub="across all applications" />
          <Kpi
            id="known-exploited"
            href="/contagion"
            label="Known exploited"
            tag={<Tag kind="kev" />}
            value={summary.kev}
            tone="var(--sev-4)"
            sub="findings on the CISA KEV list"
          />
          <Kpi
            id="likely-exploited"
            href="/remediation"
            label="Likely exploited"
            tag={<Tag kind="epss" />}
            value={summary.exploitable}
            tone="var(--sev-3)"
            sub="findings with EPSS of 8.8% or more"
          />
        </div>

        <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.15fr)]">
          <Panel>
            <PanelHead title="Findings by severity" hint={`${counted} components assessed`} />
            <div className="px-4 pb-4">
              <SeverityBar counts={severity} height={10} legend="list" />
            </div>
          </Panel>

          <Panel>
            <PanelHead title="Top shared exposures" hint="One fix clears every application listed" />
            <ul className="px-4 pb-2">
              {targets.slice(0, 4).map((t) => (
                <li key={t.target} className="border-t border-rule first:border-t-0">
                  <Link
                    href={`/contagion?target=${encodeURIComponent(t.target)}`}
                    className="-mx-2 flex items-center gap-3 rounded-[var(--r-sm)] px-2 py-2.5 transition-colors duration-150 hover:bg-slab-2"
                  >
                    <span className="min-w-0 flex-1">
                      <span className="ident block truncate text-[13px] text-paper">{t.target}</span>
                      <span className="ident block truncate text-[12px] text-paper-3">
                        {t.cves.length === 1 ? t.cves[0] : plural(t.cves.length, "CVE")}
                      </span>
                    </span>
                    {t.kev ? <Tag kind="kev" /> : null}
                    <span className="tabular shrink-0 text-[13px] text-paper-2">{plural(t.apps.length, "app")}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </Panel>

          {top ? (
            <Panel className="flex flex-col lg:col-span-2 xl:col-span-1">
              <PanelHead title="Fix this first" hint="Largest risk removed by one change" />
              <div className="flex flex-1 flex-col gap-3.5 px-4 pb-4">
                <p className="ident text-[16px] leading-snug font-medium text-paper">{actionTitle(top)}</p>
                <dl className="grid grid-cols-3 gap-3">
                  {[
                    [top.clears.length, "findings cleared"],
                    [Math.round(Math.abs(top.delta_risk)), "risk points"],
                    [top.apps.length, top.apps.length === 1 ? "application" : "applications"],
                  ].map(([n, label]) => (
                    <div key={label}>
                      <dd className="tabular text-[24px] leading-none font-semibold text-paper">{n}</dd>
                      <dt className="mt-1 text-[12px] text-paper-3">{label}</dt>
                    </div>
                  ))}
                </dl>
                <p className="text-[13px] text-paper-2">
                  Clears {top.cves.length ? listOf(top.cves) : "the finding"} in{" "}
                  {listOf(top.apps.map((id) => nameOf.get(id) ?? id))}.
                </p>
                <div className="mt-auto flex flex-wrap items-center gap-3 pt-1">
                  <Button href="/remediation" variant="primary">
                    Open remediation
                  </Button>
                  <span className="text-[12px] text-paper-3">Effort: {plural(top.effort, "change")}</span>
                </div>
                {next ? (
                  <p className="border-t border-rule pt-3 text-[12.5px] text-paper-3">
                    Next: <span className="text-paper-2">{actionTitle(next)}</span>,{" "}
                    {Math.round(Math.abs(next.delta_risk))} points
                  </p>
                ) : null}
              </div>
            </Panel>
          ) : null}
        </div>

        <Panel>
          <div id="applications" className="flex scroll-mt-24 flex-wrap items-center gap-x-4 gap-y-2 px-4 pt-3.5 pb-3">
            <h2 className="text-[14px] font-semibold text-paper">Applications</h2>
            <LinkTabs
              label="Sort applications"
              tabs={(Object.keys(SORT_LABEL) as SortKey[]).map((key) => ({
                href: tableHref({ q, sort: key, crit }),
                label: SORT_LABEL[key],
                current: key === sort,
              }))}
            />
            <div className="ml-auto">
              <LinkTabs
                label="Filter by criticality"
                tabs={CRITS.map((c) => ({
                  href: tableHref({ q, sort, crit: c }),
                  label: c ? c[0].toUpperCase() + c.slice(1) : "All",
                  current: c === crit,
                }))}
              />
            </div>
          </div>

          {filtered ? (
            <p className="flex items-center gap-3 border-t border-rule px-4 py-2 text-[12.5px] text-paper-2">
              {`${rows.length} of ${plural(apps.length, "application")} match`}
              {q ? <span className="ident text-paper">&ldquo;{q}&rdquo;</span> : null}
              {crit ? ` at ${crit} criticality` : null}
              <Link href="/dashboard#applications" className="ml-auto font-medium text-accent-text hover:underline">
                Clear
              </Link>
            </p>
          ) : null}

          {rows.length === 0 ? (
            <Empty
              title={`No application matches${q ? ` "${q}"` : ""}. Search by application, owner, package or CVE.`}
              action={<Button href="/dashboard#applications">Show all applications</Button>}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[980px] border-collapse text-[13px]">
                <thead>
                  <tr className="border-y border-rule text-left text-[12px] text-paper-3">
                    <th className="px-4 py-2 font-medium">Application</th>
                    <th className="px-3 py-2 font-medium" aria-sort={sort === "criticality" ? "descending" : undefined}>
                      Criticality
                    </th>
                    <th className="px-3 py-2 font-medium" aria-sort={sort === "owner" ? "ascending" : undefined}>
                      Owner
                    </th>
                    <th className="px-3 py-2 text-right font-medium" aria-sort={sort === "risk" ? "descending" : undefined}>
                      Risk score
                    </th>
                    <th className="px-3 py-2 text-right font-medium">Vulnerable</th>
                    <th className="px-3 py-2 text-right font-medium">Transitive</th>
                    <th className="px-3 py-2 text-right font-medium">License</th>
                    <th className="px-3 py-2 text-right font-medium">Unmaintained</th>
                    <th className="px-4 py-2 font-medium">Top finding</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => {
                    const c = a.counts ?? {};
                    return (
                      <tr key={a.app_id} data-app-row={a.app_id} className="border-b border-rule last:border-0 hover:bg-slab-2">
                        <td className="px-4 py-2.5">
                          <Link href={`/apps/${a.app_id}`} className="font-medium text-paper hover:text-accent-text">
                            {a.name}
                          </Link>
                          <span className="ident ml-2 text-[12px] text-paper-3">{a.app_id}</span>
                        </td>
                        <td className="px-3 py-2.5">
                          <SeverityMark severity={severityOf(a.business_criticality)} />
                        </td>
                        <td className="px-3 py-2.5 text-paper-2">{a.owner}</td>
                        <td className="tabular px-3 py-2.5 text-right font-semibold text-paper">{a.risk_score.toFixed(1)}</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{c.vulnerable ?? 0}</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{c.transitive_vuln ?? 0}</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{c.license_conflict ?? 0}</td>
                        <td className="tabular px-3 py-2.5 text-right text-paper-2">{c.unmaintained ?? 0}</td>
                        <td className="ident px-4 py-2.5 text-[12.5px] text-paper-2">{a.top_finding ?? "nothing outstanding"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
          <Panel>
            <PanelHead
              title="Where one fix clears several applications"
              hint="Components on the left, every application they are installed in on the right"
            />
            <SharedExposure targets={targets} apps={apps} />
          </Panel>
          <Panel>
            <PanelHead title="How deep the advisories sit" hint="Advisory findings at each dependency depth" />
            <div className="px-4 pb-4">
              <DepthHistogram bins={depthBins} />
            </div>
          </Panel>
        </div>
      </main>
    </>
  );
}
