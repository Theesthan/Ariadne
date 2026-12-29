import type { ReactNode } from "react";
import { PageHeader } from "@/components/shell/PageHeader";
import { Button, Panel, PanelHead } from "@/components/ui/primitives";
import { API_BASE, type Action, type AppRisk } from "@/lib/api";

export const dynamic = "force-dynamic";

const LIMIT = 25;

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as T) : fallback;
  } catch {
    return fallback;
  }
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const listOf = (items: string[]) => new Intl.ListFormat("en", { type: "conjunction" }).format(items);
const points = (a: Action) => Math.round(Math.abs(a.delta_risk));
const Id = ({ children }: { children: ReactNode }) => <span className="ident">{children}</span>;

/** The finding class an action clears, in the dashboard's own column vocabulary. */
const KIND: Record<Action["kind"], string> = {
  upgrade: "Vulnerability",
  replace_license: "License conflict",
  refresh: "Unmaintained",
};

/** Written from the fields, so the engine's arrow character never reaches the page. */
function ActionTitle({ a }: { a: Action }) {
  const lib = <Id>{a.library}</Id>;
  if (a.kind === "upgrade" && a.to_version) {
    return (
      <>
        Upgrade {lib} from <Id>{a.from_versions.join(", ")}</Id> to <Id>{a.to_version}</Id>
      </>
    );
  }
  if (a.kind === "upgrade") return <>Isolate or replace {lib}</>;
  if (a.kind === "replace_license") return <>Replace or re-license {lib}</>;
  return <>Refresh or replace {lib}</>;
}

/** The second line: what the action clears. The licence and reason are the engine's own words. */
function ActionDetail({ a }: { a: Action }) {
  const [head, ...tail] = a.action.split(": ");
  const reason = tail.join(": ").replace(/\(>(\d+)y\)/, "for more than $1 years");
  const versions = <Id>{a.from_versions.join(", ")}</Id>;
  if (a.kind === "upgrade") {
    return (
      <>
        {a.cves.length ? <Id>{a.cves.join(", ")}</Id> : null}
        {a.to_version ? null : (
          <>
            {a.cves.length ? ", " : ""}no patch for {versions}
          </>
        )}
      </>
    );
  }
  const license = a.kind === "replace_license" ? head.match(/\(([^)]+)\)$/)?.[1] : null;
  return (
    <>
      {license ? (
        <>
          <Id>{license}</Id>,{" "}
        </>
      ) : null}
      {reason ? `${reason}, ` : ""}installed {versions}
    </>
  );
}

function TopAction({ a, names }: { a: Action; names: Map<string, string> }) {
  const stats: [number, string][] = [
    [a.clears.length, a.clears.length === 1 ? "finding cleared" : "findings cleared"],
    [points(a), "risk points"],
    [a.apps.length, a.apps.length === 1 ? "application" : "applications"],
    [a.effort, a.effort === 1 ? "change" : "changes"],
  ];
  return (
    <Panel>
      <PanelHead title="Fix this first" hint="Largest risk removed by one change" />
      <div data-top-action={a.library} className="flex flex-col gap-4 px-4 pb-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0 space-y-3">
          <p className="text-[18px] leading-snug font-semibold text-paper">
            <ActionTitle a={a} />
          </p>
          <p className="text-[13px] text-paper-2">
            Clears {a.cves.length ? <Id>{listOf(a.cves)}</Id> : plural(a.clears.length, "finding")} in{" "}
            {listOf(a.apps.map((id) => names.get(id) ?? id))}.
          </p>
          <div className="flex flex-wrap gap-x-8 gap-y-3">
            {stats.map(([n, label]) => (
              <p key={label} className="flex flex-col">
                <span className="tabular text-[24px] leading-none font-semibold text-paper">{n}</span>
                <span className="mt-1 text-[12px] text-paper-3">{label}</span>
              </p>
            ))}
          </div>
        </div>
        <Button href={`/contagion?target=${encodeURIComponent(a.library)}`} variant="primary" className="shrink-0">
          Open blast radius
        </Button>
      </div>
    </Panel>
  );
}

function Queue({ actions, more }: { actions: Action[]; more: boolean }) {
  const total = actions.reduce((sum, a) => sum + Math.abs(a.delta_risk), 0);
  const ceiling = Math.max(1, ...actions.map((a) => Math.abs(a.delta_risk)));
  const effort = actions[0]?.effort ?? 1;
  const flat = actions.every((a) => a.effort === effort);
  return (
    <Panel>
      <PanelHead
        title="Queue"
        hint={`${more ? "Top " : ""}${plural(actions.length, "action")}, ${Math.round(total)} risk points if all are taken`}
      />
      <div className="overflow-x-auto">
        <table className="w-full min-w-[980px] border-collapse text-[13px]">
          <thead>
            <tr className="border-y border-rule text-left text-[12px] text-paper-3">
              <th className="w-12 px-4 py-2 text-right font-medium">Rank</th>
              <th className="px-3 py-2 font-medium">Action</th>
              <th className="px-3 py-2 font-medium">Kind</th>
              <th className="px-3 py-2 text-right font-medium">Findings cleared</th>
              <th className="px-3 py-2 text-right font-medium">Applications</th>
              <th className="px-3 py-2 text-right font-medium" aria-sort="descending">
                Risk removed
              </th>
              <th className="px-4 py-2 font-medium">Effort</th>
            </tr>
          </thead>
          <tbody>
            {actions.map((a, i) => (
              <tr key={`${a.kind}-${a.library}-${i}`} data-rank={i + 1} className="border-b border-rule last:border-0 hover:bg-slab-2">
                <td className="tabular px-4 py-2.5 text-right text-paper-3">{i + 1}</td>
                <td className="max-w-[46ch] px-3 py-2.5">
                  <p className="truncate font-medium text-paper">
                    <ActionTitle a={a} />
                  </p>
                  <p className="mt-0.5 truncate text-[12px] text-paper-3">
                    <ActionDetail a={a} />
                  </p>
                </td>
                <td className="px-3 py-2.5 whitespace-nowrap text-paper-2">{KIND[a.kind] ?? a.kind}</td>
                <td className="tabular px-3 py-2.5 text-right text-paper-2">{a.clears.length}</td>
                <td className="tabular px-3 py-2.5 text-right text-paper-2">{a.apps.length}</td>
                <td className="px-3 py-2.5">
                  <span className="flex items-center justify-end gap-3">
                    <span aria-hidden className="relative h-1.5 w-24 rounded-full bg-rule">
                      <span
                        className="absolute inset-y-0 left-0 rounded-full bg-ok"
                        style={{ width: `${Math.max(3, (Math.abs(a.delta_risk) / ceiling) * 100)}%` }}
                      />
                    </span>
                    <span className="tabular w-10 text-right font-semibold text-paper">{points(a)}</span>
                  </span>
                </td>
                <td className="px-4 py-2.5 whitespace-nowrap text-paper-2">{plural(a.effort, "change")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-rule px-4 py-3 text-[12px] text-paper-3">
        Points are the risk the deterministic engine removes if the action is taken.
        {flat ? ` Every action here is costed at ${plural(effort, "change")}, so the order is by risk removed alone.` : ""}
      </p>
    </Panel>
  );
}

export default async function RemediationPage() {
  const [loaded, apps] = await Promise.all([
    load<Action[]>(`/api/remediation?limit=${LIMIT + 1}`, []),
    load<AppRisk[]>("/api/apps", []),
  ]);
  const more = loaded.length > LIMIT;
  const actions = loaded.slice(0, LIMIT);
  const names = new Map(apps.map((a) => [a.app_id, a.name]));
  const [top] = actions;

  return (
    <>
      <PageHeader
        title="Remediation"
        scope={actions.length ? `${more ? "Top " : ""}${plural(actions.length, "action")}, ordered by risk removed` : "Nothing queued"}
      >
        <Button href="/report">Export report</Button>
      </PageHeader>

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        {top ? (
          <>
            <TopAction a={top} names={names} />
            <Queue actions={actions} more={more} />
          </>
        ) : (
          <Panel className="p-8">
            <h2 className="text-[16px] font-semibold">Nothing queued</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              Either every finding is already cleared, or the engine is not answering. Run an analysis and reload.
            </p>
          </Panel>
        )}
      </main>
    </>
  );
}
