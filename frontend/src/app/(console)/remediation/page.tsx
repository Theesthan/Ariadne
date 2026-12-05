import { Topbar } from "@/components/shell/Topbar";
import { Panel, PanelHead } from "@/components/ui/primitives";
import { API_BASE, type Action } from "@/lib/api";

export const dynamic = "force-dynamic";

async function load(): Promise<Action[]> {
  try {
    const res = await fetch(`${API_BASE}/api/remediation?limit=25`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as Action[]) : [];
  } catch {
    return [];
  }
}

/**
 * Upgrades clear advisories, so they wear the severity ramp. A licence conflict and an
 * unmaintained package are not severities and must not borrow its hue, so they take the cool
 * series slots: warm means risk, everywhere, without exception.
 */
const KIND: Record<Action["kind"], { label: string; tone: string }> = {
  upgrade: { label: "Upgrade", tone: "var(--sev-4)" },
  replace_license: { label: "Licence", tone: "var(--series-1)" },
  refresh: { label: "Unmaintained", tone: "var(--series-3)" },
};

export default async function RemediationPage() {
  const actions = await load();
  const total = actions.reduce((sum, a) => sum + Math.abs(a.delta_risk), 0);
  const ceiling = Math.max(1, ...actions.map((a) => Math.abs(a.delta_risk)));

  return (
    <>
      <Topbar title="Remediation" />
      <main className="space-y-5 p-5 lg:p-7">
        {actions.length === 0 ? (
          <Panel className="p-8">
            <h2 className="text-[16px]">Nothing queued</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              Either every finding is already cleared, or the engine is not answering. Run an
              analysis and reload.
            </p>
          </Panel>
        ) : (
          <>
            <Panel>
              <PanelHead
                title="Work in the order that removes the most risk"
                hint={`${actions.length} actions, ${Math.round(total)} risk points if all are taken`}
              />
              {/* The queue as a shape: bar length is risk removed, so the order is visible before
                  a single word is read. */}
              <ol className="space-y-px">
                {actions.map((a, i) => {
                  const kind = KIND[a.kind] ?? KIND.upgrade;
                  const removed = Math.abs(a.delta_risk);
                  return (
                    <li
                      key={`${a.library}-${i}`}
                      className="grid items-center gap-4 border-t border-rule px-5 py-3.5 transition-colors hover:bg-[#ffffff05] sm:grid-cols-[minmax(0,1fr)_minmax(0,16rem)_auto]"
                    >
                      <div className="min-w-0">
                        <p className="ident truncate text-[13.5px] text-paper">
                          {a.kind === "upgrade" && a.to_version
                            ? `${a.library} ${a.from_versions[0]} to ${a.to_version}`
                            : a.library}
                        </p>
                        <p className="mt-1 truncate text-[12.5px] text-paper-3">
                          <span style={{ color: kind.tone }}>{kind.label}</span>
                          {a.cves.length > 0 ? `, clears ${a.cves.join(", ")}` : ""}
                          {a.apps.length > 0
                            ? `, ${a.apps.length} ${a.apps.length === 1 ? "application" : "applications"}`
                            : ""}
                        </p>
                      </div>

                      <span className="relative hidden h-2 rounded-full bg-[#ffffff0a] sm:block">
                        <span
                          className="absolute inset-y-0 left-0 rounded-full"
                          style={{
                            width: `${Math.max(3, (removed / ceiling) * 100)}%`,
                            background: kind.tone,
                          }}
                        />
                      </span>

                      <span className="tabular shrink-0 text-right text-[15px] text-paper">
                        {Math.round(removed)}
                        <span className="ml-1 text-[11.5px] text-paper-3">pts</span>
                      </span>
                    </li>
                  );
                })}
              </ol>
              <p className="border-t border-rule px-5 py-3 text-[12px] text-paper-3">
                Points are the risk the deterministic engine removes if the action is taken. Effort
                is not modelled, so this is a ranking by value, not by cost.
              </p>
            </Panel>
          </>
        )}
      </main>
    </>
  );
}
