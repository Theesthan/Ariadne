import { Topbar } from "@/components/shell/Topbar";
import { CallPath } from "@/components/charts/CallPath";
import { Panel, PanelHead } from "@/components/ui/primitives";
import { API_BASE } from "@/lib/api";
import { REACHABILITY, stateOf, type ReachabilityTrace } from "@/lib/reachability";

export const dynamic = "force-dynamic";

type Source = {
  app_id: string;
  family: string;
  description: string;
  notice: string;
  advisories: string[];
  cases: number;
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

export default async function ReachabilityPage() {
  const sources = await load<Source[]>("/api/reachability/sources", []);
  const traces = await Promise.all(
    sources.map(async (row) => ({
      row,
      trace: await load<ReachabilityTrace | null>(
        `/api/reachability?${new URLSearchParams({
          app_id: row.app_id,
          cve_id: row.advisories[0] ?? "",
        })}`,
        null,
      ),
    })),
  );

  const tally = traces.reduce<Record<string, number>>((acc, t) => {
    const state = stateOf(t.trace);
    acc[state] = (acc[state] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <>
      <Topbar title="Reachability" />
      <main className="space-y-5 p-5 lg:p-7">
        <Panel>
          <PanelHead
            title="Does the application actually call the vulnerable code?"
            hint="A version match says a package is present. This says whether anything reaches it."
          />
          <div className="flex flex-wrap gap-x-7 gap-y-3 px-5 pb-5">
            {(["REACHABLE", "POTENTIALLY_REACHABLE", "NOT_OBSERVED", "UNKNOWN"] as const).map(
              (state) => {
                const style = REACHABILITY[state];
                return (
                  <div key={state} className="flex items-baseline gap-2.5">
                    <span aria-hidden className="text-[13px]" style={{ color: style.tone }}>
                      {style.glyph}
                    </span>
                    <span className="tabular text-[20px] font-medium">{tally[state] ?? 0}</span>
                    <span className="text-[12.5px] text-paper-2">{style.label}</span>
                  </div>
                );
              },
            )}
          </div>
          <p className="border-t border-rule px-5 py-3 text-[12.5px] text-paper-3">
            Not observed means nothing was found inside the scope that was searched. It is an
            absence of evidence, never evidence of absence, and it suppresses nothing.
          </p>
        </Panel>

        {traces.length === 0 ? (
          <Panel className="p-8">
            <h2 className="text-[16px]">No source is bound</h2>
            <p className="mt-2 max-w-[62ch] text-[13.5px] text-paper-2">
              Reachability needs the application source, not just its bill of materials. Bind a
              repository and the call paths appear here.
            </p>
          </Panel>
        ) : (
          <div className="grid items-start gap-5 xl:grid-cols-2">
            {traces.map(({ row, trace }) => {
              const state = stateOf(trace);
              const style = REACHABILITY[state];
              return (
                <Panel key={row.app_id} className="min-w-0">
                  <PanelHead title={row.family.replace(/_/g, " ")} hint={row.description}>
                    <span
                      className="flex items-center gap-2 rounded-full border px-2.5 py-1 text-[11.5px]"
                      style={{ borderColor: "var(--rule)", color: style.tone }}
                    >
                      <span aria-hidden>{style.glyph}</span>
                      {style.label}
                    </span>
                  </PanelHead>
                  <CallPath trace={trace} />
                  <p className="border-t border-rule px-5 py-3 text-[12px] text-paper-3">
                    {style.policy}
                  </p>
                </Panel>
              );
            })}
          </div>
        )}
      </main>
    </>
  );
}
