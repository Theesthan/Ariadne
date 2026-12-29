import { PageHeader } from "@/components/shell/PageHeader";
import { CallPath, EdgeLegend, VerdictMark, describeReason } from "@/components/charts/CallPath";
import { Panel, PanelHead } from "@/components/ui/primitives";
import { API_BASE } from "@/lib/api";
import {
  REACHABILITY,
  coverageLabel,
  stateOf,
  type ReachabilityState,
  type ReachabilityTrace,
} from "@/lib/reachability";

export const dynamic = "force-dynamic";

type Source = {
  app_id: string;
  family: string;
  description: string;
  notice: string;
  advisories: string[];
  cases: number;
};

type Row = { source: Source; advisory: string; trace: ReachabilityTrace | null };

const STATES: ReachabilityState[] = ["REACHABLE", "POTENTIALLY_REACHABLE", "NOT_OBSERVED", "UNKNOWN"];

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
const sentence = (s: string) => {
  const t = s.replace(/_/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
};

/** What the trace holds, in one line: its paths and any unproven hop, or why there is none. */
function evidenceOf(trace: ReachabilityTrace | null): string {
  if (!trace) return "No trace returned";
  const paths = (trace.paths ?? []).filter((p) => p.nodes.length > 0);
  if (paths.length === 0) {
    const [first] = trace.unresolved_reasons ?? [];
    return first ? describeReason(first).text : "No call path was resolved";
  }
  const hops = Math.max(...paths.map((p) => Math.max(0, p.nodes.length - 1)));
  const unproven = paths.flatMap((p) => p.edges ?? []).filter((e) => e.certainty !== "resolved").length;
  const longest = paths.length > 1 ? `, longest ${plural(hops, "call")}` : `, ${plural(hops, "call")}`;
  return `${plural(paths.length, "path")}${longest}${unproven ? `, ${unproven} unproven` : ", all resolved"}`;
}

/** The symbols the analyser looked for, and whether the mapping behind them is real or a fixture. */
function MappingNote({ trace }: { trace: ReachabilityTrace | null }) {
  const mapped = (trace?.mapping_evidence ?? []).filter((m) => m.version_in_range !== false && m.symbol_fqn);
  if (mapped.length === 0) return null;
  const symbols = [...new Set(mapped.map((m) => m.symbol_fqn as string))];
  const [m] = mapped;
  return (
    <p>
      Looked for{" "}
      {symbols.map((s, i) => (
        <span key={s}>
          {i > 0 ? ", " : null}
          <span className="ident text-paper-2">{s}</span>
        </span>
      ))}
      {m.observed_version ? (
        <>
          {" "}in version <span className="ident text-paper-2">{m.observed_version}</span>
        </>
      ) : null}
      {m.affected_version_range ? (
        <>
          , affected <span className="ident text-paper-2">{m.affected_version_range}</span>
        </>
      ) : null}
      .{mapped.some((x) => x.synthetic) ? <span className="text-paper"> This symbol mapping is synthetic test data.</span> : null}
    </p>
  );
}

function Tallies({ rows }: { rows: Row[] }) {
  const count = (state: ReachabilityState) => rows.filter((r) => stateOf(r.trace) === state).length;
  return (
    <ul className="grid grid-cols-2 gap-x-6 gap-y-4 px-4 pb-4 sm:grid-cols-4">
      {STATES.map((state) => (
        <li key={state} className="min-w-0">
          <span className="tabular block text-[28px] leading-none font-semibold text-paper">{count(state)}</span>
          <VerdictMark state={state} className="mt-2" />
        </li>
      ))}
    </ul>
  );
}

function VerdictTable({ rows }: { rows: Row[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[920px] border-collapse text-[13px]">
        <thead>
          <tr className="border-y border-rule text-left text-[12px] text-paper-3">
            <th className="px-4 py-2 font-medium">Application</th>
            <th className="px-3 py-2 font-medium">Advisory</th>
            <th className="px-3 py-2 font-medium">Verdict</th>
            <th className="px-3 py-2 font-medium">Evidence</th>
            <th className="px-3 py-2 text-right font-medium">Call edges resolved</th>
            <th className="px-4 py-2 font-medium">
              <span className="sr-only">Trace</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ source, advisory, trace }) => {
            const c = trace?.coverage;
            return (
              <tr
                key={source.app_id}
                data-trace={source.app_id}
                className="border-b border-rule last:border-0 hover:bg-slab-2"
              >
                <td className="px-4 py-2.5">
                  <span className="font-medium text-paper">{sentence(source.family)}</span>
                  <span className="ident ml-2 text-[12px] text-paper-3">{source.app_id}</span>
                </td>
                <td className="ident px-3 py-2.5 text-[12.5px] text-paper-2">{advisory || "none"}</td>
                <td className="px-3 py-2.5 whitespace-nowrap">
                  <VerdictMark state={stateOf(trace)} />
                </td>
                <td className="max-w-[38ch] px-3 py-2.5 text-paper-2">{evidenceOf(trace)}</td>
                <td className="tabular px-3 py-2.5 text-right text-paper-2">
                  {c?.total_edges ? `${c.resolved_edges ?? 0} of ${c.total_edges}` : "not measured"}
                </td>
                <td className="px-4 py-2.5 text-right">
                  <a
                    href={`#trace-${source.app_id}`}
                    className="font-medium whitespace-nowrap text-accent-text transition-colors duration-150 ease-out hover:underline motion-reduce:transition-none"
                  >
                    View trace
                  </a>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function TracePanel({ source, advisory, trace }: Row) {
  const state = stateOf(trace);
  const scope = coverageLabel(trace?.coverage);
  return (
    <div id={`trace-${source.app_id}`} className="min-w-0 scroll-mt-24">
      <Panel className="flex h-full flex-col">
        <PanelHead title={sentence(source.family)} hint={`${source.app_id}, ${advisory || "no advisory"}`}>
          <VerdictMark state={state} />
        </PanelHead>
        <p className="px-4 pb-3 text-[13px] text-paper-2">{source.description}</p>
        <CallPath trace={trace} />
        <div className="mt-auto space-y-1.5 border-t border-rule px-4 py-3 text-[12px] text-paper-3">
          <p>{REACHABILITY[state].policy}</p>
          <MappingNote trace={trace} />
          {scope ? <p>Searched: {scope}.</p> : null}
        </div>
      </Panel>
    </div>
  );
}

export default async function ReachabilityPage() {
  const sources = await load<Source[]>("/api/reachability/sources", []);
  const rows: Row[] = await Promise.all(
    sources.map(async (source) => {
      const advisory = source.advisories[0] ?? "";
      const trace = await load<ReachabilityTrace | null>(
        `/api/reachability?${new URLSearchParams({ app_id: source.app_id, cve_id: advisory })}`,
        null,
      );
      return { source, advisory, trace };
    }),
  );

  const versions = [...new Set(rows.map((r) => r.trace?.analyzer_version).filter((v): v is string => Boolean(v)))];
  const analyser = versions.length === 1 ? `, analyser ${versions[0].split("/").pop()}` : "";
  const notices = [...new Set(sources.map((s) => s.notice).filter(Boolean))];

  return (
    <>
      <PageHeader
        title="Reachability"
        scope={sources.length ? `${plural(sources.length, "application")} with source bound${analyser}` : "No source bound"}
      />

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        {rows.length === 0 ? (
          <Panel className="p-8">
            <h2 className="text-[16px] font-semibold">No source is bound</h2>
            <p className="mt-2 max-w-[62ch] text-[13.5px] text-paper-2">
              Reachability needs the application source, not just its bill of materials. Bind a repository, or start the
              engine if it is not answering, and the call paths appear here.
            </p>
          </Panel>
        ) : (
          <>
            <Panel>
              <PanelHead
                title="Does the application call the vulnerable code?"
                hint="A version match says a package is present. This says whether anything in the source reaches it."
              />
              <Tallies rows={rows} />
              <VerdictTable rows={rows} />
              <div className="space-y-2 border-t border-rule px-4 py-3">
                <EdgeLegend />
                <p className="text-[12px] text-paper-3">
                  Not observed means nothing was found inside the scope that was searched. It is an absence of evidence,
                  never evidence of absence, and it suppresses nothing. Unknown means the analyser could not decide, and
                  it says so rather than guess.
                </p>
              </div>
            </Panel>

            <div className="grid items-stretch gap-4 xl:grid-cols-2">
              {rows.map((row) => (
                <TracePanel key={row.source.app_id} {...row} />
              ))}
            </div>

            {notices.map((n) => (
              <p key={n} className="text-[12px] text-paper-3">
                {n}
              </p>
            ))}
          </>
        )}
      </main>
    </>
  );
}
