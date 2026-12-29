/**
 * Reachability evidence, drawn: the call paths the analyser resolved, the verdict marks, and the
 * legend that says what a line means.
 *
 * One vocabulary everywhere: a solid line is a call the analyser resolved, a dashed line is a
 * call it could not prove (ambiguous or unresolved). It encodes the `certainty` each edge carries
 * and nothing else. A chain that looks continuous when it is not would be the single
 * most misleading thing this product could draw, so an unproven hop is also said in words.
 *
 * Reachability is not severity, so none of this borrows the severity hues: verdicts are told
 * apart by a drawn shape and a word, in neutrals.
 */
import {
  REACHABILITY,
  formatLocation,
  stateOf,
  type ReachabilityState,
  type ReachabilityTrace,
  type TraceEdge,
  type TraceNode,
  type TracePath,
} from "@/lib/reachability";

const NODE_LABEL: Record<TraceNode["node_type"], string> = {
  entrypoint: "entry point",
  function: "function",
  import: "import",
  package: "package",
  external_symbol: "vulnerable symbol",
  advisory: "advisory",
};

/** The engine's reason codes, in plain words. Unknown codes fall back to the code itself. */
const REASON: Record<string, string> = {
  no_resolved_path_from_entrypoint: "No resolved call path runs from a detected entry point to the vulnerable symbol.",
  dynamic_frontier_reachable: "An entry point reaches a dynamic call whose target the analyser cannot name, so it abstains.",
  unconnected_sink_caller: "A function that holds or leads to the vulnerable call is referenced somewhere the analyser did not connect.",
  entrypoint_coverage_insufficient: "The detected entry points reach too little of the source for a negative to be reported.",
  ambiguous_edge_on_every_path: "Every candidate path has an ambiguous or unresolved call.",
  version_outside_affected_range: "The installed version is outside the affected range.",
  version_unparseable: "The installed version could not be compared with the affected range.",
  no_entrypoints_detected: "No entry point was detected in the source.",
  no_sink_mapping: "No vulnerable symbol is mapped for this advisory.",
  no_symbol_mapping_for_advisory: "No vulnerable symbol is mapped for this advisory.",
  no_source_snapshot_bound: "No source code is bound to this application.",
  time_budget_exhausted: "The analysis stopped at its time budget.",
  node_budget_exhausted: "The analysis stopped at its node budget.",
  depth_budget_exhausted: "The analysis stopped at its depth budget.",
  path_budget_exhausted: "The analysis stopped at its path budget.",
};

/** A reason code split into its sentence and any detail the engine appended after a colon. */
export function describeReason(code: string): { text: string; detail: string | null; code: string } {
  const [key, ...rest] = code.split(":");
  return { text: REASON[key] ?? key.replace(/_/g, " "), detail: rest.length ? rest.join(":") : null, code: key };
}

const words = (s: string | undefined) => (s ?? "").replace(/_/g, " ");

/* ------------------------------------------------------------------------------------------ */
/* Verdict marks                                                                               */
/* ------------------------------------------------------------------------------------------ */

/**
 * Each verdict is a short thread from an entry point (the small dot on the left):
 * reachable runs solid to a filled target, potentially reachable runs dashed to a marked ring,
 * not observed has no thread to a hollow ring, unknown stops at a bar where the analyser lost it.
 */
function VerdictGlyph({ state }: { state: ReachabilityState }) {
  return (
    <svg width="28" height="12" viewBox="0 0 28 12" aria-hidden className="shrink-0" fill="none" stroke="currentColor" strokeLinecap="round">
      <circle cx="3" cy="6" r="1.8" fill="currentColor" stroke="none" />
      {state === "REACHABLE" ? (
        <>
          <path d="M5.5 6H19" strokeWidth="1.6" />
          <circle cx="23.2" cy="6" r="3.6" fill="currentColor" stroke="none" />
        </>
      ) : null}
      {state === "POTENTIALLY_REACHABLE" ? (
        <>
          <path d="M5.5 6H18.5" strokeWidth="1.6" strokeDasharray="2.4 2.2" strokeLinecap="butt" />
          <circle cx="23.2" cy="6" r="3.3" strokeWidth="1.5" />
          <circle cx="23.2" cy="6" r="1.4" fill="currentColor" stroke="none" />
        </>
      ) : null}
      {state === "NOT_OBSERVED" ? <circle cx="23.2" cy="6" r="3.3" strokeWidth="1.5" /> : null}
      {state === "UNKNOWN" ? (
        <>
          <path d="M5.5 6H12" strokeWidth="1.6" />
          <path d="M14.5 2.2V9.8" strokeWidth="1.8" />
        </>
      ) : null}
    </svg>
  );
}

const VERDICT_TONE: Record<ReachabilityState, string> = {
  REACHABLE: "text-paper",
  POTENTIALLY_REACHABLE: "text-paper",
  NOT_OBSERVED: "text-paper-2",
  UNKNOWN: "text-paper-2",
};

/** A verdict: always the drawn mark and the word, never one without the other. */
export function VerdictMark({ state, className = "" }: { state: ReachabilityState; className?: string }) {
  return (
    <span data-verdict={state} className={`inline-flex items-center gap-2 text-[13px] ${VERDICT_TONE[state]} ${className}`}>
      <VerdictGlyph state={state} />
      <span>{REACHABILITY[state].label}</span>
    </span>
  );
}

/** What a line means, said in words beside a sample of each. */
export function EdgeLegend() {
  const sample = (dashed: boolean) => (
    <svg width="26" height="8" viewBox="0 0 26 8" aria-hidden className="shrink-0">
      <line data-legend x1="1" x2="25" y1="4" y2="4" stroke="var(--paper-2)" strokeWidth="1.6" strokeDasharray={dashed ? "3 3" : undefined} />
    </svg>
  );
  return (
    <ul className="flex flex-wrap items-center gap-x-6 gap-y-1.5 text-[12.5px] text-paper-2">
      <li className="inline-flex items-center gap-2">
        {sample(false)}
        Solid line: a call the analyser resolved
      </li>
      <li className="inline-flex items-center gap-2">
        {sample(true)}
        Dashed line: a possible call, ambiguous or unresolved
      </li>
    </ul>
  );
}

/* ------------------------------------------------------------------------------------------ */
/* Call paths                                                                                  */
/* ------------------------------------------------------------------------------------------ */

function NodeMarker({ type }: { type: TraceNode["node_type"] }) {
  if (type === "entrypoint") {
    return <rect x="4" y="4" width="8" height="8" rx="1.5" fill="var(--slab)" stroke="var(--paper-2)" strokeWidth="1.5" />;
  }
  if (type === "external_symbol") return <circle cx="8" cy="8" r="4.5" fill="var(--paper)" />;
  if (type === "function") return <circle cx="8" cy="8" r="3" fill="var(--paper-3)" />;
  return <circle cx="8" cy="8" r="3" fill="var(--slab)" stroke="var(--paper-3)" strokeWidth="1.5" />;
}

function EdgeNote({ edge }: { edge: TraceEdge }) {
  const where = formatLocation(edge.location);
  const resolved = edge.certainty === "resolved";
  return (
    <p className={`mt-1.5 text-[12px] ${resolved ? "text-paper-3" : "text-paper-2"}`}>
      {edge.edge_type === "calls" ? "Call" : words(edge.edge_type)}, {edge.certainty}
      {edge.resolver_rule ? ` by ${words(edge.resolver_rule)}` : ""}
      {where ? (
        <>
          {" "}at <span className="ident">{where}</span>
        </>
      ) : null}
      {resolved ? null : ". The chain is not proven past here."}
    </p>
  );
}

/**
 * One path as a vertical chain. The connector is an SVG line sized to its row, so the dash
 * pattern is in pixels and reads the same at every length.
 */
function PathChain({ path }: { path: TracePath }) {
  return (
    <ol>
      {path.nodes.map((node, i) => {
        const edge = i < path.nodes.length - 1 ? path.edges?.[i] : undefined;
        const certainty = edge?.certainty ?? (i < path.nodes.length - 1 ? path.certainty ?? "unresolved" : null);
        const where = formatLocation(node.location);
        return (
          <li key={`${node.node_id}-${i}`} className="relative grid grid-cols-[16px_minmax(0,1fr)] gap-x-3">
            <svg aria-hidden className="absolute top-0 left-0 h-full w-4 overflow-visible">
              <NodeMarker type={node.node_type} />
              {certainty ? (
                <line
                  data-certainty={certainty}
                  x1="8"
                  x2="8"
                  y1="15"
                  y2="100%"
                  stroke={certainty === "resolved" ? "var(--paper-2)" : "var(--paper-3)"}
                  strokeWidth="1.5"
                  strokeDasharray={certainty === "resolved" ? undefined : "3 3"}
                />
              ) : null}
            </svg>
            <div className={`col-start-2 min-w-0 ${certainty ? "pb-4" : ""}`}>
              <p className={`ident text-[13px] break-all ${node.node_type === "external_symbol" ? "font-medium text-paper" : "text-paper"}`}>
                {node.label || node.node_id}
              </p>
              <p className="mt-0.5 text-[12px] text-paper-3">
                {NODE_LABEL[node.node_type] ?? words(node.node_type)}
                {where ? (
                  <>
                    , <span className="ident">{where}</span>
                  </>
                ) : null}
              </p>
              {edge ? <EdgeNote edge={edge} /> : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function Reasons({ codes }: { codes: string[] }) {
  return (
    <ul className="space-y-1.5">
      {codes.map((code) => {
        const r = describeReason(code);
        return (
          <li key={code} className="text-[13px] text-paper-2">
            {r.text}
            {r.detail ? (
              <>
                {" "}
                <span className="ident text-paper">{r.detail}</span>
              </>
            ) : null}
            <span className="ident ml-2 text-[12px] text-paper-3">{r.code}</span>
          </li>
        );
      })}
    </ul>
  );
}

export function CallPath({ trace }: { trace: ReachabilityTrace | null }) {
  if (!trace) {
    return <p className="px-4 pb-4 text-[13px] text-paper-2">The engine returned no trace for this application.</p>;
  }

  const paths = (trace.paths ?? []).filter((p) => p.nodes.length > 0);
  const reasons = trace.unresolved_reasons ?? [];

  if (paths.length === 0) {
    return (
      <div className="space-y-2 px-4 pb-4">
        <p className="text-[13px] text-paper">
          {stateOf(trace) === "UNKNOWN" ? "The analyser abstained." : "No call path was resolved."}
        </p>
        {reasons.length ? <Reasons codes={reasons} /> : null}
      </div>
    );
  }

  return (
    <div className="space-y-4 px-4 pb-4">
      {paths.map((path, i) => (
        <div key={path.path_id}>
          {paths.length > 1 ? (
            <p className="mb-2 text-[12px] font-medium text-paper-3">
              Path {i + 1} of {paths.length}
            </p>
          ) : null}
          <PathChain path={path} />
        </div>
      ))}
      {trace.truncated ? (
        <p className="text-[12px] text-paper-2">The analysis stopped at a budget, so more paths may exist.</p>
      ) : null}
      {reasons.length ? <Reasons codes={reasons} /> : null}
    </div>
  );
}
