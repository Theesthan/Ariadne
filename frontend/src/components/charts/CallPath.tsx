/**
 * One resolved call path, drawn as a chain.
 *
 * The evidence is the point: each node carries the file and line the engine resolved, so a
 * reviewer can open the code and check. An unresolved or ambiguous hop is drawn with a dashed
 * connector and said in words, because a chain that looks continuous when it is not would be the
 * single most misleading thing this product could draw.
 */
import { REACHABILITY, stateOf, type ReachabilityTrace } from "@/lib/reachability";

const NODE_LABEL: Record<string, string> = {
  entrypoint: "entry point",
  function: "function",
  import: "import",
  package: "package",
  external_symbol: "vulnerable symbol",
  advisory: "advisory",
};

export function CallPath({ trace }: { trace: ReachabilityTrace | null }) {
  if (!trace) {
    return (
      <p className="px-5 pb-5 text-[13px] text-paper-2">
        The engine returned no trace for this application.
      </p>
    );
  }

  const state = stateOf(trace);
  const path = trace.paths?.[0];

  if (!path || path.nodes.length === 0) {
    const reasons = trace.unresolved_reasons ?? [];
    return (
      <div className="px-5 pb-5">
        <p className="text-[13px] text-paper-2">
          No call path was resolved{reasons.length ? ":" : "."}
        </p>
        {reasons.length ? (
          <ul className="mt-2 space-y-1">
            {reasons.map((r) => (
              <li key={r} className="ident text-[12px] text-paper-3">
                {r}
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    );
  }

  const edgeCertainty = (index: number) =>
    path.edges?.[index]?.certainty ?? path.certainty ?? "resolved";

  return (
    <ol className="space-y-0 px-5 pb-5">
      {path.nodes.map((node, i) => {
        const last = i === path.nodes.length - 1;
        const certainty = edgeCertainty(i);
        const dashed = certainty !== "resolved";
        return (
          <li key={`${node.node_id}-${i}`} className="grid grid-cols-[14px_minmax(0,1fr)] gap-x-3">
            <div className="flex flex-col items-center">
              <span
                aria-hidden
                className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
                style={{
                  background: last ? REACHABILITY[state].tone : "var(--rule-strong)",
                  outline: last ? `3px solid ${REACHABILITY[state].tone}22` : undefined,
                }}
              />
              {!last ? (
                <span
                  aria-hidden
                  className="mt-0.5 w-px flex-1"
                  style={{
                    minHeight: 26,
                    background: dashed
                      ? "repeating-linear-gradient(to bottom, var(--rule-strong) 0 3px, transparent 3px 7px)"
                      : "var(--rule-strong)",
                  }}
                />
              ) : null}
            </div>

            <div className={last ? "pb-0" : "pb-3"}>
              <p
                className="ident text-[13px] break-all"
                style={{ color: last ? REACHABILITY[state].tone : "var(--paper)" }}
              >
                {node.label || node.node_id}
              </p>
              <p className="mt-0.5 text-[11.5px] text-paper-3">
                {NODE_LABEL[node.node_type] ?? node.node_type}
                {node.location ? (
                  <span className="ident">
                    {" "}
                    {node.location.path}:{node.location.start_line}
                  </span>
                ) : null}
              </p>
              {dashed && !last ? (
                <p className="mt-1 text-[11.5px]" style={{ color: "var(--sev-2)" }}>
                  This hop is {certainty}. The chain is not proven past here.
                </p>
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
