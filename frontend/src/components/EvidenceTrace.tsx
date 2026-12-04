"use client";
/** The evidence drawer: what the engine actually knows about one finding, and what it does not.
 *
 *  Four sections, in the order an analyst asks the questions (PRD v3 B06):
 *    exposure    - which package occurrence, at which depth, under which policy
 *    evidence    - the resolved call path, hop by hop, with file and line
 *    provenance  - where the symbol mapping came from, and whether a human reviewed it
 *    limitations - coverage, unresolved reasons, truncation, VEX conflict
 *
 *  Unresolved hops are drawn as dashed segments rather than omitted, because a chain with a hole
 *  in it is the single most important thing for a reviewer to see.
 */
import {
  REACHABILITY,
  coverageLabel,
  formatLocation,
  stateOf,
  type Certainty,
  type ReachabilityState,
  type ReachabilityTrace,
  type TraceNode,
  type TracePath,
} from "@/lib/reachability";

export function ReachabilityChip({
  state,
  small = false,
}: {
  state: ReachabilityState;
  small?: boolean;
}) {
  const style = REACHABILITY[state];
  return (
    <span
      className={`num inline-flex items-center gap-1.5 rounded border border-hairline bg-raised/60 ${
        small ? "px-1.5 py-0.5 text-[10.5px]" : "px-2 py-1 text-[11.5px]"
      } uppercase tracking-[0.12em]`}
      style={{ color: style.tone }}
      title={style.policy}
    >
      <span aria-hidden="true">{style.glyph}</span>
      <span>{style.label}</span>
    </span>
  );
}

function Hop({
  node,
  incoming,
  last,
}: {
  node: TraceNode;
  incoming?: Certainty;
  last: boolean;
}) {
  const loc = formatLocation(node.location);
  // A hop is only drawn solid when the edge that reached it was actually resolved. An ambiguous
  // or unresolved edge keeps its hop visible and marks the gap, because a chain with a hole in it
  // is exactly what a reviewer needs to see.
  const resolved = incoming === undefined || incoming === "resolved";
  return (
    <li className="relative flex gap-3 pb-3 last:pb-0">
      <span className="relative flex w-3 shrink-0 justify-center" aria-hidden="true">
        <span
          className="mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full"
          style={{ background: resolved ? "var(--text)" : "var(--muted)" }}
        />
        {!last && (
          <span
            className="absolute left-1/2 top-[14px] h-[calc(100%-8px)] w-px -translate-x-1/2"
            style={{
              background: resolved
                ? "var(--hairline)"
                : "repeating-linear-gradient(to bottom, var(--hairline) 0 2px, transparent 2px 5px)",
            }}
          />
        )}
      </span>
      <span className="min-w-0 flex-1">
        <span className="num flex flex-wrap items-baseline gap-2 text-[12.5px]">
          <span className="text-[10px] uppercase tracking-[0.14em] text-muted/70">
            {node.node_type.replace("_", " ")}
          </span>
          <span className={resolved ? "text-text" : "text-muted"}>{node.label}</span>
          {!resolved && (
            <span className="text-[10px] uppercase tracking-[0.14em] text-muted/70">{incoming}</span>
          )}
        </span>
        {loc && <span className="num block text-[11.5px] text-muted/80">{loc}</span>}
      </span>
    </li>
  );
}

/** Certainty of the edge that arrives at each node, keyed by node id. */
function incomingCertainty(path: TracePath): Record<string, Certainty> {
  const byTarget: Record<string, Certainty> = {};
  for (const edge of path.edges ?? []) byTarget[edge.to_node] = edge.certainty;
  return byTarget;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-t border-hairline/70 pt-3">
      <h4 className="num text-[10.5px] uppercase tracking-[0.18em] text-muted/70">{title}</h4>
      <div className="mt-2">{children}</div>
    </section>
  );
}

export function EvidenceTrace({
  trace,
  loading = false,
  depth,
  purl,
}: {
  trace: ReachabilityTrace | null;
  loading?: boolean;
  depth?: number;
  purl?: string;
}) {
  const state = stateOf(trace);
  const style = REACHABILITY[state];
  const path = trace?.paths?.[0];
  const evidence = trace?.mapping_evidence ?? [];
  const mapping = evidence.find((m) => m.version_in_range) ?? evidence[0];
  const coverage = coverageLabel(trace?.coverage);

  if (loading) {
    return (
      <div className="flex flex-col gap-2" role="status" aria-live="polite">
        <span className="num text-[11px] uppercase tracking-[0.14em] text-muted/70">
          resolving call path…
        </span>
        <span className="skeleton h-3 w-2/3" />
        <span className="skeleton h-3 w-1/2" />
        <span className="skeleton h-3 w-3/5" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      <Section title="Exposure">
        <div className="flex flex-wrap items-center gap-2">
          <ReachabilityChip state={state} />
          {depth != null && (
            <span className="num rounded bg-raised px-1.5 py-0.5 text-[11.5px] text-muted">
              depth {depth}
            </span>
          )}
          {purl && <span className="num truncate text-[11.5px] text-muted/80">{purl}</span>}
        </div>
        <p className="mt-2 text-[13px] leading-relaxed text-muted">{style.policy}</p>
      </Section>

      <Section title="Evidence">
        {path && path.nodes.length > 0 ? (
          <ol className="flex list-none flex-col">
            {path.nodes.map((n, i) => (
              <Hop
                key={`${n.node_id}-${i}`}
                node={n}
                incoming={i === 0 ? undefined : incomingCertainty(path)[n.node_id]}
                last={i === path.nodes.length - 1}
              />
            ))}
          </ol>
        ) : (
          <p className="text-[13px] leading-relaxed text-muted">
            No call path is published for this finding. The package is present in the dependency
            graph, which is a separate fact from application code reaching the affected symbol.
          </p>
        )}
        {path?.truncated && (
          <p className="num mt-2 text-[11px] text-muted/70">
            path enumeration truncated at the configured budget
          </p>
        )}
      </Section>

      {mapping && (mapping.symbol_fqn || mapping.source_url) && (
        <Section title="Provenance">
          <dl className="num grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[11.5px]">
            {mapping.symbol_fqn && (
              <>
                <dt className="text-muted/70">symbol</dt>
                <dd className="truncate text-text">{mapping.symbol_fqn}</dd>
              </>
            )}
            {mapping.affected_version_range && (
              <>
                <dt className="text-muted/70">affected</dt>
                <dd className="text-muted">{mapping.affected_version_range}</dd>
              </>
            )}
            {mapping.review_status && (
              <>
                <dt className="text-muted/70">review</dt>
                <dd className="text-muted">
                  {mapping.review_status}
                  {mapping.evidence_type ? ` · ${mapping.evidence_type}` : ""}
                  {mapping.synthetic ? " · synthetic fixture mapping" : ""}
                </dd>
              </>
            )}
            {mapping.observed_version && (
              <>
                <dt className="text-muted/70">observed</dt>
                <dd className="text-muted">
                  {mapping.observed_version}
                  {mapping.version_in_range === false ? " (outside affected range)" : ""}
                </dd>
              </>
            )}
            {mapping.source_url && (
              <>
                <dt className="text-muted/70">source</dt>
                <dd className="truncate">
                  <a
                    href={mapping.source_url}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="text-muted underline decoration-hairline hover:text-accent"
                  >
                    {mapping.source_revision ?? mapping.source_url}
                  </a>
                </dd>
              </>
            )}
          </dl>
        </Section>
      )}

      <Section title="Limitations">
        <ul className="num flex flex-col gap-1 text-[11.5px] text-muted">
          {coverage && <li>{coverage}</li>}
          {(trace?.unresolved_reasons ?? []).map((r) => (
            <li key={r}>unresolved: {r}</li>
          ))}
          {trace?.vex_conflict && (
            <li className="text-text">vex conflict: {trace.vex_conflict}</li>
          )}
          {!coverage && (trace?.unresolved_reasons ?? []).length === 0 && !trace?.vex_conflict && (
            <li>
              Static reachability is not soundness. This conclusion holds only for the declared
              analysis scope.
            </li>
          )}
          {trace?.run_id && <li className="text-muted/60">run {trace.run_id.slice(0, 12)}</li>}
        </ul>
      </Section>
    </div>
  );
}
