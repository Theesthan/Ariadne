/** Reachability: the four states, and how they are allowed to look.
 *
 *  The identity rule is "colour is risk, nothing else" (docs/DESIGN_UNIQUENESS_AND_MOTION.md), so
 *  reachability must not borrow the severity palette. It gets its own channel instead: a glyph, a
 *  mono label, and a stroke weight and dash pattern on the trace. That also satisfies the
 *  accessibility requirement that status is never carried by colour alone.
 *
 *  The states and their policy wording come from PRD v3 B03. The policy sentence is shown in the
 *  UI verbatim, because the whole point of the feature is that the tool says what it does and does
 *  not know.
 */

export type ReachabilityState = "REACHABLE" | "POTENTIALLY_REACHABLE" | "NOT_OBSERVED" | "UNKNOWN";

export type SourceLocation = {
  path: string;
  start_line: number;
  start_col?: number;
  end_line?: number;
  end_col?: number;
};

export type TraceNode = {
  node_id: string;
  node_type: "entrypoint" | "function" | "import" | "package" | "external_symbol" | "advisory";
  label: string;
  location?: SourceLocation | null;
};

export type Certainty = "resolved" | "ambiguous" | "unresolved";

export type TraceEdge = {
  from_node: string;
  to_node: string;
  edge_type: string;
  certainty: Certainty;
  resolver_rule?: string;
  location?: SourceLocation | null;
};

export type TracePath = {
  path_id: string;
  entrypoint?: string;
  sink_symbol?: string;
  certainty?: Certainty;
  nodes: TraceNode[];
  edges?: TraceEdge[];
  digest?: string;
  truncated?: boolean;
};

export type MappingEvidence = {
  advisory_id?: string;
  symbol_fqn?: string;
  package_purl_base?: string;
  affected_version_range?: string;
  observed_version?: string;
  version_in_range?: boolean;
  evidence_type?: string;
  review_status?: string;
  source_url?: string;
  source_revision?: string;
  catalog_version?: string;
  /** True for a test-only mapping. Shown in the UI, never quietly mixed with reviewed data. */
  synthetic?: boolean;
};

export type Coverage = {
  files_parsed?: number;
  files_total?: number;
  edges_resolved?: number;
  edges_total?: number;
  modules_resolved?: number;
  modules_total?: number;
};

export type ReachabilityTrace = {
  run_id: string;
  app_id: string;
  cve_id: string | null;
  package_occurrence_id?: string | null;
  status: ReachabilityState;
  paths: TracePath[];
  mapping_evidence?: MappingEvidence[] | null;
  coverage?: Coverage | null;
  unresolved_reasons?: string[];
  vex_conflict?: string | null;
  truncated?: boolean;
  /** "not_run" when no source snapshot is bound to this application. */
  analysis?: "not_run" | "incomplete";
  analyzer_version?: string | null;
};

type StateStyle = {
  label: string;
  /** Carries the state without colour, for screen readers and for monochrome printing. */
  glyph: string;
  dash: string;
  width: number;
  policy: string;
  /** Deliberately greyscale: saturation belongs to severity. */
  tone: string;
};

export const REACHABILITY: Record<ReachabilityState, StateStyle> = {
  REACHABLE: {
    label: "Reachable",
    glyph: "●",
    dash: "0",
    width: 2,
    policy:
      "A resolved static path runs from a supported entrypoint to the affected symbol. Positive evidence, not a proof of exploitability.",
    tone: "var(--text)",
  },
  POTENTIALLY_REACHABLE: {
    label: "Potentially reachable",
    glyph: "◐",
    dash: "5 3",
    width: 1.75,
    policy:
      "A candidate call chain exists but contains an ambiguous or unresolved hop. Stays in triage: it is not downgraded for being uncertain.",
    tone: "var(--text)",
  },
  NOT_OBSERVED: {
    label: "Not observed",
    glyph: "○",
    dash: "2 4",
    width: 1.25,
    policy:
      "No resolved path was found inside the declared analysis scope. That is an absence of evidence, not evidence of absence, so nothing is suppressed.",
    tone: "var(--muted)",
  },
  UNKNOWN: {
    label: "Unknown",
    glyph: "?",
    dash: "1 5",
    width: 1.25,
    policy:
      "Reachability could not be determined: the source, the version or the symbol mapping is missing, or an analysis budget was exceeded. Shown rather than hidden.",
    tone: "var(--muted)",
  },
};

export function stateOf(trace: ReachabilityTrace | null | undefined): ReachabilityState {
  return trace?.status ?? "UNKNOWN";
}

export function formatLocation(loc: SourceLocation | null | undefined): string | null {
  if (!loc?.path) return null;
  return `${loc.path}:${loc.start_line}${loc.start_col != null ? `:${loc.start_col}` : ""}`;
}

export function coverageLabel(coverage: Coverage | null | undefined): string | null {
  if (!coverage) return null;
  const parts: string[] = [];
  if (coverage.files_parsed != null && coverage.files_total) {
    parts.push(`${coverage.files_parsed}/${coverage.files_total} files parsed`);
  }
  if (coverage.edges_resolved != null && coverage.edges_total) {
    parts.push(`${coverage.edges_resolved}/${coverage.edges_total} call edges resolved`);
  }
  if (coverage.modules_resolved != null && coverage.modules_total) {
    parts.push(`${coverage.modules_resolved}/${coverage.modules_total} modules resolved`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}
