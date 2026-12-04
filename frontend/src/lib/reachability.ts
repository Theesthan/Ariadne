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
  line: number;
  column?: number;
  end_line?: number;
};

export type TraceNode = {
  id: string;
  kind: "entrypoint" | "function" | "import" | "package" | "external_symbol" | "advisory";
  label: string;
  location?: SourceLocation | null;
  /** false when the resolver could not prove this hop: rendered as a dashed segment. */
  resolved: boolean;
  resolver?: string;
};

export type TracePath = {
  nodes: TraceNode[];
  truncated?: boolean;
};

export type MappingEvidence = {
  symbol_fqn?: string;
  advisory_id?: string;
  affected_version_range?: string;
  evidence_type?: string;
  review_status?: string;
  source_url?: string;
  source_revision?: string;
  catalog_version?: string;
};

export type Coverage = {
  files_parsed?: number;
  files_total?: number;
  edges_resolved?: number;
  edges_total?: number;
};

export type ReachabilityTrace = {
  run_id: string;
  app_id: string;
  cve_id: string | null;
  package_occurrence_id?: string;
  status: ReachabilityState;
  paths: TracePath[];
  mapping_evidence?: MappingEvidence | null;
  coverage?: Coverage | null;
  unresolved_reasons?: string[];
  vex_conflict?: string | null;
  truncated?: boolean;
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
  return `${loc.path}:${loc.line}${loc.column != null ? `:${loc.column}` : ""}`;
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
  return parts.length > 0 ? parts.join(" · ") : null;
}
