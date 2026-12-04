/** Typed client for the Ariadne engine. Mirrors PRD §16: the contract is frozen.
 *
 *  One contract, three callers, so the base URL is resolved rather than hardcoded:
 *    browser            -> same origin, so the Vercel rewrite sends /api/* to the Python function
 *    server component   -> an absolute URL, because fetch on the server has no origin to inherit
 *    local development  -> the uvicorn process on 127.0.0.1:8000
 *  NEXT_PUBLIC_API overrides all three, which is how a local frontend talks to a remote engine.
 */
function resolveBase(): string {
  const explicit = process.env.NEXT_PUBLIC_API;
  if (explicit) return explicit.replace(/\/$/, "");
  if (typeof window !== "undefined") return "";
  if (process.env.VERCEL_URL) return `https://${process.env.VERCEL_URL}`;
  return "http://127.0.0.1:8000";
}

const BASE = resolveBase();

/** Exported so streaming callers (the copilot dock) resolve the same origin as the typed client. */
export const API_BASE = BASE;

import type { ReachabilityTrace } from "./reachability";

export type Severity = "none" | "low" | "medium" | "high" | "critical";
export type RiskStatus = "clean" | "vulnerable" | "transitive_vuln" | "license_conflict" | "unmaintained";

export type Path = { app_id: string; nodes: string[]; labels: string[] };

export type Finding = {
  app_id: string;
  dep_id: string;
  library_name: string;
  version: string;
  purl: string;
  dependency_type: "direct" | "transitive";
  depth: number;
  status: RiskStatus;
  severity: Severity;
  risk_score: number;
  priority: number;
  cve_id: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  vex: "affected" | "not_affected" | "under_investigation";
  patch_available: boolean;
  fixed_version: string | null;
  cwe: string | null;
  license: string;
  license_category: string | null;
  staleness_days: number | null;
  paths: Path[];
  explanation: string;
  narrative: { attack_chain: string; why_it_matters: string; fix: string; confidence: number; source: string } | null;
};

export type AppRisk = {
  app_id: string;
  name: string;
  business_criticality: "low" | "medium" | "high" | "critical";
  owner: string;
  risk_score: number;
  priority: number;
  counts: Partial<Record<RiskStatus, number>>;
  top_finding: string | null;
};

export type GraphNode = {
  id: string;
  kind: "app" | "dep";
  name: string;
  version?: string;
  depth: number;
  severity: Severity;
  status: string;
  kev: boolean;
  epss: number | null;
  risk_score: number | null;
};

export type AppGraph = { app_id: string; nodes: GraphNode[]; edges: { source: string; target: string }[] };

export type Action = {
  action: string;
  kind: "upgrade" | "replace_license" | "refresh";
  library: string;
  from_versions: string[];
  to_version: string | null;
  clears: string[];
  cves: string[];
  apps: string[];
  delta_risk: number;
  effort: number;
};

export type ContagionTarget = {
  target: string;
  scope: "cve" | "library";
  apps: string[];
  cves: string[];
  kev: boolean;
  total_risk: number;
};

export type Contagion = ContagionTarget & { findings: Finding[]; worst_severity: Severity };

/** Deployment posture. The graded numbers never depend on it, which is the point of exposing it. */
export type Posture = {
  deployment: string;
  ai_mode: "agent" | "grounded" | "paused" | "auto";
  ai_paused: boolean;
  readonly: boolean;
  graded_numbers: "deterministic";
};

export type AiStatus = {
  state: "live" | "paused";
  message?: string;
  detail?: string;
  agent: { available: boolean; model: string | null; tools: string[]; cached_answers: number; spent_usd: number };
  ollama: { available: boolean; model: string | null };
  fallback: string;
  posture?: Posture;
};

/** `state` is the engine's own answer to "can what I serve be traced to published bytes?". */
export type Provenance = {
  state: "verified" | "divergent" | "unpublished" | "unreadable" | "engine_unavailable";
  detail: string;
  published_run: string | null;
  engine_content_hash: string | null;
  serving?: string;
};

export type Health = {
  status: string;
  /** False when the deterministic engine is not serving a run. `/api/health` still answers 200. */
  engine?: boolean;
  model: string;
  data: string;
  posture?: Posture;
  provenance?: Provenance;
  checks?: { archive?: boolean };
};

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`${path} → ${res.status}`);
  return res.json() as Promise<T>;
}

/** For endpoints whose absence is a legitimate answer: a finding with no published trace, or a
 *  deployment where the analysis did not run. Null means "not available", which the UI renders as
 *  UNKNOWN rather than as an error. A 5xx is still thrown, because that is a real failure. */
async function getOrNull<T>(path: string): Promise<T | null> {
  const res = await fetch(`${BASE}${path}`, { cache: "no-store" });
  if (res.status === 404 || res.status === 204 || res.status === 501) return null;
  if (!res.ok) throw new Error(`${path} → ${res.status}`);
  return (await res.json()) as T;
}

export const api = {
  health: () => get<Health>("/api/health"),
  aiStatus: () => get<AiStatus>("/api/ai/status"),
  apps: () => get<AppRisk[]>("/api/apps"),
  findings: (appId: string) => get<Finding[]>(`/api/apps/${appId}/findings`),
  graph: (appId: string) => get<AppGraph>(`/api/apps/${appId}/graph`),
  remediation: (limit = 20) => get<Action[]>(`/api/remediation?limit=${limit}`),
  contagionTargets: (limit = 8) => get<ContagionTarget[]>(`/api/contagion?limit=${limit}`),
  contagion: (target: string) => get<Contagion>(`/api/contagion/${encodeURIComponent(target)}`),
  /** Code-level reachability evidence for one finding. Null when no trace is published. */
  reachability: (appId: string, cveId: string | null, runId?: string) => {
    const params = new URLSearchParams({ app_id: appId });
    if (cveId) params.set("cve_id", cveId);
    if (runId) params.set("run_id", runId);
    return getOrNull<ReachabilityTrace>(`/api/reachability?${params.toString()}`);
  },
};

export const SEV_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
  none: "var(--sev-none)",
};

export const STATUS_LABEL: Record<RiskStatus, string> = {
  clean: "Clean",
  vulnerable: "Vulnerable",
  transitive_vuln: "Transitive vuln",
  license_conflict: "License conflict",
  unmaintained: "Unmaintained",
};
