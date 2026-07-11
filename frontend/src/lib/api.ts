/** Typed client for the Ariadne engine. Mirrors PRD §16 — the contract is frozen. */
const BASE = process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000";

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

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`${path} → ${res.status}`);
  return res.json() as Promise<T>;
}

export const api = {
  health: () => get<{ status: string; model: string; data: string }>("/api/health"),
  apps: () => get<AppRisk[]>("/api/apps"),
  findings: (appId: string) => get<Finding[]>(`/api/apps/${appId}/findings`),
  graph: (appId: string) => get<AppGraph>(`/api/apps/${appId}/graph`),
  remediation: (limit = 20) => get<Action[]>(`/api/remediation?limit=${limit}`),
  contagionTargets: (limit = 8) => get<ContagionTarget[]>(`/api/contagion?limit=${limit}`),
  contagion: (target: string) => get<Contagion>(`/api/contagion/${encodeURIComponent(target)}`),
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
