/**
 * Sort and filter for the Applications table. Pure, so the dashboard can apply them on the server
 * from URL parameters (the state lives in the address bar, not in a client store) and so they can
 * be tested without a browser. Dependency-free on purpose: Node's test runner imports this file
 * directly.
 */

export const SORTS = ["risk", "criticality", "owner"] as const;
export type SortKey = (typeof SORTS)[number];

const TIERS = ["critical", "high", "medium", "low"] as const;

type Row = {
  app_id: string;
  name: string;
  business_criticality: string;
  owner: string;
  risk_score: number;
  top_finding?: string | null;
};

export function parseSort(value: string | string[] | undefined): SortKey {
  const raw = Array.isArray(value) ? value[0] : value;
  return (SORTS as readonly string[]).includes(raw ?? "") ? (raw as SortKey) : "risk";
}

const tierRank = (tier: string) => {
  const i = (TIERS as readonly string[]).indexOf(tier);
  return i === -1 ? TIERS.length : i;
};

export function sortApps<T extends Row>(apps: readonly T[], key: SortKey): T[] {
  const byRisk = (a: T, b: T) => b.risk_score - a.risk_score;
  const compare =
    key === "owner"
      ? (a: T, b: T) => a.owner.localeCompare(b.owner) || byRisk(a, b)
      : key === "criticality"
        ? (a: T, b: T) => tierRank(a.business_criticality) - tierRank(b.business_criticality) || byRisk(a, b)
        : byRisk;
  return [...apps].sort(compare);
}

export function filterApps<T extends Row>(
  apps: readonly T[],
  { q, crit, cves }: { q?: string; crit?: string; cves?: Record<string, string[]> },
): T[] {
  const needle = (q ?? "").trim().toLowerCase();
  const tier = (TIERS as readonly string[]).includes(crit ?? "") ? crit : undefined;
  return apps.filter((a) => {
    if (tier && a.business_criticality !== tier) return false;
    if (!needle) return true;
    const haystack = [a.name, a.owner, a.top_finding ?? "", ...(cves?.[a.app_id] ?? [])];
    return haystack.some((s) => s.toLowerCase().includes(needle));
  });
}
