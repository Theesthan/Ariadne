import { PageHeader } from "@/components/shell/PageHeader";
import { ContagionBoard } from "@/components/console/ContagionBoard";
import { Panel } from "@/components/ui/primitives";
import { API_BASE, type AppRisk, type Contagion, type ContagionTarget } from "@/lib/api";

export const dynamic = "force-dynamic";

type Params = { [key: string]: string | string[] | undefined };

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v) ?? "";
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * The blast radius of one shared component.
 *
 * `?target=` picks the component, so a link from the dashboard (or a pasted URL) opens on the
 * same picture. The selected component's paths are read here, on the server, so the graph and its
 * guided walk are in the first paint rather than arriving after a client round trip.
 */
export default async function ContagionPage({ searchParams }: { searchParams: Promise<Params> }) {
  const params = await searchParams;
  const asked = first(params.target).trim().slice(0, 120);

  // The engine's maximum, so the list is the whole portfolio and any vulnerable component a link
  // names (the dashboard, the copilot) is one the page knows.
  const [targets, apps] = await Promise.all([
    load<ContagionTarget[]>("/api/contagion?limit=200", []),
    load<AppRisk[]>("/api/apps", []),
  ]);

  if (targets.length === 0) {
    return (
      <>
        <PageHeader title="Blast radius" />
        <main className="px-5 pb-10 lg:px-7">
          <Panel className="p-8">
            <h2 className="text-[16px] font-semibold text-paper">Nothing to trace</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              No component in this portfolio is shared by more than one application, or the engine
              is not answering. Run an analysis and reload.
            </p>
          </Panel>
        </main>
      </>
    );
  }

  // The engine ranks the list (known exploited first, then reach, then risk). An unknown or
  // missing name opens on its first entry, and the page says so rather than swapping silently.
  const known = targets.find((t) => t.target.toLowerCase() === asked.toLowerCase());
  const selected = known?.target ?? targets[0].target;
  const initial = await load<Contagion | null>(`/api/contagion/${encodeURIComponent(selected)}`, null);
  const shared = targets.filter((t) => t.apps.length > 1).length;

  return (
    <>
      <PageHeader
        title="Blast radius"
        scope={`${plural(targets.length, "vulnerable component")}, ${shared} in more than one application`}
      />

      <main className="space-y-4 px-5 pb-10 lg:px-7">
        {asked && !known ? (
          <p role="status" className="text-[13px] text-paper-2">
            No shared exposure is named <span className="ident text-paper">{asked}</span>. Showing{" "}
            <span className="ident text-paper">{selected}</span>, the first in the engine&rsquo;s ranking.
          </p>
        ) : null}
        <ContagionBoard key={selected} targets={targets} apps={apps} initialTarget={selected} initial={initial} />
      </main>
    </>
  );
}
