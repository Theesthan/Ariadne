import { Topbar } from "@/components/shell/Topbar";
import { ContagionBoard } from "@/components/console/ContagionBoard";
import { Panel } from "@/components/ui/primitives";
import { API_BASE, type AppRisk, type ContagionTarget } from "@/lib/api";

export const dynamic = "force-dynamic";

async function load<T>(path: string, fallback: T): Promise<T> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    if (!res.ok) return fallback;
    return (await res.json()) as T;
  } catch {
    return fallback;
  }
}

export default async function ContagionPage() {
  const [targets, apps] = await Promise.all([
    load<ContagionTarget[]>("/api/contagion?limit=40", []),
    load<AppRisk[]>("/api/apps", []),
  ]);

  if (targets.length === 0) {
    return (
      <>
        <Topbar title="Blast radius" />
        <main className="p-7">
          <Panel className="p-8">
            <h2 className="text-[16px]">Nothing to trace</h2>
            <p className="mt-2 max-w-[60ch] text-[13.5px] text-paper-2">
              No component in this portfolio is shared by more than one application, or the engine
              is not answering. Run an analysis and reload.
            </p>
          </Panel>
        </main>
      </>
    );
  }

  return (
    <>
      <Topbar title="Blast radius" />
      <main className="p-5 lg:p-7">
        <ContagionBoard targets={targets} apps={apps} />
      </main>
    </>
  );
}
