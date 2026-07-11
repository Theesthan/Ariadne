import { Contagion } from "@/components/Contagion";
import { api } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function ContagionPage() {
  const targets = await api.contagionTargets(8);
  return (
    <div className="flex flex-col gap-5">
      <header>
        <h1 className="text-xl font-semibold">Contagion</h1>
        <p className="mt-1 max-w-2xl text-[13px] text-muted">
          Pick a vulnerable component and detonate it. Risk propagates along the real transitive edges out to
          every application that carries it — the answer Log4Shell demanded and nobody could give.
        </p>
      </header>
      <Contagion targets={targets} />
    </div>
  );
}
