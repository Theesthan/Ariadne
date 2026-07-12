import { PortfolioContagion } from "@/components/PortfolioContagion";
import { api } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function ContagionPage({
  searchParams,
}: {
  searchParams: Promise<{ target?: string }>;
}) {
  const [{ target }, targets] = await Promise.all([searchParams, api.contagionTargets(40)]);
  return (
    <div className="flex flex-col gap-6">
      <header>
        <p className="eyebrow scramble">Blast radius</p>
        <h1 className="display mt-2 text-3xl font-light md:text-4xl">Contagion</h1>
        <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-muted">
          The whole estate on one board — every application, every vulnerable component. Detonate one
          and the wave travels the real exposure edges to every app that carries it.
        </p>
      </header>
      <PortfolioContagion targets={targets} initialTarget={target} />
    </div>
  );
}
