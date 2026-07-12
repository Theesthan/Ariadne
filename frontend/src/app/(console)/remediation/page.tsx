import { RemediationBoard } from "@/components/RemediationBoard";
import { api } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function Remediation() {
  const actions = await api.remediation(15);
  return (
    <div className="flex flex-col gap-6">
      <header>
        <p className="eyebrow scramble">Burndown</p>
        <h1 className="display mt-2 text-3xl font-light md:text-4xl">Remediation queue</h1>
        <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-muted">
          Ordered by risk removed per action. The maths is the engine&apos;s; your job is to work the
          list from the top — it is deliberately front-loaded.
        </p>
      </header>
      <RemediationBoard actions={actions} />
    </div>
  );
}
