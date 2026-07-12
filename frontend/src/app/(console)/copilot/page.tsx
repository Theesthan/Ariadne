import { Copilot } from "@/components/Copilot";

export default async function CopilotPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string }>;
}) {
  const { q } = await searchParams;
  return (
    <div className="flex flex-col gap-5">
      <header>
        <h1 className="display text-3xl font-light md:text-4xl">Copilot</h1>
        <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-muted">
          Ask anything. The agent answers by <em>calling the engine&apos;s tools</em> — you can watch which
          ones it picks. Every number it quotes was computed by the deterministic scanner, never by the
          model. If no model is available it falls back to deterministic retrieval and still answers.
        </p>
      </header>
      <Copilot initialQuestion={q} />
    </div>
  );
}
