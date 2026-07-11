import { Copilot } from "@/components/Copilot";

export default function CopilotPage() {
  return (
    <div className="flex flex-col gap-5">
      <header>
        <h1 className="text-xl font-semibold">Copilot</h1>
        <p className="mt-1 max-w-2xl text-[13px] text-muted">
          Natural-language questions over the analysis. Retrieval is deterministic — the model may only
          phrase what the engine found, never count or score it.
        </p>
      </header>
      <Copilot />
    </div>
  );
}
