"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

export function HealthBadge() {
  const [state, setState] = useState<{ ok: boolean; model: string } | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) => setState({ ok: h.status === "ok", model: h.model }))
      .catch(() => setState({ ok: false, model: "offline" }));
  }, []);

  const color = state?.ok ? "var(--sev-none)" : "var(--sev-critical)";
  return (
    <span className="flex items-center gap-2 text-[11px] text-muted" title={`engine: ${state?.model ?? "…"}`}>
      <span className="live-dot relative h-1.5 w-1.5 rounded-full" style={{ background: color, color }} />
      <span className="num uppercase tracking-wider">
        {state === null ? "connecting" : state.ok ? `engine · ${state.model}` : "engine offline"}
      </span>
    </span>
  );
}
