"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

export function HealthBadge() {
  const [state, setState] = useState<{ ok: boolean; model: string; paused: boolean } | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) =>
        setState({ ok: h.status === "ok", model: h.model, paused: h.posture?.ai_paused === true })
      )
      .catch(() => setState({ ok: false, model: "offline", paused: false }));
  }, []);

  // Colour carries one meaning in this product: risk. The engine dot is green when the
  // deterministic engine answers, amber when only the model layer is off, red when nothing answers.
  const color = !state?.ok ? "var(--sev-critical)" : state.paused ? "var(--sev-medium)" : "var(--sev-none)";
  const label =
    state === null
      ? "connecting"
      : !state.ok
        ? "engine offline"
        : state.paused
          ? "engine · deterministic · ai paused"
          : `engine · ${state.model}`;

  return (
    <span
      className="flex items-center gap-2 text-[11px] text-muted"
      title={
        state?.paused
          ? "The deterministic engine is serving every number. The AI layer is paused and has no authority over graded results."
          : `engine: ${state?.model ?? "…"}`
      }
    >
      <span className="live-dot relative h-1.5 w-1.5 rounded-full" style={{ background: color, color }} />
      <span className="num uppercase tracking-wider">{label}</span>
    </span>
  );
}
