"use client";
import { useEffect, useState } from "react";
import { api, type Provenance } from "@/lib/api";

type State = {
  /** Does the deterministic engine answer at all? This is the only thing the dot reports. */
  engine: boolean;
  model: string;
  paused: boolean;
  /** Whether what is being served traces back to the published, hash-pinned run. */
  provenance: Provenance["state"] | null;
  detail: string;
  archive: boolean;
};

/** A provenance warning is not a severity, so it gets a glyph and words rather than a colour. */
const PROVENANCE_MARK: Record<Provenance["state"], { glyph: string; label: string } | null> = {
  verified: null, // the expected case: saying so on every page would be noise
  divergent: { glyph: "⚠", label: "unpublished drift" },
  unpublished: { glyph: "·", label: "unpublished run" },
  unreadable: { glyph: "⚠", label: "snapshot unreadable" },
  engine_unavailable: null, // the dot already says the engine is down; a second marker is noise
};

export function HealthBadge() {
  const [state, setState] = useState<State | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) =>
        setState({
          // The API states this directly, so do not re-derive it from `status`: "degraded" can
          // mean the engine is fine and only its provenance claim is withdrawn.
          engine: h.engine !== false,
          model: h.model,
          paused: h.posture?.ai_paused === true,
          provenance: h.provenance?.state ?? null,
          detail: h.provenance?.detail ?? "",
          archive: h.checks?.archive !== false,
        })
      )
      .catch(() =>
        setState({
          engine: false,
          model: "offline",
          paused: false,
          provenance: null,
          detail: "",
          archive: true,
        })
      );
  }, []);

  // Colour carries one meaning in this product: risk. The engine dot is green when the
  // deterministic engine answers, amber when only the model layer is off, red when nothing answers.
  const color = !state?.engine
    ? "var(--sev-critical)"
    : state.paused
      ? "var(--sev-medium)"
      : "var(--sev-none)";

  const mark = state?.provenance ? PROVENANCE_MARK[state.provenance] : null;
  const label =
    state === null
      ? "connecting"
      : !state.engine
        ? "engine offline"
        : state.paused
          ? "engine · deterministic · ai paused"
          : `engine · ${state.model}`;

  // Three states, not two: "we have not heard back yet" is not "the engine is down", and saying
  // the second while the first is true is its own false claim.
  const title = state === null
    ? "Checking whether the deterministic engine is answering."
    : !state.engine
    ? "The deterministic engine is not answering. No number on this page can be trusted."
    : [
        state.paused
          ? "The deterministic engine is serving every number. The AI layer is paused and has no authority over graded results."
          : `engine: ${state.model}`,
        state.detail && `provenance: ${state.detail}`,
        !state.archive && "run archive unavailable: this instance cannot cite its own past runs.",
      ]
        .filter(Boolean)
        .join("\n");

  return (
    <span className="flex items-center gap-2 text-[11px] text-muted" title={title}>
      <span className="live-dot relative h-1.5 w-1.5 rounded-full" style={{ background: color, color }} />
      <span className="num uppercase tracking-wider">{label}</span>
      {mark && (
        <span
          className="num uppercase tracking-wider"
          style={{ color: state?.provenance === "unpublished" ? undefined : "var(--sev-medium)" }}
        >
          {mark.glyph} {mark.label}
        </span>
      )}
    </span>
  );
}
