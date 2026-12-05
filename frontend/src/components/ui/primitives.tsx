/**
 * The small set of pieces every page is built from.
 *
 * Deliberately small: a console earns its coherence by reusing five things everywhere, not by
 * giving each page its own card. Nothing here paints a data colour; severity arrives through
 * `SeverityMark`, which always carries a glyph and a word so hue is never the only channel.
 */
import type { ReactNode } from "react";

export const SEVERITY_ORDER = ["clean", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];

/**
 * One row per severity: the ramp step, a glyph, and the word.
 *
 * The glyph is not decoration. The ramp is a single hue by luminance, which survives colour-vision
 * deficiency and greyscale, but a lone swatch still cannot name itself. Filled circle to hollow
 * reads as "how much of it is lit".
 */
export const SEVERITY: Record<Severity, { token: string; glyph: string; label: string; rank: number }> = {
  critical: { token: "var(--sev-4)", glyph: "●", label: "Critical", rank: 4 },
  high: { token: "var(--sev-3)", glyph: "◕", label: "High", rank: 3 },
  medium: { token: "var(--sev-2)", glyph: "◑", label: "Medium", rank: 2 },
  low: { token: "var(--sev-1)", glyph: "◔", label: "Low", rank: 1 },
  clean: { token: "var(--sev-0)", glyph: "○", label: "Clean", rank: 0 },
};

export function severityOf(value: string | null | undefined): Severity {
  const key = String(value ?? "").toLowerCase();
  // The engine says "none" where this scale says "clean". They mean the same thing, and mapping it
  // here keeps every caller from having to remember that.
  if (key === "none") return "clean";
  return (SEVERITY_ORDER as readonly string[]).includes(key) ? (key as Severity) : "clean";
}

export function Panel({
  children,
  className = "",
  as: Tag = "section",
}: {
  children: ReactNode;
  className?: string;
  as?: "section" | "div" | "article" | "aside";
}) {
  return <Tag className={`panel ${className}`}>{Tag === "section" ? children : children}</Tag>;
}

/**
 * A panel's heading. Sentence case, no tracked-out capitals, and the optional aside sits on the
 * same line because a second line of chrome above every card is noise.
 */
export function PanelHead({
  title,
  hint,
  children,
}: {
  title: string;
  hint?: string;
  children?: ReactNode;
}) {
  return (
    <header className="flex items-baseline justify-between gap-4 px-5 pt-4 pb-3">
      <div className="min-w-0">
        <h2 className="truncate text-[15px] leading-tight text-paper">{title}</h2>
        {hint ? <p className="mt-0.5 truncate text-[12.5px] text-paper-3">{hint}</p> : null}
      </div>
      {children ? <div className="shrink-0">{children}</div> : null}
    </header>
  );
}

export function SeverityMark({
  severity,
  withLabel = true,
  className = "",
}: {
  severity: Severity;
  withLabel?: boolean;
  className?: string;
}) {
  const s = SEVERITY[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 ${className}`} title={s.label}>
      <span aria-hidden className="text-[11px] leading-none" style={{ color: s.token }}>
        {s.glyph}
      </span>
      {withLabel ? <span className="text-[12.5px] text-paper-2">{s.label}</span> : null}
      {!withLabel ? <span className="sr-only">{s.label}</span> : null}
    </span>
  );
}

/**
 * A number that is meant to be read, with the thing it counts beside it. Used sparingly: a count
 * that can be drawn is drawn instead.
 */
export function Figure({
  value,
  label,
  tone,
  sub,
}: {
  value: ReactNode;
  label: string;
  tone?: string;
  sub?: ReactNode;
}) {
  return (
    <div className="min-w-0">
      <div className="tabular text-[27px] leading-none font-medium" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      <div className="mt-1.5 text-[12.5px] text-paper-2">{label}</div>
      {sub ? <div className="mt-0.5 text-[12px] text-paper-3">{sub}</div> : null}
    </div>
  );
}

export function Button({
  children,
  variant = "quiet",
  href,
  onClick,
  type = "button",
  disabled,
  className = "",
}: {
  children: ReactNode;
  variant?: "primary" | "quiet";
  href?: string;
  onClick?: () => void;
  type?: "button" | "submit";
  disabled?: boolean;
  className?: string;
}) {
  const base =
    "inline-flex items-center justify-center gap-2 rounded-[var(--r-sm)] px-3.5 h-9 text-[13.5px] font-medium transition-colors disabled:opacity-45 disabled:pointer-events-none";
  const look =
    variant === "primary"
      ? "bg-[var(--accent)] text-[var(--accent-ink)] hover:brightness-110"
      : "border border-rule text-paper hover:bg-slab-2 hover:border-rule-strong";
  const cls = `${base} ${look} ${className}`;
  if (href) {
    return (
      <a href={href} className={cls}>
        {children}
      </a>
    );
  }
  return (
    <button type={type} onClick={onClick} disabled={disabled} className={cls}>
      {children}
    </button>
  );
}

/** Loading state that keeps the layout still, so nothing jumps when data lands. */
export function Skeleton({ className = "" }: { className?: string }) {
  return <div className={`animate-pulse rounded-[var(--r-sm)] bg-[#ffffff0a] ${className}`} />;
}

/**
 * What to show when there is nothing. An empty screen is an invitation to act, so it says what to
 * do rather than apologising.
 */
export function Empty({ title, action }: { title: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-12 text-center">
      <p className="max-w-[46ch] text-[13.5px] text-paper-2">{title}</p>
      {action}
    </div>
  );
}
