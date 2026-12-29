/**
 * The small set of pieces every page is built from.
 *
 * Deliberately small: a console earns its coherence by reusing five things everywhere, not by
 * giving each page its own card. Nothing here paints a data colour; severity arrives through
 * `SeverityMark`, which always carries a glyph and a word so hue is never the only channel.
 */
import Link from "next/link";
import type { ReactNode } from "react";

export const SEVERITY_ORDER = ["clean", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITY_ORDER)[number];

/**
 * One row per severity: the colour, a drawn shape, and the word.
 *
 * Red, orange and yellow are neighbours for colour-vision deficiency, so the shape is the channel
 * that carries the rank (diamond, triangle, square, hollow circle) and the colour only speeds the
 * scan. The word is always present or announced.
 */
export const SEVERITY: Record<Severity, { token: string; shape: Shape; label: string; rank: number }> = {
  critical: { token: "var(--sev-4)", shape: "diamond", label: "Critical", rank: 4 },
  high: { token: "var(--sev-3)", shape: "triangle", label: "High", rank: 3 },
  medium: { token: "var(--sev-2)", shape: "square", label: "Medium", rank: 2 },
  low: { token: "var(--sev-1)", shape: "ring", label: "Low", rank: 1 },
  clean: { token: "var(--paper-3)", shape: "dash", label: "Clean", rank: 0 },
};

type Shape = "diamond" | "triangle" | "square" | "ring" | "dash";

export function SeverityGlyph({ severity, size = 10 }: { severity: Severity; size?: number }) {
  const { token, shape } = SEVERITY[severity];
  return (
    <svg width={size} height={size} viewBox="0 0 10 10" aria-hidden className="shrink-0">
      {shape === "diamond" ? <path d="M5 0.6 9.4 5 5 9.4 0.6 5Z" fill={token} /> : null}
      {shape === "triangle" ? <path d="M5 1 9.4 9H0.6Z" fill={token} /> : null}
      {shape === "square" ? <rect x="1.2" y="1.2" width="7.6" height="7.6" rx="1" fill={token} /> : null}
      {shape === "ring" ? <circle cx="5" cy="5" r="3.6" fill="none" stroke={token} strokeWidth="1.6" /> : null}
      {shape === "dash" ? <path d="M1.5 5h7" stroke={token} strokeWidth="1.6" strokeLinecap="round" /> : null}
    </svg>
  );
}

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
    <header className="flex items-baseline justify-between gap-4 px-4 pt-3.5 pb-3">
      <div className="min-w-0">
        <h2 className="truncate text-[14px] leading-tight font-semibold text-paper">{title}</h2>
        {hint ? <p className="mt-0.5 truncate text-[12px] text-paper-3">{hint}</p> : null}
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
    <span data-severity={severity} className={`inline-flex items-center gap-1.5 ${className}`} title={s.label}>
      <SeverityGlyph severity={severity} />
      {withLabel ? (
        <span className="text-[13px]" style={{ color: severity === "low" || severity === "clean" ? "var(--paper-2)" : severity === "critical" ? "var(--sev-4-text)" : s.token }}>
          {s.label}
        </span>
      ) : (
        <span className="sr-only">{s.label}</span>
      )}
    </span>
  );
}

/**
 * Signal tags. KEV is the one solid red thing on a page because it is the one fact that means
 * "someone is exploiting this now"; EPSS is a probability, so it is an outline.
 */
export function Tag({ kind }: { kind: "kev" | "epss" }) {
  return kind === "kev" ? (
    <span
      className="inline-flex items-center gap-1 rounded-[4px] bg-[var(--kev-fill)] px-1.5 py-px text-[11px] font-semibold tracking-[0.02em] text-white"
      title="On the CISA Known Exploited Vulnerabilities catalog"
    >
      <svg width="8" height="8" viewBox="0 0 10 10" aria-hidden>
        <path d="M5 0.6 9.4 5 5 9.4 0.6 5Z" fill="currentColor" />
      </svg>
      KEV
    </span>
  ) : (
    <span
      className="inline-flex items-center gap-1 rounded-[4px] border border-sev-3/50 bg-sev-3/15 px-1.5 text-[11px] font-semibold tracking-[0.02em] text-[var(--sev-3)]"
      title="EPSS: modelled probability of exploitation in the next 30 days"
    >
      <svg width="8" height="8" viewBox="0 0 10 10" aria-hidden>
        <path d="M5 1 9.4 9H0.6Z" fill="currentColor" />
      </svg>
      EPSS
    </span>
  );
}

/** A page-level alert: one line, one action. Used for the known-exploited finding only. */
export function Banner({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div
      data-banner="kev"
      role="status"
      className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-[var(--r-md)] border border-sev-4/50 bg-sev-4/10 px-3.5 py-2.5 text-[13px] text-paper"
    >
      <Tag kind="kev" />
      <span className="min-w-0 flex-1">{children}</span>
      {action}
    </div>
  );
}

/**
 * A headline figure that opens its evidence. Every KPI is a link: a number on this console is a
 * claim, and a claim must lead to the rows that prove it.
 */
export function Kpi({
  id,
  href,
  label,
  value,
  sub,
  tone,
  tag,
}: {
  id: string;
  href: string;
  label: string;
  value: ReactNode;
  sub: ReactNode;
  tone?: string;
  tag?: ReactNode;
}) {
  return (
    <Link
      data-kpi={id}
      href={href}
      className="panel group block px-4 py-3.5 transition-colors duration-150 hover:border-rule-strong hover:bg-slab-2"
    >
      <span className="flex items-center gap-2 text-[12px] font-medium text-paper-3">
        {label}
        {tag}
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden className="ml-auto opacity-0 transition-opacity duration-150 group-hover:opacity-100 group-focus-visible:opacity-100">
          <path d="M7 17 17 7M9 7h8v8" />
        </svg>
      </span>
      <span className="tabular mt-1 block text-[32px] leading-[1.15] font-semibold tracking-[-0.02em]" style={{ color: tone ?? "var(--paper)" }}>
        {value}
      </span>
      <span className="block text-[12px] text-paper-3">{sub}</span>
    </Link>
  );
}

/**
 * Tabs that are links, so the choice lives in the URL and survives a reload or a shared link.
 * The current tab carries aria-current, not just a fill.
 */
export function LinkTabs({ tabs, label }: { tabs: { href: string; label: string; current: boolean }[]; label: string }) {
  return (
    <nav aria-label={label} className="flex gap-1">
      {tabs.map((t) => (
        <Link
          key={t.href}
          href={t.href}
          aria-current={t.current ? "true" : undefined}
          className={`rounded-[var(--r-sm)] px-2.5 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
            t.current ? "bg-[var(--accent-soft)] text-paper" : "text-paper-3 hover:bg-slab-2 hover:text-paper"
          }`}
        >
          {t.label}
        </Link>
      ))}
    </nav>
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
    "inline-flex items-center justify-center gap-2 rounded-[var(--r-sm)] px-3.5 h-8 text-[13px] font-medium transition-colors duration-150 disabled:opacity-45 disabled:pointer-events-none";
  const look =
    variant === "primary"
      ? "h-9 px-4 font-semibold bg-[var(--accent)] text-[var(--accent-ink)] hover:bg-[var(--accent-hover)]"
      : "border border-rule bg-slab text-paper hover:bg-slab-2 hover:border-rule-strong";
  const cls = `${base} ${look} ${className}`;
  if (href) {
    return (
      <Link href={href} className={cls}>
        {children}
      </Link>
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
  return <div className={`animate-pulse rounded-[var(--r-sm)] bg-slab-2 ${className}`} />;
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
