"use client";

/**
 * Hand-rolled SVG charts. No chart library: the stack is locked, and these forms are small enough
 * that a library would cost more than it saves.
 *
 * Rules applied from the data-viz method, so they are not re-litigated per chart:
 *   - the form follows the data's job, and a count that can be drawn is drawn;
 *   - severity colour never stands alone: every legend entry carries the drawn shape and the word;
 *   - a 2px surface-coloured gap separates adjacent fills, so segments read as separate marks;
 *   - data-ends are rounded 4px and anchored to the baseline;
 *   - text wears text inks, never the series colour;
 *   - every mark has a hover target and a title, so a value is reachable without a legend hunt;
 *   - a single series needs no legend, the heading names it.
 */
import { useId, useState } from "react";
import { SEVERITY, SEVERITY_ORDER, SeverityGlyph, type Severity } from "@/components/ui/primitives";

export type SeverityCounts = Partial<Record<Severity, number>>;

/**
 * Proportion of a whole, split by severity. One bar, segments ordered worst first so the eye lands
 * on what matters without reading a label.
 */
export function SeverityBar({
  counts,
  height = 10,
  showLegend = true,
  legend = "inline",
}: {
  counts: SeverityCounts;
  height?: number;
  showLegend?: boolean;
  /** "list" is one ruled row per level with the count right-aligned, for a panel of its own. */
  legend?: "inline" | "list";
}) {
  const order = [...SEVERITY_ORDER].reverse() as Severity[];
  const entries = order.map((s) => [s, counts[s] ?? 0] as const).filter(([, n]) => n > 0);
  const total = entries.reduce((sum, [, n]) => sum + n, 0);

  if (total === 0) {
    return <div className="h-[10px] rounded-full bg-[var(--sev-0)]" title="Nothing found" />;
  }

  return (
    <div>
      <div
        className="flex w-full overflow-hidden rounded-full"
        style={{ height, gap: 2, background: "transparent" }}
        role="img"
        aria-label={entries.map(([s, n]) => `${n} ${SEVERITY[s].label}`).join(", ")}
      >
        {entries.map(([s, n]) => (
          <div
            key={s}
            title={`${SEVERITY[s].label}: ${n} of ${total}`}
            style={{
              width: `${(n / total) * 100}%`,
              background: SEVERITY[s].token,
              borderRadius: 999,
            }}
          />
        ))}
      </div>
      {showLegend && legend === "list" ? (
        <ul className="mt-4">
          {entries.map(([s, n]) => (
            <li key={s} className="flex h-[30px] items-center gap-2 border-t border-rule text-[13px]">
              <SeverityGlyph severity={s} />
              <span className="font-medium text-paper">{SEVERITY[s].label}</span>
              <span className="ident tabular ml-auto text-paper">{n}</span>
            </li>
          ))}
        </ul>
      ) : showLegend ? (
        <ul className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1">
          {entries.map(([s, n]) => (
            <li key={s} className="flex items-center gap-1.5 text-[12px] text-paper-2">
              <SeverityGlyph severity={s} size={9} />
              <span>{SEVERITY[s].label}</span>
              <span className="tabular text-paper-3">{n}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

/**
 * Magnitude across named things. Horizontal because the names are words, and a rotated label is a
 * label nobody reads. Values sit at the end of each bar rather than on an axis.
 */
export function RankedBars({
  rows,
  max,
  formatValue = (n: number) => String(n),
  barHeight = 26,
  compact = false,
}: {
  rows: { key: string; label: string; value: number; severity?: Severity; href?: string }[];
  max?: number;
  formatValue?: (n: number) => string;
  barHeight?: number;
  /** Stacks the label above the bar, for a narrow column where a side label squeezes it to nothing. */
  compact?: boolean;
}) {
  const ceiling = max ?? Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="space-y-1">
      {rows.map((r) => {
        const pct = Math.max(2, (r.value / ceiling) * 100);
        const tone = r.severity ? SEVERITY[r.severity].token : "var(--series-1)";
        const bar = (
          <span className="relative block h-2 rounded-full bg-[#ffffff0a]">
            <span
              className="absolute inset-y-0 left-0 rounded-full"
              style={{ width: `${pct}%`, background: tone }}
            />
          </span>
        );
        const body = compact ? (
          <div className="rounded-[var(--r-sm)] px-2 py-1.5 transition-colors hover:bg-[#ffffff07]">
            <div className="mb-1.5 flex items-baseline justify-between gap-2">
              <span className="truncate text-[13px] text-paper-2">{r.label}</span>
              <span className="tabular shrink-0 text-[12.5px] text-paper">{formatValue(r.value)}</span>
            </div>
            {bar}
          </div>
        ) : (
          <div
            className="grid items-center gap-3 rounded-[var(--r-sm)] px-2 py-1 transition-colors hover:bg-[#ffffff07]"
            style={{ gridTemplateColumns: "minmax(0,11rem) 1fr auto", height: barHeight }}
          >
            <span className="truncate text-[13px] text-paper-2">{r.label}</span>
            {bar}
            <span className="tabular w-10 text-right text-[12.5px] text-paper">
              {formatValue(r.value)}
            </span>
          </div>
        );
        return (
          <li key={r.key} title={`${r.label}: ${formatValue(r.value)}`}>
            {r.href ? (
              <a href={r.href} className="block">
                {body}
              </a>
            ) : (
              body
            )}
          </li>
        );
      })}
    </ul>
  );
}

/**
 * Counts across an ordered integer scale, here dependency depth. A histogram rather than a line:
 * depth is discrete, and a line between integers implies values that cannot exist.
 */
export function DepthHistogram({
  bins,
  height = 112,
}: {
  bins: { depth: number; value: number; severity?: Severity }[];
  height?: number;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...bins.map((b) => b.value));

  return (
    <div>
      <div className="flex items-end gap-1.5" style={{ height }}>
        {bins.map((b) => {
          const h = Math.max(3, (b.value / max) * (height - 38)); // room for the value above and the tick below
          const tone = b.severity ? SEVERITY[b.severity].token : "var(--series-1)";
          const on = hover === b.depth;
          return (
            <button
              key={b.depth}
              type="button"
              className="group flex min-w-0 flex-1 flex-col items-center justify-end gap-1.5"
              onMouseEnter={() => setHover(b.depth)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(b.depth)}
              onBlur={() => setHover(null)}
              title={`${b.value} at depth ${b.depth}`}
            >
              <span className={`tabular text-[12px] transition-colors duration-150 ${on ? "text-paper" : "text-paper-3"}`}>
                {b.value}
              </span>
              <span
                className="w-full rounded-t-[4px] transition-[filter]"
                style={{ height: h, background: tone, filter: on ? "brightness(1.25)" : undefined }}
              />
              <span className="tabular text-[11px] text-paper-3">{b.depth}</span>
            </button>
          );
        })}
      </div>
      <p className="mt-2 text-[12px] text-paper-3">
        Hops from the application to the vulnerable package. Zero means it is declared directly.
      </p>
    </div>
  );
}

/**
 * A single proportion, drawn as an arc rather than written as a percentage, because the whole is
 * the point: how much of the estate this covers.
 */
export function Arc({
  value,
  total,
  label,
  tone = "var(--series-1)",
  size = 132,
}: {
  value: number;
  total: number;
  label: string;
  tone?: string;
  size?: number;
}) {
  const id = useId();
  const share = total > 0 ? value / total : 0;
  const r = size / 2 - 11;
  const circumference = Math.PI * r; // half turn
  const cx = size / 2;
  const cy = r + 8; // baseline of the half circle, with room for the stroke cap above it
  const boxH = cy + 14;

  return (
    <figure className="flex min-w-0 flex-col items-center">
      <svg
        width={size}
        height={boxH}
        viewBox={`0 0 ${size} ${boxH}`}
        role="img"
        aria-labelledby={id}
      >
        <title id={id}>{`${value} of ${total} ${label}`}</title>
        <path
          d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
          fill="none"
          stroke="#ffffff0f"
          strokeWidth="9"
          strokeLinecap="round"
        />
        <path
          d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
          fill="none"
          stroke={tone}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${circumference * share} ${circumference}`}
        />
        <text
          x={cx}
          y={cy - 8}
          textAnchor="middle"
          className="tabular"
          fill="var(--paper)"
          fontSize="26"
          fontWeight="500"
        >
          {value}
        </text>
      </svg>
      <figcaption className="mt-1 max-w-[15ch] text-center text-[12.5px] leading-snug text-paper-2">
        {label}
      </figcaption>
    </figure>
  );
}
