import { SEV_COLOR, type Severity } from "@/lib/api";

export function SeverityChip({ severity, small }: { severity: Severity; small?: boolean }) {
  const color = SEV_COLOR[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium uppercase tracking-wide ${
        small ? "px-2 py-0.5 text-[10px]" : "px-2.5 py-1 text-[11px]"
      }`}
      style={{ color, borderColor: `${color}55`, background: `${color}14` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: color }} />
      {severity}
    </span>
  );
}

export function Pill({ children, title }: { children: React.ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className="num rounded border border-hairline bg-raised px-1.5 py-0.5 text-[11px] text-muted"
    >
      {children}
    </span>
  );
}

export function KevBadge() {
  return (
    <span
      className="rounded px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider"
      style={{ color: "var(--sev-critical)", background: "color-mix(in srgb, var(--sev-critical) 14%, transparent)" }}
      title="CISA Known Exploited Vulnerability — active exploitation confirmed"
    >
      KEV
    </span>
  );
}
