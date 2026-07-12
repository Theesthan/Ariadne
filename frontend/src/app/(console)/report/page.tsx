import { PrintButton } from "@/components/PrintButton";
import { Reveal } from "@/components/Reveal";

export const dynamic = "force-dynamic";

type Report = {
  generated: string;
  run_id: string;
  portfolio: Record<string, number>;
  controls: { framework: string; ref: string; requirement: string; value: number | string }[];
  reportable_24h: {
    cve: string;
    component: string;
    app: string;
    cvss: number;
    epss: number;
    depth: number;
    reason: string;
  }[];
  apps: { app_id: string; name: string; risk_score: number; business_criticality: string }[];
  top_actions: { action: string; delta_risk: number; apps: string[] }[];
};

const HEADLINE: [string, string, string?][] = [
  ["applications", "applications"],
  ["components", "components"],
  ["findings", "findings"],
  ["kev", "actively exploited", "var(--sev-critical)"],
  ["licence_conflicts", "licence conflicts", "var(--sev-medium)"],
  ["mean_app_risk", "mean app risk", "var(--sev-critical)"],
];

export default async function ReportPage() {
  const res = await fetch(`${process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000"}/api/report`, {
    cache: "no-store",
  });
  const r: Report = await res.json();
  const clockRunning = r.reportable_24h.length > 0;

  return (
    <div className="flex flex-col gap-10 print:gap-6 print:text-black">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <p className="eyebrow scramble">Evidence pack</p>
          <h1 className="display mt-2 text-3xl font-light md:text-4xl">DORA / EU-CRA compliance</h1>
          <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-muted">
            Every number below is deterministic engine output, mapped onto the controls an auditor
            will actually ask about. Print is the export.
          </p>
        </div>
        <PrintButton />
      </header>

      {/* the verdict — one line an executive can read */}
      <Reveal>
        <section
          className={`flex flex-wrap items-center gap-x-8 gap-y-4 px-7 py-6 ${clockRunning ? "spot spot-critical" : "panel"}`}
          style={
            clockRunning
              ? { borderColor: "color-mix(in srgb, var(--sev-critical) 40%, transparent)" }
              : undefined
          }
        >
          <div className="min-w-[260px] flex-1">
            <p
              className="num text-[11px] uppercase tracking-[0.2em]"
              style={{ color: clockRunning ? "var(--sev-critical)" : "var(--sev-none)" }}
            >
              {clockRunning ? "● reporting clock running" : "● no active reporting obligation"}
            </p>
            <p className="mt-2 max-w-xl text-[17px] leading-snug">
              {clockRunning ? (
                <>
                  {r.reportable_24h.length} actively-exploited exposure
                  {r.reportable_24h.length > 1 ? "s" : ""} on the estate — CRA Article 14 requires
                  notification <span className="text-text">within 24 hours</span> of awareness.
                </>
              ) : (
                <>No KEV-listed exposure in this run. The estate carries no CRA Art. 14 reporting obligation today.</>
              )}
            </p>
          </div>
          <div className="flex flex-wrap gap-x-8 gap-y-3">
            {HEADLINE.map(([key, label, tone]) => (
              <div key={key} className="text-right">
                <div className="num text-2xl font-semibold" style={tone ? { color: tone } : undefined}>
                  {r.portfolio[key]}
                </div>
                <div className="mt-0.5 text-[11px] text-muted">{label}</div>
              </div>
            ))}
          </div>
        </section>
      </Reveal>

      {/* 24h reportable — alert cards, not table rows */}
      {clockRunning && (
        <section>
          <h2 className="eyebrow scramble mb-4">CRA Art. 14 — reportable within 24 hours</h2>
          <div className="grid gap-4 md:grid-cols-3">
            {r.reportable_24h.map((v) => (
              <article key={`${v.cve}-${v.app}`} className="spot spot-critical h-full p-5">
                  <div className="flex items-center gap-2">
                    <span className="num text-[15px] font-semibold" style={{ color: "var(--sev-critical)" }}>
                      {v.cve}
                    </span>
                    <span
                      className="num rounded px-1.5 py-0.5 text-[10px] font-bold"
                      style={{
                        color: "var(--sev-critical)",
                        background: "color-mix(in srgb, var(--sev-critical) 14%, transparent)",
                      }}
                    >
                      KEV
                    </span>
                  </div>
                  <p className="num mt-2 text-[14px]">{v.component}</p>
                  <p className="num mt-1 text-[12.5px] text-muted">
                    {v.app} · buried {v.depth} hop{v.depth === 1 ? "" : "s"} deep
                  </p>
                  <p className="num mt-3 text-[12.5px] text-muted">
                    CVSS {v.cvss} · EPSS {(v.epss * 100).toFixed(1)}%
                  </p>
                  <p className="mt-2 text-[12.5px] leading-relaxed text-muted/80">{v.reason}</p>
              </article>
            ))}
          </div>
        </section>
      )}

      {/* control board */}
      <section>
        <h2 className="eyebrow scramble mb-4">Control mapping — what the engine evidences</h2>
        <div className="grid gap-4 md:grid-cols-2">
          {r.controls.map((c) => (
            <article key={c.ref} className="spot flex h-full items-start gap-4 p-5">
                <span className="num mt-0.5 shrink-0 rounded border border-hairline bg-raised px-2 py-1 text-[10.5px] uppercase tracking-[0.14em] text-muted">
                  {c.framework}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-[14px] font-medium">{c.ref}</p>
                  <p className="mt-1 text-[13px] leading-relaxed text-muted">{c.requirement}</p>
                </div>
                <span className="num shrink-0 text-right text-[15px]">{c.value}</span>
            </article>
          ))}
        </div>
      </section>

      {/* remediation order */}
      <section>
        <h2 className="eyebrow scramble mb-4">Recommended actions · by risk removed</h2>
        <ol className="panel divide-y divide-hairline/60">
            {r.top_actions.map((a, i) => (
              <li key={i} className="flex items-center gap-4 px-5 py-4 text-[14.5px]">
                <span className="num w-5 text-muted">{i + 1}</span>
                <span className="flex-1">{a.action}</span>
                <span className="num hidden text-[12px] text-muted md:inline">{a.apps.join(", ")}</span>
                <span className="num text-[16px] font-semibold" style={{ color: "var(--sev-critical)" }}>
                  −{a.delta_risk.toFixed(0)}
                </span>
              </li>
            ))}
        </ol>
      </section>

      {/* system plate — the chassis under the console */}
      <footer className="num flex flex-wrap items-center gap-x-6 gap-y-1 border-t border-hairline/60 pt-5 text-[11.5px] text-muted/60">
        <span>run {r.run_id}</span>
        <span>generated {r.generated}</span>
        <span>engine deterministic · metrics 6/6</span>
        <span>signals: CVSS 4.0 · EPSS · CISA KEV · VEX</span>
        <span className="ml-auto">ARIADNE · SG × PSG · PS-02</span>
      </footer>
    </div>
  );
}
