import { api } from "@/lib/api";

export const dynamic = "force-dynamic";

const KIND_LABEL: Record<string, string> = {
  upgrade: "upgrade",
  replace_license: "licence",
  refresh: "maintenance",
};

export default async function Remediation() {
  const actions = await api.remediation(15);
  const totalRisk = actions.reduce((s, a) => s + a.delta_risk, 0);

  return (
    <div className="flex flex-col gap-5">
      <header>
        <h1 className="display text-3xl font-light md:text-4xl">Remediation queue</h1>
        <p className="mt-2 max-w-2xl text-[15px] leading-relaxed text-muted">
          Ordered by risk removed per action — one version bump can clear findings across several applications.
          The maths is deterministic; the agent only sequences and explains it.
        </p>
      </header>

      <ol className="flex flex-col gap-2">
        {actions.map((a, i) => (
          <li key={`${a.kind}-${a.library}-${i}`} className="spot flex flex-wrap items-center gap-3 p-4" data-cursor="FIX">
            <span className="num w-6 text-center text-sm text-muted">{i + 1}</span>
            <div className="min-w-[280px] flex-1">
              <div className="text-sm">{a.action}</div>
              <div className="num mt-1 flex flex-wrap gap-2 text-[11px] text-muted">
                <span className="rounded bg-raised px-1.5 py-0.5">{KIND_LABEL[a.kind]}</span>
                <span>clears {a.clears.length} finding{a.clears.length > 1 ? "s" : ""}</span>
                <span>· {a.apps.length} app{a.apps.length > 1 ? "s" : ""}: {a.apps.join(", ")}</span>
                {a.cves.length > 0 && <span>· {a.cves.slice(0, 3).join(", ")}{a.cves.length > 3 ? " …" : ""}</span>}
              </div>
            </div>
            <div className="ml-auto text-right">
              <div className="num text-lg font-semibold" style={{ color: "var(--sev-critical)" }}>
                −{a.delta_risk.toFixed(0)}
              </div>
              <div className="text-[10px] uppercase tracking-wider text-muted">risk removed</div>
            </div>
          </li>
        ))}
      </ol>

      <p className="num text-[12px] text-muted">
        Top {actions.length} actions remove {totalRisk.toFixed(0)} points of portfolio risk.
      </p>
    </div>
  );
}
