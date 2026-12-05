import Link from "next/link";
import { ThreadTrace } from "@/components/landing/ThreadTrace";
import { API_BASE } from "@/lib/api";

export const dynamic = "force-dynamic";

type Summary = {
  apps: number;
  dependencies: number;
  findings: number;
  kev: number;
  transitive: number;
  max_depth: number;
};

async function summary(): Promise<Summary | null> {
  try {
    const res = await fetch(`${API_BASE}/api/summary`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as Summary) : null;
  } catch {
    return null;
  }
}

export default async function LandingPage() {
  const s = await summary();

  return (
    <main className="min-h-full">
      <header className="mx-auto flex h-[var(--topbar)] w-full max-w-[1180px] items-center justify-between px-6">
        <span className="flex items-center gap-2.5">
          <svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden>
            <path
              d="M10 2.5 3 17h3.1l1.3-3h5.2l1.3 3H17L10 2.5Zm0 5.2 1.7 4H8.3l1.7-4Z"
              fill="currentColor"
            />
          </svg>
          <span className="font-display text-[16px] font-semibold tracking-[-0.02em]">Ariadne</span>
        </span>
        <Link
          href="/dashboard"
          className="rounded-[var(--r-sm)] bg-[var(--accent)] px-3.5 py-2 text-[13.5px] font-medium text-[var(--accent-ink)] transition-[filter] hover:brightness-110"
        >
          Open the console
        </Link>
      </header>

      <section className="mx-auto grid w-full max-w-[1180px] items-center gap-12 px-6 pt-10 pb-16 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.05fr)] lg:pt-16">
        <div>
          <h1 className="font-display text-[clamp(2.3rem,5vw,3.6rem)] leading-[1.04] font-bold">
            The dependency that breaks you is one nobody wrote down.
          </h1>
          <p className="mt-6 max-w-[54ch] text-[15.5px] leading-relaxed text-paper-2">
            Ariadne reads your bill of materials, resolves every package your packages pulled in,
            and traces each advisory to the applications that actually run the vulnerable code. The
            answer is a path you can follow, not a score you have to trust.
          </p>

          <div className="mt-8 flex flex-wrap gap-3">
            <Link
              href="/dashboard"
              className="rounded-[var(--r-sm)] bg-[var(--accent)] px-4 py-2.5 text-[14px] font-medium text-[var(--accent-ink)] transition-[filter] hover:brightness-110"
            >
              Open the console
            </Link>
            <Link
              href="/contagion"
              className="rounded-[var(--r-sm)] border border-rule px-4 py-2.5 text-[14px] font-medium transition-colors hover:border-rule-strong hover:bg-slab-2"
            >
              Detonate a CVE
            </Link>
          </div>

          {s ? (
            <dl className="mt-12 grid max-w-[30rem] grid-cols-3 gap-x-6 gap-y-1 border-t border-rule pt-6">
              <div>
                <dt className="text-[12.5px] text-paper-3">Components read</dt>
                <dd className="tabular mt-1 text-[22px] font-medium">{s.dependencies}</dd>
              </div>
              <div>
                <dt className="text-[12.5px] text-paper-3">Nobody declared</dt>
                <dd className="tabular mt-1 text-[22px] font-medium" style={{ color: "var(--sev-3)" }}>
                  {s.transitive}
                </dd>
              </div>
              <div>
                <dt className="text-[12.5px] text-paper-3">Known exploited</dt>
                <dd className="tabular mt-1 text-[22px] font-medium" style={{ color: "var(--sev-4)" }}>
                  {s.kev}
                </dd>
              </div>
            </dl>
          ) : null}
        </div>

        <ThreadTrace depth={s?.max_depth ?? 3} />
      </section>
    </main>
  );
}
