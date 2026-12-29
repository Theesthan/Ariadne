import Link from "next/link";
import { ThreadTrace, type Thread } from "@/components/landing/ThreadTrace";
import { Button } from "@/components/ui/primitives";
import { API_BASE, type AppRisk, type Contagion, type Health } from "@/lib/api";

export const dynamic = "force-dynamic";

/** The component the demo detonates. The engine supplies everything else about it. */
const DEMO_TARGET = "log4j-core";

type Summary = {
  apps: number;
  dependencies: number;
  findings: number;
  kev: number;
  transitive: number;
  max_depth: number;
};

async function load<T>(path: string): Promise<T | null> {
  try {
    const res = await fetch(`${API_BASE}${path}`, { cache: "no-store" });
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}

/** The first real path the engine has for the demo target, with application names attached. */
function threadOf(c: Contagion | null, apps: AppRisk[] | null): Thread | null {
  const finding = c?.findings.find((f) => f.paths.length > 0);
  const path = finding?.paths[0];
  if (!c || !finding || !path) return null;
  const nameOf = new Map((apps ?? []).map((a) => [a.app_id, a.name]));
  return {
    target: c.target,
    app: { id: path.app_id, name: nameOf.get(path.app_id) ?? path.app_id },
    labels: path.labels,
    cve: finding.cve_id,
    cvss: finding.cvss,
    epss: finding.epss,
    kev: finding.kev,
    reach: c.apps.map((id) => nameOf.get(id) ?? id),
  };
}

const STEPS = [
  {
    title: "Ingest the SBOM",
    body: "Read CycloneDX or SPDX bills of materials and normalise every component to a package URL.",
  },
  {
    title: "Resolve the dependency graph",
    body: "Build the full graph, so every package a declared dependency pulled in has a known path back to the application.",
  },
  {
    title: "Match advisories",
    body: "Match each component and version to advisories deterministically, then weigh them with EPSS, the CISA KEV catalogue and VEX, all from offline snapshots.",
  },
  {
    title: "Score and plan fixes",
    body: "Score every application from those signals and order the upgrades by the risk each one removes.",
  },
];

export default async function LandingPage() {
  const [summary, health, contagion, apps] = await Promise.all([
    load<Summary>("/api/summary"),
    load<Health>("/api/health"),
    load<Contagion>(`/api/contagion/${DEMO_TARGET}`),
    load<AppRisk[]>("/api/apps"),
  ]);
  const synthetic = (health?.data ?? "").includes("sample");
  const thread = threadOf(contagion, apps);

  const figures: [string, number][] = summary
    ? [
        ["Components scanned", summary.dependencies],
        ["Transitive findings", summary.transitive],
        ["Applications analysed", summary.apps],
        ["Known exploited findings", summary.kev],
      ]
    : [];

  return (
    <div className="min-h-full">
      <header className="border-b border-rule">
        <nav aria-label="Main" className="mx-auto flex h-[var(--topbar)] w-full max-w-[1180px] items-center gap-6 px-6">
          <Link href="/" className="flex items-center gap-2.5">
            <span className="grid h-6 w-6 place-items-center rounded-[6px] bg-accent" aria-hidden>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--accent-ink)" strokeWidth="2" strokeLinecap="round">
                <circle cx="6" cy="6" r="2" />
                <circle cx="18" cy="12" r="2" />
                <circle cx="8" cy="19" r="2" />
                <path d="M8 6h4a4 4 0 0 1 4 4M16.5 13.5 10 18" />
              </svg>
            </span>
            <span className="text-[16px] font-bold tracking-[-0.01em] text-paper">Ariadne</span>
          </Link>
          <div className="ml-auto flex items-center gap-5 text-[13.5px] font-medium">
            <a href="#how-it-works" className="text-paper-2 transition-colors duration-150 hover:text-paper">
              How it works
            </a>
            <Link href="/dashboard" className="text-paper-2 transition-colors duration-150 hover:text-paper">
              Console
            </Link>
          </div>
        </nav>
      </header>

      <main>
        <section className="mx-auto grid w-full max-w-[1180px] items-center gap-12 px-6 pt-14 pb-16 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:pt-20">
          <div>
            <h1 className="text-[clamp(2.25rem,4.6vw,3.5rem)] leading-[1.06] font-bold tracking-[-0.03em] text-paper">
              Follow the thread from a buried CVE to every exposed application.
            </h1>
            <p className="mt-5 max-w-[52ch] text-[16px] leading-relaxed text-paper-2">
              Ariadne reads your SBOMs, resolves every package your packages pulled in, and draws the
              exact path from each advisory to the applications that ship it.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Button href="/dashboard" variant="primary">
                Open the console
              </Button>
              <Button href={`/contagion?target=${DEMO_TARGET}`}>Detonate a CVE</Button>
            </div>
          </div>
          <ThreadTrace thread={thread} />
        </section>

        <section data-metric-strip aria-labelledby="figures" className="border-y border-rule bg-slab">
          <div className="mx-auto w-full max-w-[1180px] px-6 py-8">
            <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
              <h2 id="figures" className="text-[14px] font-semibold text-paper">
                From the engine&apos;s current run
              </h2>
              {summary && synthetic ? <p className="text-[12.5px] text-paper-3">Sample data (synthetic)</p> : null}
              {summary && !synthetic && health?.data ? (
                <p className="text-[12.5px] text-paper-3">
                  Data: <span className="ident">{health.data}</span>
                </p>
              ) : null}
            </div>
            {summary ? (
              <dl className="mt-5 grid grid-cols-2 gap-x-8 gap-y-6 md:grid-cols-4">
                {figures.map(([label, n]) => (
                  <div key={label} className="flex flex-col-reverse gap-1.5">
                    <dt className="text-[13px] text-paper-3">{label}</dt>
                    <dd className="tabular text-[32px] leading-none font-semibold tracking-[-0.02em] text-paper">{n}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="mt-3 text-[13.5px] text-paper-2">
                The engine is not answering, so there are no figures to show. Start it and reload.
              </p>
            )}
          </div>
        </section>

        <section id="how-it-works" aria-labelledby="how-title" className="mx-auto w-full max-w-[1180px] scroll-mt-6 px-6 py-16">
          <h2 id="how-title" className="text-[24px] leading-tight font-bold tracking-[-0.02em] text-paper">
            How it works
          </h2>
          <p className="mt-2 max-w-[60ch] text-[14.5px] text-paper-2">
            Four steps, in order. Every figure they produce comes from the deterministic engine; the
            AI layer can explain a finding but never authors a number.
          </p>
          <ol className="mt-8 grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            {STEPS.map((s, i) => (
              <li key={s.title} className="panel p-5">
                <span className="tabular grid h-7 w-7 place-items-center rounded-full border border-rule-strong text-[12.5px] font-semibold text-paper-2">
                  {i + 1}
                </span>
                <h3 className="mt-4 text-[15px] font-semibold text-paper">{s.title}</h3>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-paper-2">{s.body}</p>
              </li>
            ))}
          </ol>
          <div className="mt-10 flex flex-wrap items-center gap-4 border-t border-rule pt-8">
            <p className="text-[14.5px] text-paper-2">Open any figure in the console to see the rows behind it.</p>
            <Button href="/dashboard" variant="primary">
              Open the console
            </Button>
          </div>
        </section>
      </main>
    </div>
  );
}
