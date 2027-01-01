import Link from "next/link";
import { Detonation, type Blast } from "@/components/landing/Detonation";
import { LandingMotion } from "@/components/landing/LandingMotion";
import { Pipeline, type PipelineData } from "@/components/landing/Pipeline";
import { Button } from "@/components/ui/primitives";
import { API_BASE, type Action, type AppRisk, type Contagion, type Health } from "@/lib/api";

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

const split = (label: string) => {
  const at = label.lastIndexOf("@");
  return at > 0 ? { name: label.slice(0, at), version: label.slice(at + 1) } : { name: label, version: "" };
};

/** Every real path the engine resolved to the demo target, one per exposed application. */
function blastOf(c: Contagion | null, apps: AppRisk[] | null): Blast | null {
  const first = c?.findings.find((f) => f.paths.length > 0);
  if (!c || !first) return null;
  const nameOf = new Map((apps ?? []).map((a) => [a.app_id, a.name]));
  const seen = new Set<string>();
  const chains = c.findings
    .flatMap((f) => f.paths)
    .filter((p) => (seen.has(p.app_id) ? false : (seen.add(p.app_id), true)))
    .map((p) => ({
      app: { id: p.app_id, name: nameOf.get(p.app_id) ?? p.app_id },
      hops: p.labels.slice(0, -1).map(split),
    }));
  return {
    target: first.library_name,
    version: first.version,
    cve: first.cve_id,
    cvss: first.cvss,
    epss: first.epss,
    kev: first.kev,
    chains,
  };
}

/** What each pipeline step did to the demo target, read from the same run. */
function pipelineOf(c: Contagion | null, apps: AppRisk[] | null, actions: Action[] | null): PipelineData | null {
  const f = c?.findings.find((x) => x.paths.length > 0);
  const path = f?.paths[0];
  if (!f || !path) return null;
  const app = (apps ?? []).find((a) => a.app_id === path.app_id);
  const fix = (actions ?? []).find((a) => a.library === f.library_name && a.to_version);
  return {
    purl: f.purl,
    target: f.library_name,
    version: f.version,
    app: { name: app?.name ?? path.app_id, score: app?.risk_score ?? null },
    hops: path.labels.slice(0, -1).map(split),
    cve: f.cve_id,
    cvss: f.cvss,
    epss: f.epss,
    kev: f.kev,
    fix: fix
      ? { library: fix.library, from: fix.from_versions[0], to: fix.to_version ?? "", apps: fix.apps.length, findings: fix.clears.length }
      : null,
  };
}

const navLink =
  "relative text-paper-2 transition-colors duration-200 hover:text-paper after:absolute after:inset-x-0 after:-bottom-1 after:h-px after:origin-left after:scale-x-0 after:bg-current after:transition-transform after:duration-200 hover:after:scale-x-100";

export default async function LandingPage() {
  const [summary, health, contagion, apps, actions] = await Promise.all([
    load<Summary>("/api/summary"),
    load<Health>("/api/health"),
    load<Contagion>(`/api/contagion/${DEMO_TARGET}`),
    load<AppRisk[]>("/api/apps"),
    load<Action[]>("/api/remediation?limit=5"),
  ]);
  const synthetic = (health?.data ?? "").includes("sample");
  const blast = blastOf(contagion, apps);
  const steps = pipelineOf(contagion, apps, actions);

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
          <Link href="/" className="text-[17px] font-bold tracking-[-0.02em] text-paper">
            Ariadne
          </Link>
          <div className="ml-auto flex items-center gap-5 text-[13.5px] font-medium">
            <a href="#how-it-works" className={navLink}>
              How it works
            </a>
            <Link href="/dashboard" className={navLink}>
              Console
            </Link>
          </div>
        </nav>
      </header>

      <main data-landing data-armed>
        <LandingMotion />
        <section className="mx-auto grid w-full max-w-[1180px] items-center gap-12 px-6 pt-14 pb-16 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:pt-20">
          <div>
            <h1 data-intro data-intro-title className="text-[clamp(2.25rem,4.6vw,3.5rem)] leading-[1.06] font-bold tracking-[-0.03em] text-paper">
              Follow the thread from a buried CVE to every exposed application.
            </h1>
            <p data-intro data-intro-fade className="mt-5 max-w-[52ch] text-[16px] leading-relaxed text-paper-2">
              Ariadne reads your SBOMs, resolves every package your packages pulled in, and draws the
              exact path from each advisory to the applications that ship it.
            </p>
            <div data-intro data-intro-fade className="mt-8 flex flex-wrap items-center gap-3">
              <Button href="/dashboard" variant="primary">
                Open the console
              </Button>
              <Button href={`/contagion?target=${DEMO_TARGET}`}>Detonate a CVE</Button>
            </div>
          </div>
          <Detonation blast={blast} />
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
          <Pipeline data={steps} />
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
