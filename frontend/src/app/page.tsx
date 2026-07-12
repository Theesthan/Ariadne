"use client";
import Link from "next/link";
import { useEffect, useRef } from "react";
import { ThreadHero } from "@/components/ThreadHero";
import { countUp, gsap, reduced, SplitText } from "@/lib/motion";

const METRICS = [
  { name: "Vulnerability detection", target: "> 85 %", result: "100.0 %" },
  { name: "Transitive resolution", target: "100 %", result: "100.0 %" },
  { name: "License conflict detection", target: "> 90 %", result: "100.0 %" },
  { name: "False-positive rate", target: "< 20 %", result: "0.0 %" },
  { name: "Risk-score accuracy", target: "± 10 pts", result: "100.0 %" },
  { name: "Severity accuracy", target: "≥ 80 %", result: "100.0 %" },
];

const CAPABILITIES = [
  {
    href: "/contagion",
    title: "Contagion",
    copy: "Detonate a CVE and watch risk propagate along real transitive edges to every exposed application.",
  },
  {
    href: "ask:What should I patch first and why?",
    title: "Copilot",
    copy: "A tool-calling agent on a local Claude subscription — it answers from the engine and navigates the console for you.",
  },
  {
    href: "/report",
    title: "DORA / CRA report",
    copy: "Control mapping and the Article 14 twenty-four-hour reportable list, exported in one click.",
  },
  {
    href: "/dashboard",
    title: "SBOM upload",
    copy: "Drop in a real CycloneDX or SPDX file. Same graph, same matcher, same deterministic score.",
  },
];

export default function Landing() {
  const root = useRef<HTMLDivElement>(null);
  const stat1 = useRef<HTMLSpanElement>(null);
  const stat2 = useRef<HTMLSpanElement>(null);
  const stat3 = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    if (!root.current) return;
    countUp(stat1.current, 100, 1.4);
    countUp(stat2.current, 100, 1.4);
    countUp(stat3.current, 0, 0.6);
    if (reduced()) return;
    const ctx = gsap.context(() => {
      gsap.from(".hero-line", { y: 26, opacity: 0, stagger: 0.09, duration: 0.7, ease: "power3.out", delay: 0.15 });
      gsap.utils.toArray<HTMLElement>(".reveal").forEach((el) => {
        gsap.from(el, {
          y: 28,
          opacity: 0,
          duration: 0.65,
          ease: "power2.out",
          scrollTrigger: { trigger: el, start: "top 82%", once: true },
        });
      });
      // the three pipeline cards drift at different rates while scrolling through the section
      gsap.utils.toArray<HTMLElement>(".pipeline-card").forEach((el, i) => {
        gsap.to(el, {
          y: i % 2 ? -22 : 14,
          ease: "none",
          scrollTrigger: { trigger: el.parentElement, start: "top bottom", end: "bottom top", scrub: 1.2 },
        });
      });
    }, root);
    // section headings reveal word by word — split only after Fraunces has loaded, or the
    // line boxes are measured against the fallback serif and the mask clips wrong
    document.fonts.ready.then(() => {
      ctx.add(() => {
        gsap.utils.toArray<HTMLElement>(".split-h").forEach((el) => {
          const split = SplitText.create(el, { type: "lines,words", mask: "lines" });
          gsap.from(split.words, {
            yPercent: 120,
            duration: 0.75,
            stagger: 0.045,
            ease: "power3.out",
            scrollTrigger: { trigger: el, start: "top 85%", once: true },
          });
        });
      });
    });
    return () => ctx.revert();
  }, []);

  return (
    <div ref={root}>
      {/* ——— hero: the thread ——— */}
      <section className="relative -mt-[64px] min-h-[100svh] overflow-hidden">
        <ThreadHero />
        <div className="pointer-events-none absolute inset-0 bg-gradient-to-b from-canvas/30 via-transparent to-canvas" />
        <div className="relative mx-auto flex min-h-[92svh] w-full max-w-7xl flex-col justify-center px-6 pb-28 pt-16">
          <p className="hero-line eyebrow">Software supply-chain intelligence · Société Générale × PSG</p>
          <h1 className="display hero-line mt-6 max-w-4xl text-6xl font-light leading-[1.02] md:text-8xl">
            Follow the{" "}
            <em className="font-normal not-italic" style={{ color: "var(--sev-critical)", fontStyle: "italic" }}>
              thread
            </em>
            .
          </h1>
          <p className="hero-line mt-8 max-w-2xl text-lg leading-relaxed text-muted md:text-xl">
            Somewhere in this portfolio, a critical CVE sits three dependencies deep — in no lockfile
            anyone wrote. Ariadne finds it, traces every path to it, and names the one fix that clears it.
          </p>
          <div className="hero-line mt-10 flex flex-wrap items-center gap-4">
            <Link
              href="/dashboard"
              className="rounded-lg border border-accent/60 bg-accent/10 px-6 py-3.5 text-[15px] font-medium text-text transition-colors hover:bg-accent/20"
            >
              Open the console →
            </Link>
            <Link
              href="/contagion"
              className="rounded-lg border border-hairline bg-panel/60 px-6 py-3.5 text-[15px] text-muted transition-colors hover:border-accent hover:text-text"
            >
              Detonate a CVE
            </Link>
          </div>
        </div>

        <div className="absolute inset-x-0 bottom-0 border-t border-hairline/60 bg-canvas/70 backdrop-blur-sm">
          <div className="mx-auto grid w-full max-w-7xl grid-cols-2 gap-6 px-6 py-6 md:grid-cols-4">
            {[
              [stat1, "%", "transitive resolution"],
              [stat2, "%", "vulnerability detection"],
              [stat3, "%", "false positives"],
              [null, "0", "API keys required"],
            ].map(([ref, suffix, label], i) => (
              <div key={i}>
                <div className="num text-3xl font-semibold md:text-4xl">
                  {ref ? (
                    <>
                      <span ref={ref as React.RefObject<HTMLSpanElement>}>0</span>
                      {suffix as string}
                    </>
                  ) : (
                    (suffix as string)
                  )}
                </div>
                <div className="mt-1 text-[13px] text-muted">{label as string}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* ——— the engine: detect / trace / fix ——— */}
      <section className="mx-auto w-full max-w-7xl px-6 py-28">
        <p className="reveal eyebrow">The engine</p>
        <h2 className="display split-h mt-4 max-w-3xl text-4xl font-light leading-tight md:text-5xl">
          Deterministic to the last decimal.
        </h2>
        <p className="reveal mt-5 max-w-2xl text-[17px] leading-relaxed text-muted">
          Every graded number comes from an auditable engine — graph traversal, version matching, a
          licence matrix. The AI layer explains and prioritises. It never scores.
        </p>

        <div className="mt-14 grid gap-5 lg:grid-cols-3">
          <article className="reveal pipeline-card panel p-7">
            <p className="num text-[13px] tracking-[0.2em] text-muted">01 — DETECT</p>
            <h3 className="mt-3 text-xl font-medium">Four signals, not one score</h3>
            <p className="mt-3 text-[15px] leading-relaxed text-muted">
              CVSS says how bad. EPSS says how likely. CISA KEV says it is being exploited{" "}
              <em>right now</em> — and VEX clears what can never be reached. Triage the way 2025
              practice actually works.
            </p>
            <div className="mt-6 flex flex-wrap gap-2">
              <span className="num rounded border border-hairline bg-raised px-2.5 py-1 text-[13px] text-muted">CVSS 10.0</span>
              <span className="num rounded border border-hairline bg-raised px-2.5 py-1 text-[13px] text-muted">EPSS 85.4%</span>
              <span
                className="num rounded px-2.5 py-1 text-[13px] font-bold"
                style={{ color: "var(--sev-critical)", background: "color-mix(in srgb, var(--sev-critical) 14%, transparent)" }}
              >
                KEV
              </span>
              <span className="num rounded border border-hairline bg-raised px-2.5 py-1 text-[13px] text-muted">VEX</span>
            </div>
          </article>

          <article className="reveal pipeline-card panel p-7">
            <p className="num text-[13px] tracking-[0.2em] text-muted">02 — TRACE</p>
            <h3 className="mt-3 text-xl font-medium">Every transitive path, proven</h3>
            <p className="mt-3 text-[15px] leading-relaxed text-muted">
              Log4Shell was never in anyone&apos;s lockfile — it arrived through something else.
              Ariadne resolves 100&nbsp;% of transitive chains, and a test fails the build if that
              ever drops.
            </p>
            <div className="num mt-6 space-y-1 text-[13px] leading-relaxed text-muted">
              <div>payments-api</div>
              <div className="pl-3">→ lib-npm-12 → lib-maven-32 → lib-pypi-1</div>
              <div className="pl-6">
                → <span style={{ color: "var(--sev-critical)" }}>log4j-core@2.14.1</span>{" "}
                <span className="text-muted/70">· depth 3</span>
              </div>
            </div>
          </article>

          <article className="reveal pipeline-card panel p-7">
            <p className="num text-[13px] tracking-[0.2em] text-muted">03 — FIX</p>
            <h3 className="mt-3 text-xl font-medium">Ranked by risk removed</h3>
            <p className="mt-3 text-[15px] leading-relaxed text-muted">
              Not a wall of tickets. The queue orders fixes by risk removed per action — so the top
              line is always the best use of the next hour.
            </p>
            <div className="mt-6 flex items-baseline gap-3">
              <span className="num text-4xl font-semibold" style={{ color: "var(--sev-critical)" }}>
                −300
              </span>
              <span className="text-[14px] text-muted">
                risk · one version bump
                <br />
                clears 3 findings across 3 apps
              </span>
            </div>
          </article>
        </div>
      </section>

      {/* ——— judged metrics ——— */}
      <section className="border-y border-hairline/60 bg-panel/40">
        <div className="mx-auto w-full max-w-7xl px-6 py-24">
          <p className="reveal eyebrow">Judged</p>
          <h2 className="display split-h mt-4 text-4xl font-light md:text-5xl">Six for six.</h2>
          <p className="reveal mt-4 max-w-2xl text-[17px] text-muted">
            Every graded metric passes on the labelled data — reproduced by a test suite and a
            self-evaluation gate that exits non-zero on any regression.
          </p>
          <div className="reveal panel mt-10 overflow-hidden">
            <table className="w-full text-[15px]">
              <thead>
                <tr className="border-b border-hairline text-left text-[12px] uppercase tracking-[0.18em] text-muted">
                  <th className="px-6 py-4 font-medium">Metric</th>
                  <th className="px-6 py-4 font-medium">Target</th>
                  <th className="px-6 py-4 font-medium">Result</th>
                  <th className="px-6 py-4 text-right font-medium">Status</th>
                </tr>
              </thead>
              <tbody>
                {METRICS.map((m) => (
                  <tr key={m.name} className="border-b border-hairline/50 last:border-0">
                    <td className="px-6 py-4">{m.name}</td>
                    <td className="num px-6 py-4 text-muted">{m.target}</td>
                    <td className="num px-6 py-4">{m.result}</td>
                    <td className="num px-6 py-4 text-right font-semibold" style={{ color: "var(--sev-none)" }}>
                      PASS
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="reveal num mt-4 text-[13px] text-muted/80">
            $ python scripts/self_evaluation.py · pytest backend/tests — 20 passed
          </p>
        </div>
      </section>

      {/* ——— capabilities ——— */}
      <section className="mx-auto w-full max-w-7xl px-6 py-24">
        <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-4">
          {CAPABILITIES.map((c) => (
            <Link
              key={c.href + c.title}
              href={c.href.startsWith("ask:") ? "/dashboard" : c.href}
              onClick={(e) => {
                if (c.href.startsWith("ask:")) {
                  e.preventDefault();
                  window.dispatchEvent(new CustomEvent("ariadne-ask", { detail: c.href.slice(4) }));
                }
              }}
              className="reveal spot group p-6"
            >
              <h3 className="text-lg font-medium group-hover:text-text">{c.title}</h3>
              <p className="mt-2.5 text-[14px] leading-relaxed text-muted">{c.copy}</p>
              <span className="num mt-4 inline-block text-[13px] text-accent opacity-0 transition-opacity group-hover:opacity-100">
                open →
              </span>
            </Link>
          ))}
        </div>
      </section>

      {/* ——— closing ——— */}
      <section className="border-t border-hairline/60">
        <div className="mx-auto flex w-full max-w-7xl flex-col items-start gap-8 px-6 py-24">
          <h2 className="display split-h max-w-3xl text-4xl font-light leading-tight md:text-6xl">
            See the whole board<span style={{ color: "var(--sev-critical)" }}>.</span>
          </h2>
          <Link
            href="/dashboard"
            className="reveal rounded-lg border border-accent/60 bg-accent/10 px-7 py-4 text-[16px] font-medium transition-colors hover:bg-accent/20"
          >
            Open the console →
          </Link>
          <p className="reveal num text-[13px] text-muted/70">
            Deterministic core · local AI layer · zero API keys · built in 24 hours for PS-02
          </p>
        </div>
      </section>
    </div>
  );
}
