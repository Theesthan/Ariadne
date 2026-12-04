"use client";
import { useEffect, useRef, useState } from "react";
import { KevBadge, Pill, SeverityChip } from "@/components/Chip";
import { EvidenceTrace, ReachabilityChip } from "@/components/EvidenceTrace";
import { API_BASE, STATUS_LABEL, api, type Finding } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";
import { stateOf, type ReachabilityTrace } from "@/lib/reachability";

export function FindingList({ findings }: { findings: Finding[] }) {
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (reduced() || !root.current) return;
    const ctx = gsap.context(() => {
      gsap.from(".finding-card", { opacity: 0, y: 12, stagger: 0.04, duration: 0.3, ease: "power2.out" });
    }, root);
    return () => ctx.revert();
  }, [findings]);

  return (
    <div ref={root} className="flex flex-col gap-2">
      {findings.map((f) => (
        <FindingCard key={f.dep_id} f={f} />
      ))}
    </div>
  );
}

const BASE = API_BASE;

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  const [narrative, setNarrative] = useState(f.narrative);
  const [trace, setTrace] = useState<ReachabilityTrace | null>(null);
  const [tracing, setTracing] = useState(false);
  const [asked, setAsked] = useState(false);
  const path = f.paths[0];

  // Narratives and traces are fetched on demand: resolving 275 call graphs up front would stall
  // the board, and with a model running each narrative is a model call.
  const toggle = () => {
    setOpen((v) => !v);
    if (!narrative) {
      fetch(`${BASE}/api/findings/${f.dep_id}/narrative`)
        .then((r) => r.json())
        .then(setNarrative)
        .catch(() => undefined);
    }
    if (!asked) {
      setAsked(true);
      setTracing(true);
      api
        .reachability(f.app_id, f.cve_id)
        .then(setTrace)
        .catch(() => setTrace(null))
        .finally(() => setTracing(false));
    }
  };

  return (
    <article className={`finding-card spot p-4 ${f.severity === "critical" ? "spot-critical" : ""}`}>
      <header className="flex flex-wrap items-center gap-2">
        <SeverityChip severity={f.severity} small />
        {f.kev && <KevBadge />}
        <span className="num scramble text-[15px] font-medium">
          {f.library_name}@{f.version}
        </span>
        <span className="text-[12.5px] text-muted">{STATUS_LABEL[f.status]}</span>
        {f.cve_id && <Pill title={f.cwe ?? undefined}>{f.cve_id}</Pill>}
        {f.cvss != null && <Pill title="CVSS 4.0 base">CVSS {f.cvss.toFixed(1)}</Pill>}
        {f.epss != null && f.epss > 0 && (
          <Pill title="EPSS: 30-day exploit probability (act at >= 0.088)">
            EPSS {(f.epss * 100).toFixed(1)}%
          </Pill>
        )}
        {f.cve_id && <ReachabilityChip state={stateOf(trace)} small />}
        {f.status === "license_conflict" && <Pill>{f.license}</Pill>}
        {f.staleness_days != null && f.status === "unmaintained" && (
          <Pill>{(f.staleness_days / 365).toFixed(1)}y stale</Pill>
        )}
        <span className="num ml-auto text-[14px] text-muted">
          risk <span className="text-text">{f.risk_score.toFixed(0)}</span>
        </span>
      </header>

      {path && path.labels.length > 1 && (
        <div className="num mt-2.5 flex flex-wrap items-center gap-1 text-[12.5px] text-muted">
          <span className="uppercase tracking-wider">path</span>
          <span className="text-text">{f.app_id}</span>
          {path.labels.map((l, i) => (
            <span key={i} className="flex items-center gap-1">
              <span className="text-hairline">→</span>
              <span className={i === path.labels.length - 1 ? "text-text" : ""}>{l}</span>
            </span>
          ))}
          <span className="ml-1 rounded bg-raised px-1.5">depth {f.depth}</span>
        </div>
      )}

      <button
        onClick={toggle}
        className="num mt-2.5 rounded text-[12px] uppercase tracking-wider text-muted hover:text-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
        aria-expanded={open}
      >
        {open ? "hide evidence" : "evidence"}
      </button>

      {open && (
        <div className="mt-2.5 border-t border-hairline pt-3 text-[14.5px] leading-relaxed text-muted">
          {narrative ? (
            <div className="space-y-1.5">
              <p>
                <span className="text-text">Attack chain. </span>
                {narrative.attack_chain}
              </p>
              <p>
                <span className="text-text">Why it matters. </span>
                {narrative.why_it_matters}
              </p>
              <p>
                <span className="text-text">Fix. </span>
                {narrative.fix}
              </p>
              <p className="text-[11px] text-muted/70">
                source: {narrative.source} · confidence {(narrative.confidence * 100).toFixed(0)}%
              </p>
            </div>
          ) : (
            <p>{f.explanation}</p>
          )}
          {f.fixed_version && (
            <p className="num mt-2 text-[12px]">
              fix → upgrade to <span className="text-clean">{f.fixed_version}</span>
            </p>
          )}
          {!f.patch_available && f.cve_id && (
            <p className="num mt-2 text-[12px] text-high">no patch available: isolate or replace</p>
          )}

          {f.cve_id && (
            <div className="mt-3">
              <EvidenceTrace trace={trace} loading={tracing} depth={f.depth} purl={f.purl} />
            </div>
          )}
        </div>
      )}
    </article>
  );
}
