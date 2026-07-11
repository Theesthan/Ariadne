"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { KevBadge } from "@/components/Chip";
import { api, type Contagion as ContagionData, type ContagionTarget } from "@/lib/api";
import { countUp, gsap, reduced } from "@/lib/motion";

const W = 900;
const H = 460;
const EPI = { x: 150, y: H / 2 };
const CRIT = "#ff3b57";

/** The hero: detonate a CVE/library and watch risk propagate along transitive edges to every exposed app. */
export function Contagion({ targets }: { targets: ContagionTarget[] }) {
  const [selected, setSelected] = useState<string>(targets[0]?.target ?? "");
  const [data, setData] = useState<ContagionData | null>(null);
  const [fired, setFired] = useState(false);
  const svg = useRef<SVGSVGElement>(null);
  const counter = useRef<HTMLSpanElement>(null);
  const riskRef = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    if (!selected) return;
    setFired(false);
    setData(null);
    api.contagion(selected).then(setData).catch(() => setData(null));
  }, [selected]);

  const layout = useMemo(() => {
    if (!data) return null;
    const apps = data.apps;
    const step = H / (apps.length + 1);
    const appPos = new Map(apps.map((a, i) => [a, { x: W - 170, y: step * (i + 1) }]));
    const paths = data.findings.map((f, i) => {
      const p = appPos.get(f.app_id)!;
      const hops = f.paths[0]?.labels ?? [];
      const mid = { x: (EPI.x + p.x) / 2, y: (EPI.y + p.y) / 2 + (i % 2 ? -40 : 40) };
      return {
        id: `p${i}`,
        d: `M ${EPI.x} ${EPI.y} Q ${mid.x} ${mid.y} ${p.x} ${p.y}`,
        app: f.app_id,
        hops: hops.length,
        cve: f.cve_id,
        depth: f.depth,
      };
    });
    return { appPos: [...appPos.entries()], paths };
  }, [data]);

  const detonate = () => {
    if (!data || !layout || !svg.current) return;
    setFired(true);
    const ctx = gsap.context(() => {
      if (reduced()) {
        gsap.set([".path-edge", ".app-node", "#epicenter"], { stroke: CRIT, fill: CRIT, opacity: 1 });
        if (counter.current) counter.current.textContent = String(data.apps.length);
        if (riskRef.current) riskRef.current.textContent = data.total_risk.toFixed(0);
        return;
      }
      const tl = gsap.timeline({ defaults: { ease: "power2.out" } });
      // The fill stays crimson; only the scale pulses. (Yoyo-ing the fill snapped it back to grey.)
      tl.to("#epicenter", { fill: CRIT, duration: 0.2 })
        .to("#epicenter", { scale: 1.5, transformOrigin: "center", yoyo: true, repeat: 1, duration: 0.25 }, "<")
        .fromTo("#shock", { attr: { r: 0 }, opacity: 0.55 }, { attr: { r: 150 }, opacity: 0, duration: 0.9 }, "<")
        .to(".path-edge", { stroke: CRIT, drawSVG: "100%", opacity: 1, stagger: 0.1, duration: 0.45 }, "<0.1")
        .to(
          ".spark",
          {
            motionPath: { path: (i: number) => `#p${i}`, align: `#p0` as unknown as string },
            opacity: 1,
            duration: 0.55,
            stagger: 0.09,
          },
          "<"
        )
        .to(".spark", { opacity: 0, duration: 0.2 }, ">-0.1")
        .to(".app-node", { fill: CRIT, scale: 1.3, transformOrigin: "center", stagger: 0.12, duration: 0.3 }, "-=0.3")
        .add(() => {
          countUp(counter.current, data.apps.length, 0.6);
          countUp(riskRef.current, data.total_risk, 0.8);
        }, "<");
    }, svg);
    return () => ctx.revert();
  };

  const t = targets.find((x) => x.target === selected);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {targets.map((x) => (
          <button
            key={x.target}
            onClick={() => setSelected(x.target)}
            className={`num rounded-md border px-2.5 py-1.5 text-[12px] transition-colors ${
              x.target === selected
                ? "border-accent bg-raised text-text"
                : "border-hairline text-muted hover:text-text"
            }`}
          >
            {x.target}
            <span className="ml-2 text-[10px] text-muted">{x.apps.length} apps</span>
            {x.kev && <span className="ml-1.5 text-[10px] font-bold" style={{ color: CRIT }}>KEV</span>}
          </button>
        ))}
      </div>

      <div className="panel relative overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 border-b border-hairline px-4 py-3">
          <span className="num text-sm font-medium">{selected}</span>
          {t?.kev && <KevBadge />}
          <span className="text-[11px] text-muted">
            {data ? `${data.cves.length} CVE${data.cves.length > 1 ? "s" : ""} · ${data.findings.length} instance(s)` : "…"}
          </span>
          <button
            onClick={detonate}
            disabled={!data || fired}
            className="ml-auto rounded-md border px-3 py-1.5 text-[12px] uppercase tracking-[0.16em] transition-colors disabled:opacity-40"
            style={{ borderColor: `${CRIT}66`, color: CRIT, background: `${CRIT}12` }}
          >
            {fired ? "detonated" : "detonate"}
          </button>
        </div>

        <svg ref={svg} viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={`Blast radius of ${selected}`}>
          <circle id="shock" cx={EPI.x} cy={EPI.y} r={0} fill="none" stroke={CRIT} strokeWidth={2} opacity={0} />
          {layout?.paths.map((p) => (
            <path
              key={p.id}
              id={p.id}
              className="path-edge"
              d={p.d}
              fill="none"
              stroke="var(--hairline)"
              strokeWidth={1.6}
              opacity={0.7}
            />
          ))}
          {layout?.paths.map((p, i) => (
            <circle key={`s${i}`} className="spark" r={3.5} fill={CRIT} opacity={0} cx={EPI.x} cy={EPI.y} />
          ))}

          <g>
            <circle id="epicenter" cx={EPI.x} cy={EPI.y} r={12} fill="var(--muted)" />
            <text x={EPI.x} y={EPI.y + 30} textAnchor="middle" fontSize={11} fill="var(--text)" className="num">
              {selected}
            </text>
            <text x={EPI.x} y={EPI.y + 45} textAnchor="middle" fontSize={10} fill="var(--muted)" className="num">
              epicentre
            </text>
          </g>

          {layout?.appPos.map(([appId, p]) => (
            <g key={appId}>
              <rect
                className="app-node"
                x={p.x - 9}
                y={p.y - 9}
                width={18}
                height={18}
                rx={3}
                fill="var(--muted)"
              />
              <text x={p.x + 18} y={p.y + 4} fontSize={11} fill="var(--text)" className="num">
                {appId}
              </text>
            </g>
          ))}
        </svg>

        <div className="flex flex-wrap items-center gap-6 border-t border-hairline px-4 py-3 text-[12px] text-muted">
          <span>
            <span ref={counter} className="num text-xl font-semibold" style={{ color: CRIT }}>
              0
            </span>{" "}
            applications exposed
          </span>
          <span>
            <span ref={riskRef} className="num text-xl font-semibold" style={{ color: CRIT }}>
              0
            </span>{" "}
            risk propagated
          </span>
          {data && (
            <span className="num">
              deepest path: {Math.max(...data.findings.map((f) => f.depth))} hops
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
