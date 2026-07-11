"use client";
import { useEffect, useRef } from "react";
import { SEV_COLOR, type Severity } from "@/lib/api";
import { countUp, gsap, reduced } from "@/lib/motion";

function band(score: number): Severity {
  return score >= 85 ? "critical" : score >= 65 ? "high" : score >= 40 ? "medium" : score >= 15 ? "low" : "none";
}

/** The per-app score as an arc that fills to value and colours by band. Mono number centred. */
export function RiskGauge({ score, size = 168, label = "risk" }: { score: number; size?: number; label?: string }) {
  const arc = useRef<SVGCircleElement>(null);
  const num = useRef<HTMLSpanElement>(null);
  const color = SEV_COLOR[band(score)];
  const r = size / 2 - 12;
  const circ = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;

  useEffect(() => {
    const target = circ * (1 - pct * 0.75); // 3/4 arc
    if (reduced()) {
      gsap.set(arc.current, { strokeDashoffset: target });
    } else {
      gsap.fromTo(
        arc.current,
        { strokeDashoffset: circ },
        { strokeDashoffset: target, duration: 1.1, ease: "elastic.out(1, 0.7)" }
      );
    }
    countUp(num.current, score, 1.0, 0);
  }, [score, circ, pct]);

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-[225deg]" aria-hidden>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="var(--hairline)"
          strokeWidth={8}
          strokeDasharray={`${circ * 0.75} ${circ}`}
          strokeLinecap="round"
        />
        <circle
          ref={arc}
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={8}
          strokeDasharray={circ}
          strokeDashoffset={circ}
          strokeLinecap="round"
          style={{ filter: `drop-shadow(0 0 10px ${color}66)` }}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span ref={num} className="num text-4xl font-semibold" style={{ color }}>
          0
        </span>
        <span className="mt-0.5 text-[10px] uppercase tracking-[0.18em] text-muted">{label}</span>
      </div>
    </div>
  );
}

/** Depth rings: inner ring = direct deps, outer rings = transitive hops. "Buried 3 levels deep" at a glance. */
export function DepthRings({ byDepth, size = 168 }: { byDepth: Record<number, { count: number; worst: Severity }>; size?: number }) {
  const depths = Object.keys(byDepth).map(Number).sort((a, b) => a - b);
  const maxDepth = Math.max(3, ...depths);
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        {Array.from({ length: maxDepth + 1 }, (_, d) => {
          const r = 16 + (d * (size / 2 - 22)) / (maxDepth + 1);
          const info = byDepth[d];
          const color = info ? SEV_COLOR[info.worst] : "var(--hairline)";
          return (
            <g key={d}>
              <circle
                cx={size / 2}
                cy={size / 2}
                r={r}
                fill="none"
                stroke={color}
                strokeWidth={info ? 2.5 : 1}
                opacity={info ? 0.9 : 0.35}
                style={info ? { filter: `drop-shadow(0 0 6px ${color}55)` } : undefined}
              />
              {info && (
                <text
                  x={size / 2 + r}
                  y={size / 2 - 5}
                  fill={color}
                  fontSize={10}
                  textAnchor="middle"
                  className="num"
                >
                  {info.count}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <span className="absolute bottom-0 left-0 text-[10px] uppercase tracking-[0.18em] text-muted">
        depth rings
      </span>
    </div>
  );
}
