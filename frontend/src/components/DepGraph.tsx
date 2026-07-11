"use client";
import { useEffect, useMemo, useRef } from "react";
import { SEV_COLOR, type AppGraph } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";

const W = 860;
const ROW = 34;

/** App-detail tree: only the paths that reach a risky node. A 50-node dump teaches nothing. */
export function DepGraph({ graph }: { graph: AppGraph }) {
  const root = useRef<SVGSVGElement>(null);

  const { nodes, edges, height } = useMemo(() => {
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));
    const parent = new Map<string, string>();
    for (const e of graph.edges) parent.set(e.target, e.source);

    // Keep risky nodes plus every ancestor on their path back to the app root.
    const keep = new Set<string>([graph.app_id]);
    for (const n of graph.nodes) {
      if (n.kind === "dep" && n.status !== "clean" && n.status !== "app") {
        let cur: string | undefined = n.id;
        while (cur && !keep.has(cur)) {
          keep.add(cur);
          cur = parent.get(cur);
        }
      }
    }

    const kept = graph.nodes.filter((n) => keep.has(n.id));
    const cols = new Map<number, number>(); // depth -> next slot
    const placed = kept.map((n) => {
      const depth = n.kind === "app" ? -1 : n.depth;
      const slot = cols.get(depth) ?? 0;
      cols.set(depth, slot + 1);
      return { ...n, col: depth + 1, row: slot };
    });
    const maxRow = Math.max(...placed.map((p) => p.row), 0);
    const maxCol = Math.max(...placed.map((p) => p.col), 1);
    const pos = new Map(
      placed.map((p) => [
        p.id,
        { x: 70 + (p.col * (W - 160)) / Math.max(1, maxCol), y: 40 + p.row * ROW },
      ])
    );
    return {
      nodes: placed.map((p) => ({ ...p, ...pos.get(p.id)! })),
      edges: graph.edges
        .filter((e) => keep.has(e.source) && keep.has(e.target))
        .map((e) => ({ ...e, a: pos.get(e.source)!, b: pos.get(e.target)! })),
      height: 80 + maxRow * ROW,
      byId,
    };
  }, [graph]);

  useEffect(() => {
    if (reduced() || !root.current) return;
    const ctx = gsap.context(() => {
      gsap.set(".edge", { drawSVG: "0%" });
      gsap
        .timeline()
        .from(".gnode", { scale: 0, transformOrigin: "center", stagger: 0.03, duration: 0.35, ease: "back.out(1.7)" })
        .to(".edge", { drawSVG: "100%", stagger: 0.02, duration: 0.45 }, "<0.15");
    }, root);
    return () => ctx.revert();
  }, [graph]);

  return (
    <div className="panel overflow-x-auto p-2">
      <svg ref={root} width={W} height={height} className="min-w-full">
        {edges.map((e, i) => (
          <path
            key={i}
            className="edge"
            d={`M ${e.a.x} ${e.a.y} C ${(e.a.x + e.b.x) / 2} ${e.a.y}, ${(e.a.x + e.b.x) / 2} ${e.b.y}, ${e.b.x} ${e.b.y}`}
            fill="none"
            stroke="var(--hairline)"
            strokeWidth={1.2}
          />
        ))}
        {nodes.map((n) => {
          const color = n.kind === "app" ? "var(--text)" : SEV_COLOR[n.severity];
          const risky = n.status !== "clean" && n.kind === "dep";
          return (
            <g key={n.id} className="gnode">
              <circle
                cx={n.x}
                cy={n.y}
                r={n.kind === "app" ? 8 : risky ? 6 : 3.5}
                fill={risky || n.kind === "app" ? color : "var(--hairline)"}
                stroke={n.kev ? "var(--sev-critical)" : "none"}
                strokeWidth={n.kev ? 2.5 : 0}
                style={risky ? { filter: `drop-shadow(0 0 6px ${color}88)` } : undefined}
              />
              <text
                x={n.x + 11}
                y={n.y + 3.5}
                fontSize={10.5}
                fill={risky ? "var(--text)" : "var(--muted)"}
                className="num"
              >
                {n.kind === "app" ? n.name : `${n.name}@${n.version}`}
                {n.kev ? " ⚡" : ""}
              </text>
            </g>
          );
        })}
      </svg>
      <p className="px-2 pb-1 text-[11px] text-muted">
        Only chains that reach a finding are drawn. Columns are dependency depth; ⚡ = CISA KEV.
      </p>
    </div>
  );
}
