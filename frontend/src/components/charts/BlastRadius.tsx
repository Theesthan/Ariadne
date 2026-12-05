"use client";

/**
 * The blast radius of one component, drawn from the real dependency paths.
 *
 * Every finding carries the chain the engine actually resolved (`paths[].labels`), so this is a
 * layered graph of those chains rather than a force simulation: applications on the left, each hop
 * in its own column, the vulnerable component on the right. Chains that pass through the same
 * package share a node, which is what makes the convergence visible.
 *
 * A layout computed from depth is also deterministic, so the picture is the same on every render
 * and in every screenshot, which a physics simulation cannot promise.
 */
import { useId, useMemo, useState } from "react";
import type { Contagion } from "@/lib/api";

type LayoutNode = {
  id: string;
  label: string;
  layer: number;
  row: number;
  kind: "app" | "hop" | "target";
  apps: Set<string>;
};

const COL = 150;
const ROW = 58;
const PAD = 26;

export function BlastRadius({ data, appNames }: { data: Contagion; appNames: Map<string, string> }) {
  const titleId = useId();
  const [hoverApp, setHoverApp] = useState<string | null>(null);

  const { nodes, edges, width, height } = useMemo(() => {
    const nodes = new Map<string, LayoutNode>();
    const edges: { from: string; to: string; app: string }[] = [];

    for (const f of data.findings) {
      const path = f.paths?.[0];
      const labels = path?.labels ?? [`${f.library_name}@${f.version}`];
      const appId = f.app_id;

      const chain = [`app:${appId}`, ...labels.map((l) => `pkg:${l}`)];
      chain.forEach((id, i) => {
        const existing = nodes.get(id);
        if (existing) {
          existing.apps.add(appId);
          existing.layer = Math.max(existing.layer, i);
        } else {
          nodes.set(id, {
            id,
            label: i === 0 ? (appNames.get(appId) ?? appId) : labels[i - 1],
            layer: i,
            row: 0,
            kind: i === 0 ? "app" : i === chain.length - 1 ? "target" : "hop",
            apps: new Set([appId]),
          });
        }
        if (i > 0) edges.push({ from: chain[i - 1], to: id, app: appId });
      });
    }

    // Lay each layer out vertically, keeping a stable order so the picture does not jump.
    const layers = new Map<number, LayoutNode[]>();
    for (const n of nodes.values()) {
      const list = layers.get(n.layer) ?? [];
      list.push(n);
      layers.set(n.layer, list);
    }
    let maxRows = 0;
    for (const [, list] of [...layers.entries()].sort((a, b) => a[0] - b[0])) {
      list.sort((a, b) => a.label.localeCompare(b.label));
      list.forEach((n, i) => (n.row = i));
      maxRows = Math.max(maxRows, list.length);
    }

    const depth = Math.max(...[...nodes.values()].map((n) => n.layer)) + 1;
    return {
      nodes,
      edges,
      width: PAD * 2 + (depth - 1) * COL + 180,
      height: Math.max(220, PAD * 2 + Math.max(1, maxRows) * ROW),
    };
  }, [data, appNames]);

  const pos = (n: LayoutNode) => {
    const layerNodes = [...nodes.values()].filter((x) => x.layer === n.layer);
    const offset = (height - PAD * 2 - layerNodes.length * ROW) / 2;
    return { x: PAD + n.layer * COL, y: PAD + offset + n.row * ROW + ROW / 2 };
  };

  return (
    <div className="px-5 pb-5">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        preserveAspectRatio="xMinYMid meet"
        role="img"
        aria-labelledby={titleId}
      >
        <title id={titleId}>
          {`${data.target} reached from ${data.apps.length} applications through up to ${
            Math.max(...[...nodes.values()].map((n) => n.layer))
          } hops`}
        </title>

        <g fill="none" strokeWidth="1.5" strokeLinecap="round">
          {edges.map((e, i) => {
            const a = nodes.get(e.from);
            const b = nodes.get(e.to);
            if (!a || !b) return null;
            const p1 = pos(a);
            const p2 = pos(b);
            const mid = (p1.x + p2.x) / 2;
            const lit = hoverApp === null || hoverApp === e.app;
            return (
              <path
                key={`${e.from}-${e.to}-${e.app}-${i}`}
                d={`M ${p1.x + 6} ${p1.y} C ${mid} ${p1.y}, ${mid} ${p2.y}, ${p2.x - 6} ${p2.y}`}
                stroke="var(--sev-4)"
                strokeOpacity={lit ? (hoverApp ? 0.9 : 0.3) : 0.05}
              />
            );
          })}
        </g>

        <g>
          {[...nodes.values()].map((n) => {
            const p = pos(n);
            const lit = hoverApp === null || n.apps.has(hoverApp);
            const isTarget = n.kind === "target";
            return (
              <g
                key={n.id}
                opacity={lit ? 1 : 0.22}
                onMouseEnter={() => n.kind === "app" && setHoverApp([...n.apps][0])}
                onMouseLeave={() => setHoverApp(null)}
                style={{ cursor: n.kind === "app" ? "pointer" : "default" }}
              >
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isTarget ? 7 : n.kind === "app" ? 5 : 3.5}
                  fill={isTarget ? "var(--sev-4)" : n.kind === "app" ? "var(--paper)" : "var(--rule-strong)"}
                />
                <text
                  x={p.x + (isTarget ? 13 : 11)}
                  y={p.y + 4}
                  className={n.kind === "app" ? "" : "ident"}
                  fontSize={n.kind === "app" ? "12.5" : "11.5"}
                  fill={isTarget ? "var(--sev-4)" : n.kind === "app" ? "var(--paper)" : "var(--paper-3)"}
                  stroke="var(--slab)"
                  strokeWidth="3.5"
                  paintOrder="stroke"
                  strokeLinejoin="round"
                >
                  {n.label}
                </text>
              </g>
            );
          })}
        </g>
      </svg>
      <p className="mt-3 max-w-[70ch] text-[12.5px] text-paper-3">
        Every line is a resolved dependency edge, not an illustration. Point at an application to
        follow only its chain.
      </p>
    </div>
  );
}
