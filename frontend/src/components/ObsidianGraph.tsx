"use client";
/** Obsidian-style dependency graph: a live force simulation you can grab.
 *  Drag nodes, wheel to zoom, drag the void to pan. Click any node and every path connected to
 *  it — ancestors up to the app, descendants below it — lights up crimson while the rest recedes.
 *  Canvas 2D + d3-force: 51 nodes never needs WebGL, and the physics is the point. */
import { useEffect, useRef, useState } from "react";
import {
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  type Simulation,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from "d3-force";
import type { AppGraph, Severity } from "@/lib/api";

type Node = SimulationNodeDatum & {
  id: string;
  kind: "app" | "dep";
  name: string;
  version?: string;
  severity: Severity;
  status: string;
  kev: boolean;
  risk_score: number | null;
  risky: boolean;
  r: number;
  color: string;
};
type Link = SimulationLinkDatum<Node> & { source: Node; target: Node };

const CRIMSON = "#ff3b57";
const CLEAN = "#3d4a5f";
const TEXT = "#e6edf6";
const MUTED = "#8593a8";
// Canvas cannot resolve CSS custom properties — SEV_COLOR's var(--sev-*) strings paint black.
const SEV_HEX: Record<Severity, string> = {
  critical: "#ff3b57",
  high: "#ff7a3d",
  medium: "#f5b301",
  low: "#38bdf8",
  none: "#2dd4a7",
};

export function ObsidianGraph({ graph }: { graph: AppGraph }) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [hovered, setHovered] = useState<Node | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const tooltip = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = host.current;
    const cv = canvas.current;
    if (!el || !cv) return;
    const ctx = cv.getContext("2d")!;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    // --- build sim data ------------------------------------------------------------------
    const nodes: Node[] = graph.nodes.map((n) => {
      const risky = n.kind === "dep" && n.status !== "clean" && n.status !== "app";
      return {
        ...n,
        risky,
        r: n.kind === "app" ? 13 : risky ? 7 : 4,
        color: n.kind === "app" ? TEXT : risky ? SEV_HEX[n.severity] : CLEAN,
      };
    });
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const links: Link[] = graph.edges
      .filter((e) => byId.has(e.source) && byId.has(e.target))
      .map((e) => ({ source: byId.get(e.source)!, target: byId.get(e.target)! }));

    const children = new Map<string, string[]>();
    const parents = new Map<string, string[]>();
    for (const l of links) {
      children.set(l.source.id, [...(children.get(l.source.id) ?? []), l.target.id]);
      parents.set(l.target.id, [...(parents.get(l.target.id) ?? []), l.source.id]);
    }
    const bfs = (start: string, adj: Map<string, string[]>) => {
      const out = new Set<string>([start]);
      const queue = [start];
      while (queue.length) {
        for (const next of adj.get(queue.shift()!) ?? []) {
          if (!out.has(next)) {
            out.add(next);
            queue.push(next);
          }
        }
      }
      return out;
    };

    let highlight: { nodes: Set<string>; up: Set<string>; down: Set<string> } | null = null;
    const select = (id: string | null) => {
      setSelected(id);
      if (!id) {
        highlight = null;
      } else {
        const down = bfs(id, children);
        const up = bfs(id, parents);
        highlight = { nodes: new Set([...down, ...up]), up, down };
      }
      draw();
    };

    // --- physics -------------------------------------------------------------------------
    const sim: Simulation<Node, Link> = forceSimulation(nodes)
      .force(
        "link",
        forceLink<Node, Link>(links)
          .id((d) => d.id)
          .distance((l) => 34 + 10 * ((l.target as Node).r === 4 ? 0 : 1))
          .strength(0.5)
      )
      .force("charge", forceManyBody().strength(-140))
      .force("center", forceCenter(0, 0).strength(0.6))
      .force("collide", forceCollide<Node>().radius((d) => d.r + 7));

    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (still) {
      sim.stop();
      for (let i = 0; i < 300; i++) sim.tick();
    }

    // --- viewport ------------------------------------------------------------------------
    const view = { x: 0, y: 0, k: 1 };
    const fit = () => {
      view.x = el.clientWidth / 2;
      view.y = el.clientHeight / 2;
    };
    const resize = () => {
      cv.width = el.clientWidth * dpr;
      cv.height = el.clientHeight * dpr;
      cv.style.width = `${el.clientWidth}px`;
      cv.style.height = `${el.clientHeight}px`;
      fit();
      draw();
    };

    const toWorld = (px: number, py: number) => ({
      x: (px - view.x) / view.k,
      y: (py - view.y) / view.k,
    });

    // --- render --------------------------------------------------------------------------
    let hover: Node | null = null;
    function draw() {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cv!.width, cv!.height);
      ctx.setTransform(dpr * view.k, 0, 0, dpr * view.k, dpr * view.x, dpr * view.y);

      // edges
      ctx.lineWidth = 1 / view.k;
      for (const l of links) {
        const lit =
          highlight &&
          ((highlight.down.has(l.source.id) && highlight.down.has(l.target.id)) ||
            (highlight.up.has(l.source.id) && highlight.up.has(l.target.id)));
        ctx.strokeStyle = lit ? CRIMSON : "#232f40";
        ctx.globalAlpha = highlight ? (lit ? 0.95 : 0.07) : 0.5;
        ctx.lineWidth = (lit ? 1.8 : 1) / view.k;
        ctx.beginPath();
        ctx.moveTo(l.source.x!, l.source.y!);
        ctx.lineTo(l.target.x!, l.target.y!);
        ctx.stroke();
      }

      // nodes
      for (const n of nodes) {
        const inSet = !highlight || highlight.nodes.has(n.id);
        ctx.globalAlpha = inSet ? 1 : 0.14;
        ctx.beginPath();
        ctx.arc(n.x!, n.y!, n.r, 0, Math.PI * 2);
        ctx.fillStyle = highlight && inSet && !n.risky && n.kind !== "app" ? MUTED : n.color;
        ctx.fill();
        if (n.kev) {
          ctx.strokeStyle = CRIMSON;
          ctx.lineWidth = 2 / view.k;
          ctx.beginPath();
          ctx.arc(n.x!, n.y!, n.r + 3.5, 0, Math.PI * 2);
          ctx.stroke();
        }
        if (n.id === selectedRef.current || n === hover) {
          ctx.strokeStyle = n.risky || n.id === selectedRef.current ? CRIMSON : "#5b8def";
          ctx.lineWidth = 1.6 / view.k;
          ctx.beginPath();
          ctx.arc(n.x!, n.y!, n.r + 5.5, 0, Math.PI * 2);
          ctx.stroke();
        }
      }

      // labels: app + risky always; clean when zoomed or highlighted
      ctx.font = `${11.5 / view.k}px ui-monospace, monospace`;
      ctx.textBaseline = "middle";
      for (const n of nodes) {
        const inSet = !highlight || highlight.nodes.has(n.id);
        const show = n.kind === "app" || n.risky ? inSet : view.k > 1.5 || (!!highlight && inSet);
        if (!show) continue;
        ctx.globalAlpha = inSet ? (n.risky || n.kind === "app" ? 0.95 : 0.7) : 0.1;
        ctx.fillStyle = n.kind === "app" ? TEXT : n.risky ? TEXT : MUTED;
        const label = n.kind === "app" ? n.name : `${n.name}@${n.version}`;
        ctx.fillText(label, n.x! + n.r + 6 / view.k, n.y!);
      }
      ctx.globalAlpha = 1;
    }

    const selectedRef = { current: null as string | null };
    const origSelect = select;
    const doSelect = (id: string | null) => {
      selectedRef.current = id;
      origSelect(id);
    };

    sim.on("tick", draw);
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    // --- interaction ---------------------------------------------------------------------
    const pick = (px: number, py: number): Node | null => {
      const w = toWorld(px, py);
      let best: Node | null = null;
      let bestD = Infinity;
      for (const n of nodes) {
        const d = Math.hypot(n.x! - w.x, n.y! - w.y);
        if (d < Math.max(n.r + 6, 12) && d < bestD) {
          best = n;
          bestD = d;
        }
      }
      return best;
    };

    let dragging: Node | null = null;
    let panning = false;
    let moved = 0;
    let last = { x: 0, y: 0 };

    const pos = (e: PointerEvent) => {
      const rect = cv.getBoundingClientRect();
      return { x: e.clientX - rect.left, y: e.clientY - rect.top };
    };

    const down = (e: PointerEvent) => {
      const p = pos(e);
      const hit = pick(p.x, p.y);
      moved = 0;
      last = p;
      cv.setPointerCapture(e.pointerId);
      if (hit) {
        dragging = hit;
        hit.fx = hit.x;
        hit.fy = hit.y;
        if (!still) sim.alphaTarget(0.25).restart();
      } else {
        panning = true;
      }
    };
    const move = (e: PointerEvent) => {
      const p = pos(e);
      moved += Math.hypot(p.x - last.x, p.y - last.y);
      if (dragging) {
        const w = toWorld(p.x, p.y);
        dragging.fx = w.x;
        dragging.fy = w.y;
        if (still) {
          dragging.x = w.x;
          dragging.y = w.y;
          for (let i = 0; i < 3; i++) sim.tick();
          draw();
        }
      } else if (panning) {
        view.x += p.x - last.x;
        view.y += p.y - last.y;
        draw();
      } else {
        const hit = pick(p.x, p.y);
        if (hit !== hover) {
          hover = hit;
          setHovered(hit);
          cv.style.cursor = hit ? "pointer" : "grab";
          draw();
        }
        if (tooltip.current) {
          tooltip.current.style.transform = `translate(${p.x + 14}px, ${p.y + 10}px)`;
        }
      }
      last = p;
    };
    const up = (e: PointerEvent) => {
      const p = pos(e);
      if (moved < 5) {
        const hit = pick(p.x, p.y);
        doSelect(hit && hit.id !== selectedRef.current ? hit.id : null);
      }
      if (dragging) {
        dragging.fx = null;
        dragging.fy = null;
        if (!still) sim.alphaTarget(0);
      }
      dragging = null;
      panning = false;
      cv.releasePointerCapture(e.pointerId);
    };
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      const p = pos(e as unknown as PointerEvent);
      const k = Math.min(3, Math.max(0.35, view.k * Math.exp(-e.deltaY * 0.0012)));
      const w = toWorld(p.x, p.y);
      view.x = p.x - w.x * k;
      view.y = p.y - w.y * k;
      view.k = k;
      draw();
    };

    cv.addEventListener("pointerdown", down);
    cv.addEventListener("pointermove", move);
    cv.addEventListener("pointerup", up);
    cv.addEventListener("wheel", wheel, { passive: false });
    cv.style.cursor = "grab";

    return () => {
      sim.stop();
      ro.disconnect();
      cv.removeEventListener("pointerdown", down);
      cv.removeEventListener("pointermove", move);
      cv.removeEventListener("pointerup", up);
      cv.removeEventListener("wheel", wheel);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  return (
    <div className="panel overflow-hidden">
      <div
        ref={host}
        className="relative h-[560px] w-full touch-none select-none"
        role="img"
        aria-label={`Interactive dependency graph: ${graph.nodes.length} components. The findings list below carries the same information.`}
      >
        <canvas ref={canvas} className="absolute inset-0" />
        {hovered && (
          <div
            ref={tooltip}
            className="pointer-events-none absolute left-0 top-0 z-10 rounded-md border border-hairline bg-raised/95 px-3 py-2 backdrop-blur-sm"
          >
            <div className="num text-[13px] text-text">
              {hovered.kind === "app" ? hovered.name : `${hovered.name}@${hovered.version}`}
            </div>
            <div className="num mt-0.5 text-[11.5px] text-muted">
              {hovered.kind === "app" ? "application root" : hovered.status.replace("_", " ")}
              {hovered.risky && hovered.risk_score != null && ` · risk ${hovered.risk_score.toFixed(0)}`}
              {hovered.kev && " · KEV"}
            </div>
          </div>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-hairline px-4 py-3 text-[12.5px] text-muted">
        {(
          [
            ["critical", "critical"],
            ["high", "high"],
            ["medium", "medium"],
            ["low", "low"],
          ] as const
        ).map(([sev, label]) => (
          <span key={sev} className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full" style={{ background: SEV_HEX[sev] }} />
            {label}
          </span>
        ))}
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full" style={{ background: "#3d4a5f" }} />
          clean
        </span>
        <span className="num ml-auto text-[12px] text-muted/80">
          drag nodes · click a node to trace its connections · scroll to zoom · drag the void to pan
        </span>
      </div>
    </div>
  );
}
