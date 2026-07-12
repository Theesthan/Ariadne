"use client";
/** Portfolio-wide contagion: every application and every vulnerable component on one board.
 *  Pick a component (left rail or click its node) and detonate — a crimson wave travels the real
 *  exposure edges out to every app that carries it, at any depth, across the whole estate. */
import { useEffect, useRef, useState } from "react";
import {
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from "d3-force";
import { api, type Contagion as ContagionDetail, type ContagionTarget } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";

const CRIMSON = "#ff3b57";
const TEXT = "#e6edf6";
const MUTED = "#8593a8";
const DIM = "#3d4a5f";
const EDGE = "#232f40";

type Node = SimulationNodeDatum & {
  id: string;
  kind: "app" | "lib";
  label: string;
  kev: boolean;
  risk: number;
  apps: number;
  r: number;
  heat: number; // 0..1 — how lit this node currently is
};
type Link = SimulationLinkDatum<Node> & { source: Node; target: Node; progress: number; lit: boolean };

export function PortfolioContagion({ targets, initialTarget }: { targets: ContagionTarget[]; initialTarget?: string }) {
  const host = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const first = initialTarget && targets.some((t) => t.target === initialTarget) ? initialTarget : targets[0]?.target ?? "";
  const [selected, setSelected] = useState<string>(first);
  const [railQuery, setRailQuery] = useState("");
  const [detail, setDetail] = useState<ContagionDetail | null>(null);
  const [stats, setStats] = useState({ apps: 0, risk: 0, depth: 0 });
  const fire = useRef<(target: string) => void>(() => {});

  useEffect(() => {
    if (!selected) return;
    api.contagion(selected).then(setDetail).catch(() => setDetail(null));
  }, [selected]);

  useEffect(() => {
    const el = host.current;
    const cv = canvas.current;
    if (!el || !cv || targets.length === 0) return;
    const ctx = cv.getContext("2d")!;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const still = reduced();

    // --- graph: apps + vulnerable components -------------------------------------------
    const appIds = [...new Set(targets.flatMap((t) => t.apps))].sort();
    const nodes: Node[] = [
      ...appIds.map((a) => ({
        id: a,
        kind: "app" as const,
        label: a,
        kev: false,
        risk: 0,
        apps: 0,
        r: 11,
        heat: 0,
      })),
      ...targets.map((t) => ({
        id: `lib:${t.target}`,
        kind: "lib" as const,
        label: t.target,
        kev: t.kev,
        risk: t.total_risk,
        apps: t.apps.length,
        r: 4.5 + Math.min(4, t.apps.length),
        heat: 0,
      })),
    ];
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const links: Link[] = targets.flatMap((t) =>
      t.apps
        .filter((a) => byId.has(a))
        .map((a) => ({
          source: byId.get(`lib:${t.target}`)!,
          target: byId.get(a)!,
          progress: 0,
          lit: false,
        }))
    );

    const sim = forceSimulation(nodes)
      .force("link", forceLink<Node, Link>(links).id((d) => d.id).distance(95).strength(0.25))
      .force("charge", forceManyBody().strength(-260))
      .force("x", forceX(0).strength(0.05))
      .force("y", forceY(0).strength(0.07))
      .force("collide", forceCollide<Node>().radius((d) => d.r + 14));
    if (still) {
      sim.stop();
      for (let i = 0; i < 300; i++) sim.tick();
    }

    const view = { x: 0, y: 0, k: 1 };
    const resize = () => {
      cv.width = el.clientWidth * dpr;
      cv.height = el.clientHeight * dpr;
      cv.style.width = `${el.clientWidth}px`;
      cv.style.height = `${el.clientHeight}px`;
      view.x = el.clientWidth / 2;
      view.y = el.clientHeight / 2;
      draw();
    };

    let hover: Node | null = null;
    let selectedId = "";

    function draw() {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, cv!.width, cv!.height);
      ctx.setTransform(dpr * view.k, 0, 0, dpr * view.k, dpr * view.x, dpr * view.y);

      for (const l of links) {
        const fromSel = l.source.id === selectedId;
        ctx.strokeStyle = EDGE;
        ctx.globalAlpha = fromSel ? 0.65 : 0.3;
        ctx.lineWidth = 1 / view.k;
        ctx.beginPath();
        ctx.moveTo(l.source.x!, l.source.y!);
        ctx.lineTo(l.target.x!, l.target.y!);
        ctx.stroke();
        // the travelling wave: draw the lit fraction of the edge in crimson, with a spark head
        if (l.progress > 0) {
          const px = l.source.x! + (l.target.x! - l.source.x!) * l.progress;
          const py = l.source.y! + (l.target.y! - l.source.y!) * l.progress;
          ctx.strokeStyle = CRIMSON;
          ctx.globalAlpha = 0.95;
          ctx.lineWidth = 1.8 / view.k;
          ctx.beginPath();
          ctx.moveTo(l.source.x!, l.source.y!);
          ctx.lineTo(px, py);
          ctx.stroke();
          if (l.progress < 1) {
            ctx.fillStyle = CRIMSON;
            ctx.beginPath();
            ctx.arc(px, py, 3 / view.k, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }

      for (const n of nodes) {
        const isSel = n.id === selectedId;
        const base = n.kind === "app" ? MUTED : n.kev ? CRIMSON : DIM;
        const lit = n.heat > 0.02;
        ctx.globalAlpha = 1;
        if (n.kind === "app") {
          const size = n.r * (1 + 0.35 * n.heat);
          ctx.fillStyle = lit ? CRIMSON : base;
          ctx.globalAlpha = lit ? 0.55 + 0.45 * n.heat : 0.9;
          ctx.beginPath();
          ctx.roundRect(n.x! - size, n.y! - size, size * 2, size * 2, 4 / view.k);
          ctx.fill();
        } else {
          ctx.fillStyle = isSel || lit ? CRIMSON : base;
          ctx.globalAlpha = isSel ? 1 : 0.85;
          ctx.beginPath();
          ctx.arc(n.x!, n.y!, n.r * (1 + 0.5 * n.heat), 0, Math.PI * 2);
          ctx.fill();
        }
        if (isSel || n === hover) {
          ctx.strokeStyle = isSel ? CRIMSON : "#5b8def";
          ctx.lineWidth = 1.5 / view.k;
          ctx.globalAlpha = 0.9;
          ctx.beginPath();
          ctx.arc(n.x!, n.y!, n.r + 7, 0, Math.PI * 2);
          ctx.stroke();
        }
      }

      ctx.font = `${11 / view.k}px ui-monospace, monospace`;
      ctx.textBaseline = "middle";
      for (const n of nodes) {
        const isSel = n.id === selectedId;
        const show = n.kind === "app" || isSel || n === hover || n.apps >= 3 || n.heat > 0.05;
        if (!show) continue;
        ctx.globalAlpha = n.kind === "app" ? 0.9 : isSel || n.heat > 0.05 ? 0.95 : 0.6;
        ctx.fillStyle = n.heat > 0.05 || isSel ? TEXT : MUTED;
        ctx.fillText(n.label, n.x! + n.r + 7 / view.k, n.y!);
      }
      ctx.globalAlpha = 1;
    }

    sim.on("tick", draw);
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(el);

    // --- detonation --------------------------------------------------------------------
    let tl: gsap.core.Timeline | null = null;
    const detonate = (target: string) => {
      selectedId = `lib:${target}`;
      tl?.kill();
      for (const l of links) {
        l.progress = 0;
        l.lit = false;
      }
      for (const n of nodes) n.heat = 0;
      const epi = byId.get(selectedId);
      if (!epi) return draw();
      const wave = links.filter((l) => l.source.id === selectedId);

      if (still) {
        epi.heat = 1;
        for (const l of wave) {
          l.progress = 1;
          (l.target as Node).heat = 1;
        }
        setStats({ apps: wave.length, risk: 0, depth: 0 });
        return draw();
      }

      tl = gsap.timeline();
      tl.to(epi, { heat: 1, duration: 0.35, ease: "power2.out", onUpdate: draw });
      wave.forEach((l, i) => {
        tl!.to(
          l,
          { progress: 1, duration: 0.7, ease: "power1.inOut", onUpdate: draw },
          0.3 + i * 0.16
        ).to(
          l.target as Node,
          { heat: 1, duration: 0.3, ease: "power2.out", onUpdate: draw },
          `>-0.1`
        );
      });
      tl.to({}, { duration: 0.2 });
    };
    fire.current = detonate;

    // --- interaction: hover + click nodes, drag libs ------------------------------------
    const pick = (px: number, py: number): Node | null => {
      const wx = (px - view.x) / view.k;
      const wy = (py - view.y) / view.k;
      let best: Node | null = null;
      let bd = Infinity;
      for (const n of nodes) {
        const d = Math.hypot(n.x! - wx, n.y! - wy);
        if (d < Math.max(n.r + 8, 14) && d < bd) {
          best = n;
          bd = d;
        }
      }
      return best;
    };
    const pos = (e: PointerEvent) => {
      const r = cv.getBoundingClientRect();
      return { x: e.clientX - r.left, y: e.clientY - r.top };
    };
    let dragging: Node | null = null;
    let moved = 0;
    let last = { x: 0, y: 0 };
    const down = (e: PointerEvent) => {
      const p = pos(e);
      dragging = pick(p.x, p.y);
      moved = 0;
      last = p;
      if (dragging) {
        dragging.fx = dragging.x;
        dragging.fy = dragging.y;
        if (!still) sim.alphaTarget(0.2).restart();
      }
      cv.setPointerCapture(e.pointerId);
    };
    const move = (e: PointerEvent) => {
      const p = pos(e);
      moved += Math.hypot(p.x - last.x, p.y - last.y);
      if (dragging) {
        dragging.fx = (p.x - view.x) / view.k;
        dragging.fy = (p.y - view.y) / view.k;
        if (still) {
          dragging.x = dragging.fx;
          dragging.y = dragging.fy;
          for (let i = 0; i < 2; i++) sim.tick();
          draw();
        }
      } else {
        const hit = pick(p.x, p.y);
        if (hit !== hover) {
          hover = hit;
          cv.style.cursor = hit ? "pointer" : "default";
          cv.dataset.cursor = hit?.kind === "lib" ? "DETONATE" : "";
          draw();
        }
      }
      last = p;
    };
    const up = (e: PointerEvent) => {
      const p = pos(e);
      if (moved < 5) {
        const hit = pick(p.x, p.y);
        if (hit?.kind === "lib") setSelected(hit.label);
      }
      if (dragging) {
        dragging.fx = null;
        dragging.fy = null;
        if (!still) sim.alphaTarget(0);
      }
      dragging = null;
      cv.releasePointerCapture(e.pointerId);
    };
    cv.addEventListener("pointerdown", down);
    cv.addEventListener("pointermove", move);
    cv.addEventListener("pointerup", up);

    return () => {
      tl?.kill();
      sim.stop();
      ro.disconnect();
      cv.removeEventListener("pointerdown", down);
      cv.removeEventListener("pointermove", move);
      cv.removeEventListener("pointerup", up);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targets]);

  // re-fire the wave when the selection changes (from rail or node click)
  useEffect(() => {
    if (selected) fire.current(selected);
  }, [selected]);

  useEffect(() => {
    if (detail) {
      setStats({
        apps: detail.apps.length,
        risk: detail.total_risk,
        depth: Math.max(...detail.findings.map((f) => f.depth), 0),
      });
    }
  }, [detail]);

  const current = targets.find((t) => t.target === selected);
  const maxApps = Math.max(...targets.map((t) => t.apps.length), 1);
  const q = railQuery.trim().toLowerCase();
  const visible = q
    ? targets.filter((t) => t.target.toLowerCase().includes(q) || t.cves.some((c) => c.toLowerCase().includes(q)))
    : targets;
  const kevTargets = visible.filter((t) => t.kev);
  const restTargets = visible.filter((t) => !t.kev);

  const Row = ({ t }: { t: ContagionTarget }) => (
    <button
      onClick={() => setSelected(t.target)}
      data-cursor="DETONATE"
      className={`group w-full px-4 py-2.5 text-left transition-colors hover:bg-raised/70 ${
        t.target === selected ? "bg-raised/90" : ""
      }`}
    >
      <div className="flex items-baseline gap-2">
        <span className={`num flex-1 truncate text-[13.5px] ${t.target === selected ? "text-text" : ""}`}>
          {t.target}
        </span>
        <span className="num text-[11.5px] text-muted/80">
          {t.apps.length} app{t.apps.length > 1 ? "s" : ""}
        </span>
      </div>
      {/* blast bar: reach across the estate at a glance */}
      <div className="mt-1.5 flex items-center gap-2">
        <div className="h-[3px] flex-1 overflow-hidden rounded-full bg-raised">
          <div
            className="h-full rounded-full transition-all duration-300"
            style={{
              width: `${(t.apps.length / maxApps) * 100}%`,
              background: t.kev || t.target === selected ? CRIMSON : "#54637d",
              opacity: t.target === selected ? 1 : 0.75,
            }}
          />
        </div>
        <span className="num w-9 text-right text-[10.5px] text-muted/70">{t.total_risk.toFixed(0)}</span>
      </div>
    </button>
  );

  return (
    <div className="grid gap-4 lg:grid-cols-[300px_1fr]">
      {/* rail: every detonatable component — searchable, grouped by threat */}
      <div className="panel flex max-h-[620px] flex-col overflow-hidden">
        <input
          value={railQuery}
          onChange={(e) => setRailQuery(e.target.value)}
          placeholder={`Search ${targets.length} targets…`}
          aria-label="Search targets"
          className="num border-b border-hairline bg-transparent px-4 py-3 text-[13px] outline-none placeholder:text-muted/50"
        />
        <div className="fade-y flex-1 overflow-y-auto pb-5">
          {kevTargets.length > 0 && (
            <>
              <p
                className="num flex items-center gap-2 px-4 pb-1 pt-3.5 text-[10.5px] uppercase tracking-[0.2em]"
                style={{ color: CRIMSON }}
              >
                <span
                  className="live-dot relative h-1.5 w-1.5 rounded-full"
                  style={{ background: CRIMSON, color: CRIMSON }}
                />
                actively exploited
              </p>
              {kevTargets.map((t) => (
                <Row key={t.target} t={t} />
              ))}
            </>
          )}
          {restTargets.length > 0 && (
            <>
              <p className="px-4 pb-1 pt-4 text-[10.5px] uppercase tracking-[0.2em] text-muted/70">by blast radius</p>
              {restTargets.map((t) => (
                <Row key={t.target} t={t} />
              ))}
            </>
          )}
          {visible.length === 0 && (
            <p className="px-4 py-4 text-[13px] text-muted">Nothing matches “{railQuery}”.</p>
          )}
        </div>
      </div>

      <div className="panel relative overflow-hidden">
        <div className="flex flex-wrap items-center gap-3 border-b border-hairline px-5 py-3.5">
          <span className="num text-[15px] font-medium">{selected}</span>
          {current?.kev && (
            <span
              className="num rounded px-2 py-0.5 text-[11px] font-bold"
              style={{ color: CRIMSON, background: "rgba(255,59,87,.12)" }}
            >
              KEV
            </span>
          )}
          <span className="num text-[13px] text-muted">
            {detail ? `${detail.cves.length} CVE(s) · ${detail.findings.length} instance(s)` : "…"}
          </span>
          <button
            onClick={() => fire.current(selected)}
            className="num ml-auto rounded-md border px-4 py-2 text-[12px] uppercase tracking-[0.16em] transition-colors hover:bg-[rgba(255,59,87,.2)]"
            style={{ borderColor: "rgba(255,59,87,.45)", color: CRIMSON, background: "rgba(255,59,87,.1)" }}
          >
            Detonate again
          </button>
        </div>
        <div ref={host} className="relative h-[500px] w-full touch-none select-none">
          <canvas ref={canvas} className="absolute inset-0" />
        </div>
        <div className="flex flex-wrap items-center gap-8 border-t border-hairline px-5 py-4">
          <span className="text-[13px] text-muted">
            <span className="num text-2xl font-semibold" style={{ color: CRIMSON }}>
              {stats.apps}
            </span>{" "}
            applications exposed
          </span>
          <span className="text-[13px] text-muted">
            <span className="num text-2xl font-semibold" style={{ color: CRIMSON }}>
              {stats.risk.toFixed(0)}
            </span>{" "}
            risk propagated
          </span>
          <span className="num text-[13px] text-muted">deepest path {stats.depth} hops</span>
          <span className="num ml-auto hidden text-[12px] text-muted/70 md:inline">
            click a node or a target to detonate · drag nodes to untangle
          </span>
        </div>
      </div>
    </div>
  );
}
