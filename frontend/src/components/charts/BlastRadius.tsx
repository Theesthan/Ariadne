"use client";

/**
 * The blast radius of one component, drawn from the dependency paths the engine resolved.
 *
 * Every vulnerable finding carries the chain the engine walked (`paths[].labels`, direct
 * dependency first, the component last), so this is a layered graph of those chains rather than a
 * force simulation: applications on the left, then one column per depth. Chains that pass through
 * the same package share a node, which is what makes a choke point visible.
 *
 * A finding the engine holds without a path (a license or maintenance finding) has no edge to
 * draw, so it is listed under the graph instead of being given a line the data does not prove.
 *
 * The guided walk reads the same chains outward: the component, then each ring of packages one
 * hop further from it, then the applications. Nothing in a caption is computed beyond counting
 * and naming what the paths contain.
 */
import { useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  Button,
  SEVERITY,
  SeverityGlyph,
  SeverityMark,
  severityOf,
  type Severity,
} from "@/components/ui/primitives";
import type { Contagion, Finding } from "@/lib/api";

type Kind = "app" | "hop" | "target";
type State = "current" | "walked" | "ahead" | "hidden";

type LayoutNode = {
  id: string;
  label: string;
  kind: Kind;
  x: number;
  y: number;
  apps: ReadonlySet<string>;
  rings: ReadonlySet<number>;
  severity: Severity;
  depths: ReadonlySet<number>;
};

type LayoutEdge = {
  key: string;
  from: LayoutNode;
  to: LayoutNode;
  app: string;
  ring: number;
  severity: Severity;
};

/** One resolved path: the application, then `labels[0]` (its direct dependency) to the component. */
type Chain = { app: string; labels: readonly string[]; severity: Severity };

type Layout = {
  nodes: LayoutNode[];
  edges: LayoutEdge[];
  chains: Chain[];
  untraced: Finding[];
  maxDepth: number;
  width: number;
  height: number;
};

const COL = 170;
const ROW = 58;
const PAD = 26;
const TAIL = 210; // room for the last column's labels

const STATUS_WORD: Record<Finding["status"], string> = {
  clean: "clean",
  vulnerable: "vulnerable",
  transitive_vuln: "transitive advisory",
  license_conflict: "license conflict",
  unmaintained: "unmaintained",
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const listOf = (items: string[]) => new Intl.ListFormat("en", { type: "conjunction" }).format(items);
const short = (items: string[], keep = 3) =>
  items.length <= keep ? listOf(items) : `${items.slice(0, keep - 1).join(", ")} and ${items.length - keep + 1} more`;
/** `name@version` to `name`, keeping a scoped npm name (`@scope/pkg@1.0`) whole. */
const nameOf = (label: string) => (label.lastIndexOf("@") > 0 ? label.slice(0, label.lastIndexOf("@")) : label);
const spaced = (label: string) =>
  label.lastIndexOf("@") > 0 ? `${nameOf(label)} ${label.slice(label.lastIndexOf("@") + 1)}` : label;
const worse = (a: Severity, b: Severity) => (SEVERITY[a].rank >= SEVERITY[b].rank ? a : b);
const range = (values: Iterable<number>) => {
  const sorted = [...new Set(values)].sort((a, b) => a - b);
  return sorted.length === 1 ? `${sorted[0]}` : `${sorted[0]} to ${sorted[sorted.length - 1]}`;
};

function layout(data: Contagion, appNames: Map<string, string>): Layout {
  const chains: Chain[] = data.findings.flatMap((f) =>
    (f.paths ?? [])
      .filter((p) => p.labels.length > 0)
      .map((p) => ({ app: f.app_id, labels: p.labels, severity: severityOf(f.severity) })),
  );
  const untraced = data.findings.filter((f) => !f.paths?.length);
  const maxDepth = chains.length ? Math.max(...chains.map((c) => c.labels.length - 1)) : 0;
  const appRing = maxDepth + 1;

  type Draft = Omit<LayoutNode, "x" | "y" | "apps" | "rings" | "depths"> & {
    layer: number;
    apps: Set<string>;
    rings: Set<number>;
    depths: Set<number>;
  };
  const drafts = new Map<string, Draft>();
  const touch = (id: string, init: Omit<Draft, "apps" | "rings" | "depths">, app: string, ring: number, depth: number | null) => {
    const d = drafts.get(id) ?? { ...init, apps: new Set<string>(), rings: new Set<number>(), depths: new Set<number>() };
    d.layer = Math.max(d.layer, init.layer);
    d.severity = worse(d.severity, init.severity);
    if (init.kind === "target") d.kind = "target";
    d.apps.add(app);
    d.rings.add(ring);
    if (depth !== null) d.depths.add(depth);
    drafts.set(id, d);
  };

  const raw: Omit<LayoutEdge, "from" | "to">[] = [];
  const ends: { from: string; to: string }[] = [];
  chains.forEach((c, ci) => {
    const depth = c.labels.length - 1;
    const appId = `app:${c.app}`;
    touch(appId, { id: appId, label: appNames.get(c.app) ?? c.app, kind: "app", layer: 0, severity: "clean" }, c.app, appRing, null);
    c.labels.forEach((label, i) => {
      const last = i === depth;
      touch(
        `pkg:${label}`,
        { id: `pkg:${label}`, label, kind: last ? "target" : "hop", layer: i + 1, severity: last ? c.severity : "clean" },
        c.app,
        depth - i,
        i,
      );
      const from = i === 0 ? appId : `pkg:${c.labels[i - 1]}`;
      // An edge lights with its outer end: the application for the first edge, else the parent package.
      raw.push({ key: `${ci}:${i}`, app: c.app, ring: i === 0 ? appRing : depth - i + 1, severity: c.severity });
      ends.push({ from, to: `pkg:${label}` });
    });
  });

  // Each column ordered by label, so the picture is the same on every render and in every screenshot.
  const columns = new Map<number, Draft[]>();
  for (const d of drafts.values()) columns.set(d.layer, [...(columns.get(d.layer) ?? []), d]);
  const tallest = Math.max(1, ...[...columns.values()].map((col) => col.length));
  const height = Math.max(220, PAD * 2 + tallest * ROW);
  const placed = new Map<string, LayoutNode>();
  for (const [layer, col] of columns) {
    const sorted = [...col].sort((a, b) => a.label.localeCompare(b.label));
    const offset = (height - PAD * 2 - sorted.length * ROW) / 2;
    sorted.forEach((d, row) =>
      placed.set(d.id, {
        id: d.id,
        label: d.label,
        kind: d.kind,
        severity: d.severity,
        apps: d.apps,
        rings: d.rings,
        depths: d.depths,
        x: PAD + layer * COL,
        y: PAD + offset + row * ROW + ROW / 2,
      }),
    );
  }

  const edges = raw.flatMap((e, i) => {
    const from = placed.get(ends[i].from);
    const to = placed.get(ends[i].to);
    return from && to ? [{ ...e, from, to }] : [];
  });
  const layers = columns.size ? Math.max(...columns.keys()) : 0;

  return {
    nodes: [...placed.values()],
    edges,
    chains,
    untraced,
    maxDepth,
    width: PAD * 2 + layers * COL + TAIL,
    height,
  };
}

/** One caption per step, each a count or a name read off the chains. */
function captions(g: Layout, target: string, appNames: Map<string, string>): string[] {
  const { chains, maxDepth } = g;
  const depths = chains.map((c) => c.labels.length - 1);
  const versions = [...new Set(chains.map((c) => c.labels[c.labels.length - 1]))];
  const apps = [...new Set(chains.map((c) => c.app))];

  const where = (() => {
    const unique = [...new Set(depths)];
    if (unique.length > 1) return `at depth ${range(depths)}`;
    if (unique[0] === 0) return `declared directly by ${apps.length === 1 ? "its application" : `all ${apps.length} applications`}`;
    return `at depth ${unique[0]} in ${chains.length === 1 ? "its one path" : `all ${chains.length} paths`}`;
  })();
  const component =
    versions.length === 1
      ? `${spaced(versions[0])}, the vulnerable component, ${where}`
      : `${target}, ${versions.length} vulnerable versions, ${where}`;

  const hops = Array.from({ length: maxDepth }, (_, k) => {
    const hop = k + 1;
    const reaching = chains.filter((c) => c.labels.length - 1 >= hop);
    const names = [...new Set(reaching.map((c) => nameOf(c.labels[c.labels.length - 1 - hop])))].sort();
    const at = reaching.map((c) => c.labels.length - 1 - hop);
    const inApps = plural(new Set(reaching.map((c) => c.app)).size, "application");
    if (at.every((d) => d === 0)) return `Depth 0: ${short(names)}, declared directly by ${inApps}`;
    return `Depth ${range(at)}: pulled in by ${short(names)}, in ${inApps}`;
  });

  const reached = `Reaches ${plural(apps.length, "application")}: ${short(
    apps.map((a) => appNames.get(a) ?? a).sort(),
    4,
  )}`;
  return [component, ...hops, reached];
}

const NODE_OPACITY: Record<State, number> = { current: 1, walked: 0.55, ahead: 0.25, hidden: 0.12 };
const EDGE_OPACITY: Record<State, number> = { current: 0.9, walked: 0.4, ahead: 0.1, hidden: 0.05 };
const LABEL_INK: Record<State, string> = {
  current: "var(--paper)",
  walked: "var(--paper-2)",
  ahead: "var(--paper-3)",
  hidden: "var(--paper-3)",
};

export function BlastRadius({ data, appNames }: { data: Contagion; appNames: Map<string, string> }) {
  const titleId = useId();
  const g = useMemo(() => layout(data, appNames), [data, appNames]);
  const steps = useMemo(() => captions(g, data.target, appNames), [g, data.target, appNames]);
  const [step, setStep] = useState(0);
  const [hoverApp, setHoverApp] = useState<string | null>(null);
  const walker = useRef<HTMLDivElement>(null);
  const last = steps.length - 1;

  const go = (delta: number) => {
    const to = Math.min(last, Math.max(0, step + delta));
    if (to === step) return;
    setStep(to);
    // The button that was pressed is disabled at either end; keep focus inside the walker so the
    // arrow keys still answer.
    if ((to === 0 || to === last) && walker.current?.contains(document.activeElement)) walker.current.focus();
  };
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      go(e.key === "ArrowRight" ? 1 : -1);
    }
  };

  const nodeState = (n: LayoutNode): State => {
    if (hoverApp) return n.apps.has(hoverApp) ? "current" : "hidden";
    if (n.rings.has(step)) return "current";
    return Math.min(...n.rings) < step ? "walked" : "ahead";
  };
  const edgeState = (e: LayoutEdge): State => {
    if (hoverApp) return e.app === hoverApp ? "current" : "hidden";
    return e.ring === step ? "current" : e.ring < step ? "walked" : "ahead";
  };

  if (g.chains.length === 0) {
    return (
      <p className="px-4 pb-4 text-[13px] text-paper-2">
        The engine holds no resolved dependency path for this component, so there is nothing to draw.
      </p>
    );
  }

  const shown = [...new Set(g.nodes.filter((n) => n.kind === "target").map((n) => n.severity))].sort(
    (a, b) => SEVERITY[b].rank - SEVERITY[a].rank,
  );
  const appCount = g.nodes.filter((n) => n.kind === "app").length;

  return (
    <div>
      <div
        ref={walker}
        role="group"
        aria-label="Walk the blast radius outward"
        aria-keyshortcuts="ArrowLeft ArrowRight"
        tabIndex={-1}
        onKeyDown={onKey}
        className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2 border-y border-rule px-4 py-2.5 outline-none focus-visible:bg-slab-2"
      >
        <span className="tabular shrink-0 text-[12px] font-medium text-paper-3">
          Step {step + 1} of {steps.length}
        </span>
        <p aria-live="polite" className="min-w-0 flex-1 text-[13px] text-paper">
          {steps[step]}
        </p>
        <span className="flex shrink-0 gap-2">
          <Button onClick={() => go(-1)} disabled={step === 0}>
            Back
          </Button>
          <Button onClick={() => go(1)} disabled={step === last}>
            Next
          </Button>
        </span>
      </div>

      <div className="px-4 pb-4">
        <svg
          viewBox={`0 0 ${g.width} ${g.height}`}
          width="100%"
          height={g.height}
          preserveAspectRatio="xMinYMid meet"
          role="img"
          aria-labelledby={titleId}
        >
          <title id={titleId}>
            {`${data.target}: ${plural(appCount, "application")} reach it through resolved paths up to depth ${g.maxDepth}`}
          </title>

          <g fill="none" strokeWidth="1.5" strokeLinecap="round">
            {g.edges.map((e) => {
              const mid = (e.from.x + e.to.x) / 2;
              return (
                <path
                  key={e.key}
                  d={`M ${e.from.x + 6} ${e.from.y} C ${mid} ${e.from.y}, ${mid} ${e.to.y}, ${e.to.x - 6} ${e.to.y}`}
                  stroke={SEVERITY[e.severity].token}
                  className="transition-opacity duration-200 ease-out"
                  style={{ opacity: EDGE_OPACITY[edgeState(e)] }}
                />
              );
            })}
          </g>

          <g>
            {g.nodes.map((n) => {
              const state = nodeState(n);
              const shared = n.kind !== "app" && n.apps.size > 1;
              return (
                <g
                  key={n.id}
                  data-node-kind={n.kind}
                  data-state={state}
                  onMouseEnter={n.kind === "app" ? () => setHoverApp([...n.apps][0]) : undefined}
                  onMouseLeave={n.kind === "app" ? () => setHoverApp(null) : undefined}
                  style={{ cursor: n.kind === "app" ? "pointer" : "default" }}
                >
                  {n.kind === "target" ? (
                    <title>{`${n.label}: ${SEVERITY[n.severity].label.toLowerCase()}, at depth ${range(n.depths)}`}</title>
                  ) : null}
                  <g className="transition-opacity duration-200 ease-out" style={{ opacity: NODE_OPACITY[state] }}>
                    {n.kind === "target" ? (
                      <g transform={`translate(${n.x - 7} ${n.y - 7})`}>
                        <SeverityGlyph severity={n.severity} size={14} />
                      </g>
                    ) : (
                      <circle
                        cx={n.x}
                        cy={n.y}
                        r={n.kind === "app" ? 5 : 3.5}
                        fill={n.kind === "app" ? "var(--paper)" : state === "current" ? "var(--paper-2)" : "var(--rule-strong)"}
                      />
                    )}
                  </g>
                  <text
                    x={n.x + (n.kind === "target" ? 13 : 11)}
                    y={n.y + 4}
                    className={`transition-[fill] duration-200 ease-out ${n.kind === "app" ? "" : "ident"}`}
                    fontSize={n.kind === "app" ? "13" : "12"}
                    fontWeight={state === "current" && n.kind !== "hop" ? 600 : 400}
                    style={{ fill: LABEL_INK[state] }}
                    stroke="var(--slab)"
                    strokeWidth="3.5"
                    paintOrder="stroke"
                    strokeLinejoin="round"
                  >
                    {n.label}
                    {shared ? (
                      <tspan dx="6" fontWeight={400} style={{ fill: "var(--paper-2)" }}>
                        {`on ${n.apps.size} apps`}
                      </tspan>
                    ) : null}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>

        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 text-[12px] text-paper-3">
          <span className="inline-flex items-center gap-2">
            <svg width="22" height="6" viewBox="0 0 22 6" aria-hidden>
              <path d="M1 3h20" stroke="var(--paper-2)" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
            Solid: dependency edge resolved from the SBOM, the only grade on this graph
          </span>
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            Vulnerable versions
            {shown.map((s) => (
              <SeverityMark key={s} severity={s} />
            ))}
          </span>
          <span>Point at an application to follow only its chain.</span>
        </div>

        {g.untraced.length ? (
          <div className="mt-3 border-t border-rule pt-3">
            <p className="text-[12.5px] text-paper-2">
              {plural(g.untraced.length, "more finding")} on this component{" "}
              {g.untraced.length === 1 ? "has no resolved path, so it is" : "have no resolved path, so they are"} not
              drawn:
            </p>
            <ul className="mt-1.5 space-y-1">
              {g.untraced.map((f) => (
                <li key={`${f.app_id}:${f.dep_id}`} className="flex flex-wrap items-center gap-x-2.5 text-[12.5px] text-paper-2">
                  <SeverityMark severity={severityOf(f.severity)} />
                  <span className="ident text-paper">
                    {f.library_name} {f.version}
                  </span>
                  <span>
                    {STATUS_WORD[f.status]}
                    {f.status === "license_conflict" ? ` (${f.license})` : ""} in {appNames.get(f.app_id) ?? f.app_id}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </div>
  );
}
