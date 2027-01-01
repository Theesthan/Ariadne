import { Tag } from "@/components/ui/primitives";

/**
 * The landing's product frame: the engine's real blast radius for one vulnerable package.
 *
 * The package sits at the bottom. Every dependency path the engine resolved climbs from it, hop by
 * hop, to the application that ships it. This renders the end state as plain SVG, so a reader
 * without JavaScript, or one who prefers reduced motion, sees the whole truth at once.
 * LandingMotion plays it as a detonation: the package ignites, each path draws from it, a spark
 * runs the thread and every application lights as it is reached.
 */
export type Blast = {
  target: string;
  version: string;
  cve: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  chains: { app: { id: string; name: string }; hops: { name: string; version: string }[] }[];
};

const W = 600;
const APP_Y = 44;
const FIRST_HOP_Y = 116;
const HOP_GAP = 64;
const PILL_W = 150;

const short = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const plural = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

function layout(blast: Blast) {
  const levels = Math.max(1, ...blast.chains.map((c) => c.hops.length));
  // ponytail: a fixed column pitch fits the three-path demo; past four paths labels collide. Upgrade:
  // draw the four deepest paths and name the rest in the caption (the counter already shows all).
  const pitch = Math.min(175, (W - 120) / Math.max(1, blast.chains.length));
  const hopY = (depth: number) => FIRST_HOP_Y + depth * HOP_GAP;
  const epi = { x: W / 2, y: hopY(levels - 1) + 86 };
  const chains = blast.chains.map((c, i) => {
    const x = W / 2 + (i - (blast.chains.length - 1) / 2) * pitch;
    const hops = c.hops.map((h, d) => ({ ...h, x, y: hopY(d), depth: d }));
    // Segments run the way risk flows: from the package up to the application.
    const up = [...hops].reverse();
    const deepest = up[0];
    const segments = [
      `M${epi.x} ${epi.y} C${epi.x} ${epi.y - 48} ${x} ${(deepest?.y ?? APP_Y) + 52} ${x} ${deepest?.y ?? APP_Y + 14}`,
      ...up.slice(1).map((h, k) => `M${x} ${up[k].y} L${x} ${h.y}`),
      ...(deepest ? [`M${x} ${up[up.length - 1].y} L${x} ${APP_Y + 14}`] : []),
    ];
    return { ...c, x, hops, segments, lit: up };
  });
  return { levels, epi, chains, height: epi.y + 44, hopY };
}

export function Detonation({ blast }: { blast: Blast | null }) {
  if (!blast || blast.chains.length === 0) {
    return (
      <figure className="panel overflow-hidden">
        <figcaption className="px-4 py-10 text-[13.5px] text-paper-2">
          The engine is not answering, so there is no live path to draw. Start it and reload.
        </figcaption>
      </figure>
    );
  }

  const { levels, epi, chains, height, hopY } = layout(blast);
  const reach = blast.chains.length;
  const depths = [...new Set(blast.chains.map((c) => c.hops.length))].sort((a, b) => a - b);
  const depth = depths.length === 1 ? `${depths[0]}` : `${depths[0]} to ${depths[depths.length - 1]}`;
  const names = blast.chains.map((c) => c.app.name);
  const description =
    `${blast.target} ${blast.version} reaches ${plural(reach, "application")} through ${plural(reach, "dependency path")}, ` +
    `buried at depth ${depth}: ${names.join(", ")}.`;

  return (
    <figure className="panel overflow-hidden" data-detonation-frame>
      <div className="flex h-11 items-center gap-2.5 border-b border-rule px-4">
        <span className="text-[13px] font-semibold text-paper">Blast radius</span>
        <span className="ident truncate text-[12px] text-paper-3">{blast.target}</span>
        <span className="ml-auto flex items-center gap-2">
          <button
            type="button"
            data-replay
            hidden
            className="inline-flex h-6 items-center gap-1.5 rounded-[var(--r-sm)] border border-rule bg-slab px-2 text-[12px] font-medium text-paper-2 transition-colors duration-150 hover:border-rule-strong hover:text-paper"
          >
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
              <path d="M3 12a9 9 0 1 0 3-6.7" />
              <path d="M3 4v5h5" />
            </svg>
            Replay
          </button>
          {blast.kev ? <Tag kind="kev" /> : null}
        </span>
      </div>

      <svg
        data-detonation
        role="img"
        aria-label={description}
        viewBox={`0 0 ${W} ${height}`}
        className="hidden w-full sm:block"
      >
        <g className="det-rail" aria-hidden>
          <text x="10" y={APP_Y + 4}>app</text>
          {Array.from({ length: levels }, (_, d) => (
            <text key={d} x="10" y={hopY(d) + 4}>
              depth {d}
            </text>
          ))}
          <text x="10" y={epi.y + 4}>depth {levels}</text>
        </g>

        {chains.map((c) => (
          <g key={c.app.id} data-chain={c.app.id}>
            {c.segments.map((d, k) => (
              <path key={`base-${k}`} d={d} className="det-edge" />
            ))}
            {c.hops.map((h) => (
              <g key={`${h.name}-${h.depth}`}>
                <circle cx={h.x} cy={h.y} r="5" className="det-node" />
                <text x={h.x + 12} y={h.y + 1} className="det-hop ident">
                  {short(h.name, 14)}
                </text>
                <text x={h.x + 12} y={h.y + 15} className="det-ver ident">
                  {short(h.version, 14)}
                </text>
              </g>
            ))}
            <rect x={c.x - PILL_W / 2} y={APP_Y - 14} width={PILL_W} height="28" rx="6" className="det-app-pill" />
            <text x={c.x} y={APP_Y + 4} textAnchor="middle" className="det-app">
              {short(c.app.name, 18)}
            </text>

            <g data-intro data-burn-layer>
              {c.segments.map((d, k) => (
                <path key={`burn-${k}`} d={d} data-burn className="det-burn" />
              ))}
              {c.lit.map((h) => (
                <circle key={`lit-${h.depth}`} cx={h.x} cy={h.y} r="5" data-lit className="det-lit" />
              ))}
              <rect
                x={c.x - PILL_W / 2}
                y={APP_Y - 14}
                width={PILL_W}
                height="28"
                rx="6"
                data-lit
                className="det-flare"
              />
            </g>
            <circle r="4" cx="0" cy="0" data-spark className="det-spark" opacity="0" />
          </g>
        ))}

        <circle cx={epi.x} cy={epi.y} r="6" data-shock className="det-shock" opacity="0" />
        <g data-epicenter>
          <path d={`M${epi.x} ${epi.y - 10} L${epi.x + 10} ${epi.y} L${epi.x} ${epi.y + 10} L${epi.x - 10} ${epi.y}Z`} className="det-epicenter" />
        </g>
        <text x={epi.x} y={epi.y + 30} textAnchor="middle" className="det-target ident">
          {blast.target} <tspan className="det-target-ver">{blast.version}</tspan>
        </text>
      </svg>

      <ol className="space-y-3 px-4 py-4 sm:hidden" aria-label={description}>
        {blast.chains.map((c) => (
          <li key={c.app.id} className="text-[13px]">
            <span className="font-semibold text-paper">{c.app.name}</span>
            <span className="block text-[12.5px] text-paper-3">
              via <span className="ident text-paper-2">{c.hops.map((h) => h.name).join(", ")}</span>
            </span>
          </li>
        ))}
      </ol>

      <figcaption className="flex flex-wrap items-end gap-x-6 gap-y-3 border-t border-rule px-4 py-3">
        <div className="min-w-[15rem] flex-1 space-y-1 text-[12.5px] text-paper-2">
          {blast.cve ? (
            <p>
              <span className="ident text-paper">{blast.cve}</span>
              {blast.cvss != null ? `, CVSS ${blast.cvss.toFixed(1)}` : ""}
              {blast.epss != null ? `, EPSS ${(blast.epss * 100).toFixed(1)}%` : ""}
            </p>
          ) : null}
          <p>Buried at depth {depth} in every path</p>
        </div>
        <p className="flex items-baseline gap-2">
          <span data-exposed={reach} data-intro className="tabular text-[28px] leading-none font-semibold text-[var(--sev-4-text)]">
            {reach}
          </span>
          <span className="text-[12.5px] text-paper-2">{reach === 1 ? "application exposed" : "applications exposed"}</span>
        </p>
      </figcaption>
    </figure>
  );
}
