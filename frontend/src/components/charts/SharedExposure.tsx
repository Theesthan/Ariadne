"use client";

/**
 * The dashboard hero.
 *
 * The characteristic fact about supply-chain risk is that it is *shared*: one buried component sits
 * inside several applications at once, so fixing it once clears it everywhere. A stat tile cannot
 * show that, and a bubble chart would only show magnitude. A bipartite diagram shows the thing
 * itself: components on the left, applications on the right, a link for every place the component
 * is actually installed.
 *
 * Reading it: the taller a component's fan, the more of the estate one upgrade clears. Hovering or
 * focusing a component dims everything it does not touch, which answers "what would this fix?"
 * without a click.
 */
import { useId, useMemo, useState } from "react";
import type { AppRisk, ContagionTarget } from "@/lib/api";

const ROW = 34;
const PAD_Y = 14;
const LEFT_W = 168;
const RIGHT_W = 196;
const GAP = 132;

export function SharedExposure({
  targets,
  apps,
}: {
  targets: ContagionTarget[];
  apps: AppRisk[];
}) {
  const titleId = useId();
  const [active, setActive] = useState<string | null>(null);

  const { components, appRows, width, height } = useMemo(() => {
    const components = [...targets]
      .filter((t) => t.apps.length > 1)
      .sort((a, b) => b.apps.length - a.apps.length || b.total_risk - a.total_risk)
      .slice(0, 7);

    const touched = new Set(components.flatMap((c) => c.apps));
    const appRows = apps
      .filter((a) => touched.has(a.app_id))
      .sort((a, b) => b.risk_score - a.risk_score);

    const rows = Math.max(components.length, appRows.length);
    return {
      components,
      appRows,
      width: LEFT_W + GAP + RIGHT_W,
      height: rows * ROW + PAD_Y * 2,
    };
  }, [targets, apps]);

  if (components.length === 0) {
    return (
      <p className="px-5 pb-5 text-[13px] text-paper-2">
        No component in this portfolio is installed in more than one application, so there is no
        shared exposure to show.
      </p>
    );
  }

  const yOf = (index: number, count: number) =>
    PAD_Y + index * ROW + ROW / 2 + ((Math.max(components.length, appRows.length) - count) * ROW) / 2;

  const appIndex = new Map(appRows.map((a, i) => [a.app_id, i]));

  return (
    <div className="px-5 pb-5">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        role="img"
        aria-labelledby={titleId}
      >
        <title id={titleId}>
          {`${components.length} components shared across ${appRows.length} applications`}
        </title>

        {/* Links first, so marks sit above them. */}
        <g fill="none" strokeWidth="1.5" strokeLinecap="round">
          {components.map((c, ci) =>
            c.apps.map((appId) => {
              const ai = appIndex.get(appId);
              if (ai === undefined) return null;
              const y1 = yOf(ci, components.length);
              const y2 = yOf(ai, appRows.length);
              const x1 = LEFT_W;
              const x2 = LEFT_W + GAP;
              const mid = x1 + GAP / 2;
              const dim = active !== null && active !== c.target;
              return (
                <path
                  key={`${c.target}-${appId}`}
                  d={`M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`}
                  stroke={c.kev ? "var(--sev-4)" : "var(--sev-2)"}
                  strokeOpacity={dim ? 0.07 : active === c.target ? 0.95 : 0.34}
                />
              );
            }),
          )}
        </g>

        {/* Components. */}
        <g>
          {components.map((c, ci) => {
            const y = yOf(ci, components.length);
            const dim = active !== null && active !== c.target;
            return (
              <g
                key={c.target}
                opacity={dim ? 0.35 : 1}
                onMouseEnter={() => setActive(c.target)}
                onMouseLeave={() => setActive(null)}
                onFocus={() => setActive(c.target)}
                onBlur={() => setActive(null)}
                tabIndex={0}
                role="button"
                aria-label={`${c.target}, installed in ${c.apps.length} applications`}
                style={{ cursor: "pointer" }}
              >
                <rect x={0} y={y - 13} width={LEFT_W} height={26} rx={6} fill="transparent" />
                <text
                  x={LEFT_W - 26}
                  y={y + 4}
                  textAnchor="end"
                  className="ident"
                  fontSize="12.5"
                  fill="var(--paper)"
                >
                  {c.target}
                </text>
                {c.kev ? (
                  <text
                    x={LEFT_W - 26}
                    y={y + 16}
                    textAnchor="end"
                    fontSize="11"
                    fill="var(--sev-4-text)"
                  >
                    exploited in the wild
                  </text>
                ) : null}
                <circle
                  cx={LEFT_W - 10}
                  cy={y}
                  r={Math.min(9, 4 + c.apps.length)}
                  fill={c.kev ? "var(--sev-4)" : "var(--sev-2)"}
                />
                <text
                  x={LEFT_W - 10}
                  y={y + 3.5}
                  textAnchor="middle"
                  fontSize="9.5"
                  fontWeight="600"
                  fill="var(--ink)"
                >
                  {c.apps.length}
                </text>
              </g>
            );
          })}
        </g>

        {/* Applications. */}
        <g>
          {appRows.map((a, ai) => {
            const y = yOf(ai, appRows.length);
            const lit =
              active === null || components.find((c) => c.target === active)?.apps.includes(a.app_id);
            return (
              <g key={a.app_id} opacity={lit ? 1 : 0.3}>
                <circle cx={LEFT_W + GAP} cy={y} r={3.5} fill="var(--paper-3)" />
                <text
                  x={LEFT_W + GAP + 12}
                  y={y + 4}
                  fontSize="12.5"
                  fill="var(--paper)"
                >
                  {a.name}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      <p className="mt-3 max-w-[64ch] text-[12.5px] text-paper-3">
        Each line is one installation. A component with a wide fan is one upgrade that clears
        several applications at once. Point at a component to see only what it touches.
      </p>
    </div>
  );
}
