/**
 * The landing hero.
 *
 * The product's whole claim is that a vulnerability is reachable through a chain nobody declared,
 * so the hero draws that chain: a manifest entry at the top, the packages it dragged in, and the
 * advisory sitting at the bottom of the thread. It is the one orchestrated moment on the page, it
 * runs once, and it is skipped outright when the reader prefers reduced motion.
 *
 * Drawn rather than animated with a library: a stroke-dashoffset sweep is three lines of state and
 * costs nothing, where a motion dependency would cost a bundle.
 */
type Node = { id: string; label: string; note: string; depth: number };

const CHAIN: Node[] = [
  { id: "app", label: "payments-api", note: "your application", depth: 0 },
  { id: "d1", label: "spring-boot-starter-web", note: "you wrote this one down", depth: 1 },
  { id: "d2", label: "spring-boot-starter-logging", note: "it pulled this in", depth: 2 },
  { id: "d3", label: "log4j-core 2.14.1", note: "and this", depth: 3 },
];

const W = 520;
const H = 400;
const TOP = 38;
const STEP = 92;

export function ThreadTrace({ depth }: { depth: number }) {
  const x = 108;

  return (
    <figure className="panel relative overflow-hidden p-5">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        width="100%"
        className="block"
        role="img"
        aria-label={`A dependency chain four levels deep, ending at log4j-core 2.14.1, which is listed as exploited. The deepest path in this portfolio is ${depth} hops.`}
      >
        {/* The thread. One path, swept in once. */}
        <path
          d={`M ${x} ${TOP} V ${TOP + STEP * 3}`}
          stroke="var(--rule-strong)"
          strokeWidth="1.5"
          fill="none"
        />
        <path
          d={`M ${x} ${TOP} V ${TOP + STEP * 3}`}
          stroke="var(--sev-4)"
          strokeWidth="1.5"
          fill="none"
          strokeDasharray={STEP * 3}
          className="thread-sweep"
          style={{ ["--thread-len" as string]: `${STEP * 3}` }}
        />

        {CHAIN.map((n, i) => {
          const y = TOP + i * STEP;
          const last = i === CHAIN.length - 1;
          return (
            <g key={n.id}>
              <circle
                cx={x}
                cy={y}
                r={last ? 7 : 5}
                fill={last ? "var(--sev-4)" : "var(--slab)"}
                stroke={last ? "var(--sev-4)" : "var(--rule-strong)"}
                strokeWidth="1.5"
                className="thread-node"
                style={{ animationDelay: `${260 + i * 230}ms` }}
              />
              <g className="thread-reveal" style={{ animationDelay: `${320 + i * 230}ms` }}>
                <text
                  x={x + 20}
                  y={y - 2}
                  className="ident"
                  fontSize="13"
                  fill={last ? "var(--sev-4)" : "var(--paper)"}
                >
                  {n.label}
                </text>
                <text x={x + 20} y={y + 15} fontSize="11.5" fill="var(--paper-3)">
                  {n.note}
                </text>
                <text x={x - 20} y={y + 4} textAnchor="end" fontSize="11" fill="var(--paper-3)">
                  {n.depth === 0 ? "app" : `hop ${n.depth}`}
                </text>
              </g>
            </g>
          );
        })}

        <g className="thread-reveal" style={{ animationDelay: "1200ms" }}>
          <rect
            x={x + 18}
            y={TOP + STEP * 3 + 28}
            width="268"
            height="52"
            rx="9"
            fill="#ffffff06"
            stroke="var(--rule)"
          />
          <text x={x + 32} y={TOP + STEP * 3 + 48} className="ident" fontSize="12" fill="var(--sev-4)">
            CVE-2021-44228
          </text>
          <text x={x + 32} y={TOP + STEP * 3 + 66} fontSize="11.5" fill="var(--paper-2)">
            On the exploited list. Three applications carry it.
          </text>
        </g>
      </svg>
      <figcaption className="sr-only">
        An example dependency chain showing how an advisory reaches an application through packages
        the team never declared.
      </figcaption>
    </figure>
  );
}
