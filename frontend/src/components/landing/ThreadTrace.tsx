import { SeverityGlyph, Tag } from "@/components/ui/primitives";

/**
 * The landing's product frame: one real path read from the engine, drawn as the console draws it.
 *
 * The application sits at the top, the package its SBOM declares below it, then every package
 * that one pulled in, down to the advisory. Every edge is read from the SBOM graph, so every edge
 * is solid. The thread sweeps in once on load (CSS keyframes in globals.css) and is simply present
 * when the reader prefers reduced motion.
 */
export type Thread = {
  target: string;
  app: { id: string; name: string };
  labels: string[];
  cve: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  reach: string[];
};

const split = (label: string) => {
  const at = label.lastIndexOf("@");
  return at > 0 ? { name: label.slice(0, at), version: label.slice(at + 1) } : { name: label, version: "" };
};

function Frame({ thread, children }: { thread: Thread | null; children: React.ReactNode }) {
  return (
    <figure className="panel overflow-hidden">
      <div className="flex items-center gap-2.5 border-b border-rule px-4 py-2.5">
        <span className="text-[13px] font-semibold text-paper">Blast radius</span>
        {thread ? <span className="ident truncate text-[12px] text-paper-3">{thread.target}</span> : null}
        {thread?.kev ? (
          <span className="ml-auto">
            <Tag kind="kev" />
          </span>
        ) : null}
      </div>
      {children}
    </figure>
  );
}

export function ThreadTrace({ thread }: { thread: Thread | null }) {
  if (!thread) {
    return (
      <Frame thread={null}>
        <p className="px-4 py-10 text-[13.5px] text-paper-2">
          The engine is not answering, so there is no live path to draw. Start it and reload.
        </p>
      </Frame>
    );
  }

  const steps = [
    { key: "app", name: thread.app.name, version: "", note: `Application ${thread.app.id}`, depth: "app" },
    ...thread.labels.map((label, i) => ({
      key: `${label}-${i}`,
      ...split(label),
      note: i === 0 ? "Declared in its SBOM" : `Pulled in by ${split(thread.labels[i - 1]).name}`,
      depth: `depth ${i}`,
    })),
  ];
  const last = steps.length - 1;

  return (
    <Frame thread={thread}>
      <ol className="relative px-4 pt-3 pb-2" aria-label={`Dependency path from ${thread.app.name} to ${thread.target}`}>
        <svg aria-hidden className="absolute top-[30px] bottom-[34px] left-[25px] h-[calc(100%-64px)] w-[2px]" viewBox="0 0 2 100" preserveAspectRatio="none">
          <line x1="1" y1="0" x2="1" y2="100" stroke="var(--rule-strong)" strokeWidth="2" vectorEffect="non-scaling-stroke" />
          <line
            x1="1"
            y1="0"
            x2="1"
            y2="100"
            stroke="var(--sev-4)"
            strokeWidth="2"
            vectorEffect="non-scaling-stroke"
            strokeDasharray="100"
            className="thread-sweep"
            style={{ ["--thread-len" as string]: "100" }}
          />
        </svg>
        {steps.map((s, i) => (
          <li key={s.key} className="thread-reveal relative flex items-start gap-3 py-2" style={{ animationDelay: `${200 + i * 180}ms` }}>
            <span className="relative z-10 mt-[3px] grid h-[14px] w-[20px] shrink-0 place-items-center bg-slab">
              {i === last ? (
                <SeverityGlyph severity="critical" size={12} />
              ) : (
                <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden>
                  <circle cx="5" cy="5" r="3.6" fill="var(--slab)" stroke="var(--rule-strong)" strokeWidth="1.6" />
                </svg>
              )}
            </span>
            <span className="min-w-0 flex-1">
              <span className={`${i === 0 ? "font-semibold" : "ident"} block truncate text-[13.5px] text-paper`}>
                {s.name}
                {s.version ? <span className="ml-1.5 text-paper-2">{s.version}</span> : null}
              </span>
              <span className="block text-[12px] text-paper-3">{s.note}</span>
            </span>
            <span className="tabular shrink-0 pt-0.5 text-[12px] text-paper-3">{s.depth}</span>
          </li>
        ))}
      </ol>
      <figcaption className="space-y-1 border-t border-rule px-4 py-3 text-[12.5px] text-paper-2">
        {thread.cve ? (
          <p>
            <span className="ident text-paper">{thread.cve}</span>
            {thread.cvss != null ? `, CVSS ${thread.cvss.toFixed(1)}` : ""}
            {thread.epss != null ? `, EPSS ${(thread.epss * 100).toFixed(1)}%` : ""}
          </p>
        ) : null}
        <p>
          Reaches {thread.reach.length} {thread.reach.length === 1 ? "application" : "applications"}:{" "}
          <span className="text-paper">{thread.reach.join(", ")}</span>
        </p>
      </figcaption>
    </Frame>
  );
}
