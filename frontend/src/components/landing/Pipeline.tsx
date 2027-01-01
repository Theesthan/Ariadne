import { Tag } from "@/components/ui/primitives";

/**
 * How it works, as the pipeline it is: one thread runs through four steps, and each step shows
 * what the engine actually did to the demo package. Every value comes from the engine's run. With
 * motion allowed, LandingMotion draws the thread with the scroll and plays each step once as the
 * thread reaches it; the markup below is the finished state.
 */
export type PipelineData = {
  purl: string;
  target: string;
  version: string;
  app: { name: string; score: number | null };
  hops: { name: string; version: string }[];
  cve: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  fix: { library: string; from: string; to: string; apps: number; findings: number } | null;
};

const plural = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

const Box = ({ children }: { children: React.ReactNode }) => (
  <div className="rounded-[var(--r-md)] border border-rule bg-ink p-4">{children}</div>
);

function Ingest({ d }: { d: PipelineData }) {
  return (
    <Box>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[12.5px]">
        <dt data-field className="text-paper-3">name</dt>
        <dd data-field className="ident text-paper">{d.target}</dd>
        <dt data-field className="text-paper-3">version</dt>
        <dd data-field className="ident text-paper">{d.version}</dd>
      </dl>
      <p className="mt-3 border-t border-rule pt-3 text-[12px] text-paper-3">Normalised to a package URL</p>
      <p className="mt-1 overflow-hidden">
        <span data-type className="ident block truncate text-[13px] text-paper" style={{ ["--chars" as string]: d.purl.length }}>
          {d.purl}
        </span>
      </p>
    </Box>
  );
}

function Resolve({ d }: { d: PipelineData }) {
  const rows = [
    { name: d.app.name, version: "", note: "application" },
    ...d.hops.map((h, i) => ({ ...h, note: i === 0 ? "declared" : `depth ${i}` })),
    { name: d.target, version: d.version, note: `depth ${d.hops.length}` },
  ];
  const last = rows.length - 1;
  return (
    <Box>
      <ol className="relative space-y-1.5">
        <span aria-hidden className="absolute top-2 bottom-2 left-[4px] w-px bg-rule-strong" />
        {rows.map((r, i) => (
          <li key={`${r.name}-${i}`} data-hop className="relative flex items-baseline gap-3 pl-5 text-[12.5px]">
            <span
              aria-hidden
              className={`absolute top-[5px] left-0 h-[9px] w-[9px] rounded-full border ${i === last ? "border-sev-4 bg-sev-4" : "border-rule-strong bg-ink"}`}
            />
            <span className={i === 0 ? "font-semibold text-paper" : "ident text-paper"}>{r.name}</span>
            {r.version ? <span className="ident text-paper-2">{r.version}</span> : null}
            <span className="ml-auto text-[12px] text-paper-3">{r.note}</span>
          </li>
        ))}
      </ol>
    </Box>
  );
}

function Match({ d }: { d: PipelineData }) {
  const chip = "inline-flex h-6 items-center rounded-[4px] border border-rule bg-slab px-2 text-[12px] text-paper";
  return (
    <Box>
      <p className="text-[12.5px]">
        <span className="ident text-paper">{d.target}</span> <span className="ident text-paper-2">{d.version}</span>
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        {d.cve ? (
          <span data-tag className={`${chip} ident`}>
            {d.cve}
          </span>
        ) : null}
        {d.cvss != null ? (
          <span data-tag className={chip}>
            {`CVSS ${d.cvss.toFixed(1)}`}
          </span>
        ) : null}
        {d.epss != null ? (
          <span data-tag className={chip}>
            {`EPSS ${(d.epss * 100).toFixed(1)}%`}
          </span>
        ) : null}
        {d.kev ? (
          <span data-tag className="inline-flex">
            <Tag kind="kev" />
          </span>
        ) : null}
      </div>
      <p className="mt-3 text-[12px] text-paper-3">Matched on package URL and version range, from offline snapshots</p>
    </Box>
  );
}

function Score({ d }: { d: PipelineData }) {
  return (
    <Box>
      {d.app.score != null ? (
        <div>
          <div className="flex items-baseline justify-between text-[12.5px]">
            <span className="font-semibold text-paper">{d.app.name}</span>
            <span className="tabular text-paper">{d.app.score.toFixed(1)}</span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slab-2" aria-hidden>
            <div data-bar className="h-full origin-left rounded-full bg-sev-4" style={{ width: `${Math.min(100, d.app.score)}%` }} />
          </div>
          <p className="mt-1.5 text-[12px] text-paper-3">Risk score out of 100</p>
        </div>
      ) : null}
      {d.fix ? (
        <div className="mt-4 border-t border-rule pt-3">
          <p className="text-[12.5px] text-paper">
            Upgrade <span className="ident">{d.fix.library}</span>{" "}
            <span className="relative inline-block">
              <span className="ident text-paper-3">{d.fix.from}</span>
              <span data-strike aria-hidden className="absolute inset-x-0 top-1/2 h-px origin-left bg-paper-3" />
            </span>{" "}
            to{" "}
            <span data-next className="ident font-semibold text-paper">
              {d.fix.to}
            </span>
          </p>
          <p className="mt-1 text-[12px] text-paper-3">
            Clears {plural(d.fix.findings, "finding")} in {plural(d.fix.apps, "application")}
          </p>
        </div>
      ) : null}
    </Box>
  );
}

const STAGES = [
  {
    key: "ingest",
    title: "Ingest the SBOM",
    body: "Read CycloneDX or SPDX bills of materials and normalise every component to a package URL.",
    Diagram: Ingest,
  },
  {
    key: "resolve",
    title: "Resolve the dependency graph",
    body: "Build the full graph, so every package a declared dependency pulled in has a known path back to the application.",
    Diagram: Resolve,
  },
  {
    key: "match",
    title: "Match advisories",
    body: "Match each component and version to advisories deterministically, then weigh them with EPSS, the CISA KEV catalogue and VEX, all from offline snapshots.",
    Diagram: Match,
  },
  {
    key: "score",
    title: "Score and plan fixes",
    body: "Score every application from those signals and order the upgrades by the risk each one removes.",
    Diagram: Score,
  },
] as const;

export function Pipeline({ data }: { data: PipelineData | null }) {
  return (
    <ol data-pipeline className="relative mt-10">
      <span data-pipeline-thread aria-hidden className="absolute top-3 bottom-3 left-[13px] w-[2px] bg-rule">
        <span data-draw className="absolute inset-0 origin-top bg-paper-3" />
      </span>
      {STAGES.map(({ key, title, body, Diagram }, i) => (
        <li
          key={key}
          data-stage={key}
          className="relative grid gap-5 pb-12 pl-12 last:pb-0 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:gap-10"
        >
          <span
            data-stage-dot
            className="tabular absolute top-0 left-0 grid h-7 w-7 place-items-center rounded-full border border-rule-strong bg-ink text-[12.5px] font-semibold text-paper"
          >
            {i + 1}
          </span>
          <div className="pt-0.5">
            <h3 className="text-[16px] font-semibold text-paper">{title}</h3>
            <p className="mt-1.5 max-w-[46ch] text-[14px] leading-relaxed text-paper-2">{body}</p>
          </div>
          {data ? <Diagram d={data} /> : null}
        </li>
      ))}
    </ol>
  );
}
