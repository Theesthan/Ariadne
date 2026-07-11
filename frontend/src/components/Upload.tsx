"use client";
import { useRouter } from "next/navigation";
import { useRef, useState } from "react";

const BASE = process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000";

type Result = { app_id: string; format: string; components: number; max_depth: number; findings: number; kev: number };

/** Drop a real CycloneDX/SPDX SBOM in and it runs through the same engine as the fixture. */
export function Upload() {
  const input = useRef<HTMLInputElement>(null);
  const router = useRouter();
  const [state, setState] = useState<{ busy: boolean; result?: Result; error?: string }>({ busy: false });

  async function send(file: File) {
    setState({ busy: true });
    const body = new FormData();
    body.append("file", file);
    try {
      const res = await fetch(`${BASE}/api/upload`, { method: "POST", body });
      const json = await res.json();
      if (!res.ok) throw new Error(json.detail ?? "upload failed");
      setState({ busy: false, result: json });
      router.refresh();
    } catch (e) {
      setState({ busy: false, error: e instanceof Error ? e.message : "upload failed" });
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-3">
      <input
        ref={input}
        type="file"
        accept=".json"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) send(f);
        }}
      />
      <button
        onClick={() => input.current?.click()}
        disabled={state.busy}
        className="rounded-md border border-hairline bg-raised px-3 py-2 text-[12px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text disabled:opacity-40"
      >
        {state.busy ? "analysing…" : "Upload SBOM"}
      </button>
      {state.result && (
        <span className="num text-[12px] text-muted">
          {state.result.format} · {state.result.components} components · depth {state.result.max_depth} ·{" "}
          <span style={{ color: "var(--sev-critical)" }}>{state.result.findings} findings</span>
          {state.result.kev > 0 && <span style={{ color: "var(--sev-critical)" }}> · {state.result.kev} KEV</span>}{" "}
          → <a className="text-accent hover:underline" href={`/apps/${state.result.app_id}`}>open</a>
        </span>
      )}
      {state.error && <span className="text-[12px]" style={{ color: "var(--sev-critical)" }}>{state.error}</span>}
    </div>
  );
}
