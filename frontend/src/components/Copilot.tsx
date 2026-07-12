"use client";
import { useEffect, useRef, useState } from "react";

const BASE = process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000";

const SUGGESTED = [
  "What should I patch first and why?",
  "Which applications are exposed to log4j and how deep is it buried?",
  "We are shipping payments-api to a client next week. What blocks us legally?",
  "How many findings have no patch available?",
  "Are we compliant with the CRA 24-hour reporting rule right now?",
];

type ToolCall = { name: string; args: Record<string, unknown> };
type Turn = { q: string; a: string; tools: ToolCall[]; done: boolean; cached?: boolean; cost?: number };
type Status = { agent: { available: boolean; model: string; tools: string[]; cached_answers: number; spent_usd: number } };

/** The copilot is a tool-calling agent: it queries the engine's MCP tools and answers from what
 *  they return. Tool calls stream to the UI, so you watch it interrogate the data. */
export function Copilot({ initialQuestion }: { initialQuestion?: string }) {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<Status | null>(null);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    fetch(`${BASE}/api/ai/status`)
      .then((r) => r.json())
      .then(setStatus)
      .catch(() => undefined);
  }, []);

  // arriving from the command palette with a question — ask it immediately
  const asked = useRef(false);
  useEffect(() => {
    if (initialQuestion && !asked.current) {
      asked.current = true;
      ask(initialQuestion);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialQuestion]);

  function patch(fn: (t: Turn) => Turn) {
    setTurns((ts) => {
      const next = [...ts];
      next[next.length - 1] = fn(next[next.length - 1]);
      return next;
    });
    requestAnimationFrame(() => box.current?.scrollTo({ top: box.current.scrollHeight }));
  }

  async function ask(question: string) {
    if (!question.trim() || busy) return;
    setBusy(true);
    setQ("");
    setTurns((t) => [...t, { q: question, a: "", tools: [], done: false }]);
    try {
      const res = await fetch(`${BASE}/api/copilot`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question, mode: "auto" }),
      });
      const reader = res.body!.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const events = buf.split("\n\n");
        buf = events.pop() ?? "";
        for (const raw of events) {
          const line = raw.replace(/^data: ?/, "").trim();
          if (!line) continue;
          let ev: { type: string; text?: string; name?: string; args?: Record<string, unknown>; cached?: boolean; cost_usd?: number };
          try {
            ev = JSON.parse(line);
          } catch {
            continue;
          }
          if (ev.type === "tool") patch((t) => ({ ...t, tools: [...t.tools, { name: ev.name!, args: ev.args ?? {} }] }));
          else if (ev.type === "text") patch((t) => ({ ...t, a: t.a + ev.text }));
          else if (ev.type === "done") patch((t) => ({ ...t, done: true, cached: ev.cached, cost: ev.cost_usd }));
        }
      }
    } catch {
      patch((t) => ({ ...t, a: "Engine unreachable.", done: true }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap gap-2">
        {SUGGESTED.map((s) => (
          <button
            key={s}
            onClick={() => ask(s)}
            disabled={busy}
            className="rounded-full border border-hairline px-3 py-1.5 text-[12px] text-muted transition-colors hover:border-accent hover:text-text disabled:opacity-40"
          >
            {s}
          </button>
        ))}
      </div>

      <div ref={box} className="panel max-h-[54vh] min-h-[240px] overflow-y-auto p-4">
        {turns.length === 0 && (
          <p className="text-[13px] text-muted">
            Ask anything about the analysis. The agent calls the engine&apos;s tools —{" "}
            <span className="num">{status?.agent.tools.join(", ") ?? "…"}</span> — and answers only from what
            they return. It never computes a number itself.
          </p>
        )}
        <div className="flex flex-col gap-5">
          {turns.map((t, i) => (
            <div key={i}>
              <p className="text-[13px] font-medium">{t.q}</p>

              {t.tools.map((tool, j) => (
                <p key={j} className="num mt-1 text-[11px] text-muted/80">
                  <span style={{ color: "var(--accent)" }}>→ {tool.name}</span>
                  {Object.keys(tool.args).length > 0 && (
                    <span className="text-muted/60">
                      {" ("}
                      {Object.entries(tool.args)
                        .map(([k, v]) => `${k}=${v}`)
                        .join(", ")}
                      {")"}
                    </span>
                  )}
                </p>
              ))}

              {!t.done && t.a === "" && (
                <p className="mt-1.5 text-[13px] text-muted">
                  <span className="live-dot relative mr-2 inline-block h-1.5 w-1.5 rounded-full align-middle" style={{ background: "var(--accent)", color: "var(--accent)" }} />
                  querying the engine…
                </p>
              )}

              {t.a && (
                <pre className="mt-1.5 whitespace-pre-wrap font-sans text-[13px] leading-relaxed text-muted">
                  {t.a}
                </pre>
              )}

              {t.done && (
                <p className="mt-1 text-[10px] uppercase tracking-wider text-muted/50">
                  {t.cached
                    ? "cached"
                    : t.cost
                      ? `${t.tools.length} tool call${t.tools.length === 1 ? "" : "s"} · $${t.cost.toFixed(3)}`
                      : "grounded retrieval · no model"}
                </p>
              )}
            </div>
          ))}
        </div>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(q);
        }}
        className="flex gap-2"
      >
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Ask anything — it will query the engine to answer…"
          className="panel flex-1 px-3 py-2 text-sm outline-none placeholder:text-muted/60"
        />
        <button
          type="submit"
          disabled={busy || !q.trim()}
          className="rounded-md border border-hairline bg-raised px-4 py-2 text-[12px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text disabled:opacity-40"
        >
          {busy ? "…" : "Ask"}
        </button>
      </form>

      {status && (
        <p className="text-[11px] text-muted/70">
          {status.agent.available ? (
            <>
              agent: <span className="num">claude/{status.agent.model}</span> via your local subscription · no API key ·{" "}
              {status.agent.cached_answers} cached · ${status.agent.spent_usd.toFixed(2)} spent. Falls back to
              deterministic retrieval if the model is unavailable.
            </>
          ) : (
            <>No model available — answering from deterministic retrieval, which is always correct.</>
          )}
        </p>
      )}
    </div>
  );
}
