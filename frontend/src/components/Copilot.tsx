"use client";
import { useRef, useState } from "react";

const BASE = process.env.NEXT_PUBLIC_API ?? "http://127.0.0.1:8000";

const SUGGESTED = [
  "What should I patch first?",
  "Which apps are exposed to KEV vulnerabilities?",
  "Which apps are exposed to log4j?",
  "What's buried deepest in the tree?",
  "Any GPL in our proprietary apps?",
];

type Turn = { q: string; a: string };

/** ponytail: a fetch + ReadableStream reader is the whole SSE client. The Vercel AI SDK would be
 *  a dependency for 30 lines — and our stream is grounded text, not a tool-calling protocol. */
export function Copilot() {
  const [turns, setTurns] = useState<Turn[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  async function ask(question: string) {
    if (!question.trim() || busy) return;
    setBusy(true);
    setQ("");
    setTurns((t) => [...t, { q: question, a: "" }]);
    try {
      const res = await fetch(`${BASE}/api/copilot`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question }),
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
        for (const e of events) {
          const payload = e.replace(/^data: ?/, "");
          if (payload === "[DONE]") continue;
          const text = payload.replace(/\\n/g, "\n");
          setTurns((t) => {
            const next = [...t];
            next[next.length - 1] = { ...next[next.length - 1], a: next[next.length - 1].a + text };
            return next;
          });
          box.current?.scrollTo({ top: box.current.scrollHeight });
        }
      }
    } catch {
      setTurns((t) => {
        const next = [...t];
        next[next.length - 1] = { ...next[next.length - 1], a: "Engine unreachable." };
        return next;
      });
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

      <div ref={box} className="panel max-h-[52vh] min-h-[220px] overflow-y-auto p-4">
        {turns.length === 0 && (
          <p className="text-[13px] text-muted">
            Ask about the analysis. Every answer is retrieved from the deterministic engine — the model
            only phrases the facts, and with no model installed the copilot still answers.
          </p>
        )}
        <div className="flex flex-col gap-4">
          {turns.map((t, i) => (
            <div key={i}>
              <p className="text-[13px] font-medium">{t.q}</p>
              <pre className="num mt-1.5 whitespace-pre-wrap font-sans text-[13px] leading-relaxed text-muted">
                {t.a || "…"}
              </pre>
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
          placeholder="Ask the copilot…"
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
    </div>
  );
}
