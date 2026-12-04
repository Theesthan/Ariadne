"use client";
/** The copilot lives in a dock now, not a page: a pill at bottom-centre of every view opens a
 *  glass sheet with the agent. It answers (tool-calling agent over the engine) and it ACTS:
 *  "take me to the report", "detonate log4j-core", "open payments-api" execute as navigation,
 *  streamed back as action events from the deterministic intent layer. */
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { API_BASE, api, type AiStatus } from "@/lib/api";
import { gsap, reduced } from "@/lib/motion";

const BASE = API_BASE;

/** Questions that need a model to phrase an answer. */
const ASK_SUGGESTIONS = [
  "What should I patch first?",
  "Which apps are exposed to KEV vulnerabilities?",
];

/** Deterministic intents. These are resolved by the engine's intent layer, so they keep working
 *  with the model surface paused: navigation is not AI. */
const ACTION_SUGGESTIONS = ["Detonate log4j-core", "Take me to the report", "Open payments-api"];

type ToolCall = { name: string; args: Record<string, unknown> };
type Turn = {
  q: string;
  a: string;
  tools: ToolCall[];
  action?: string;
  done: boolean;
  cached?: boolean;
  cost?: number;
  paused?: boolean;
  detail?: string;
};

export function CopilotDock() {
  const [open, setOpen] = useState(false);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [q, setQ] = useState("");
  const [busy, setBusy] = useState(false);
  const [ai, setAi] = useState<AiStatus | null>(null);
  const sheet = useRef<HTMLDivElement>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const router = useRouter();
  const pathname = usePathname();

  // navigating away (including our own action redirects) closes the sheet: it must never
  // sit open over the page it just took you to
  useEffect(() => {
    setOpen((wasOpen) => (wasOpen ? false : wasOpen));
  }, [pathname]);

  // esc closes from anywhere in the sheet
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  // ⌘K and any other surface can hand the dock a question
  useEffect(() => {
    const onAsk = (e: Event) => {
      const question = (e as CustomEvent<string>).detail;
      setOpen(true);
      if (question) setTimeout(() => ask(question), 60);
    };
    window.addEventListener("ariadne-ask", onAsk);
    return () => window.removeEventListener("ariadne-ask", onAsk);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // which brain is answering. Asked once on mount, because the pill itself has to say so before
  // anyone clicks it: finding out the AI is paused after typing a question is a worse experience.
  useEffect(() => {
    let live = true;
    api
      .aiStatus()
      .then((s) => live && setAi(s))
      .catch(() => live && setAi(null));
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    requestAnimationFrame(() => input.current?.focus());
    if (!reduced() && sheet.current) {
      gsap.fromTo(
        sheet.current,
        { y: 26, opacity: 0, scale: 0.985 },
        { y: 0, opacity: 1, scale: 1, duration: 0.26, ease: "power3.out" }
      );
    }
  }, [open]);

  function patch(fn: (t: Turn) => Turn) {
    setTurns((ts) => {
      const next = [...ts];
      next[next.length - 1] = fn(next[next.length - 1]);
      return next;
    });
    requestAnimationFrame(() => scroller.current?.scrollTo({ top: scroller.current.scrollHeight }));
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
          let ev: {
            type: string;
            text?: string;
            name?: string;
            href?: string;
            args?: Record<string, unknown>;
            cached?: boolean;
            cost_usd?: number;
            message?: string;
            detail?: string;
          };
          try {
            ev = JSON.parse(line);
          } catch {
            continue;
          }
          if (ev.type === "tool") patch((t) => ({ ...t, tools: [...t.tools, { name: ev.name!, args: ev.args ?? {} }] }));
          else if (ev.type === "text") patch((t) => ({ ...t, a: t.a + ev.text }));
          else if (ev.type === "action" && ev.href) {
            const href = ev.href;
            patch((t) => ({ ...t, action: href }));
            setTimeout(() => router.push(href), 420); // let the reply land, then move
          } else if (ev.type === "paused") {
            patch((t) => ({ ...t, paused: true, a: ev.message ?? "", detail: ev.detail, done: true }));
          } else if (ev.type === "done") patch((t) => ({ ...t, done: true, cached: ev.cached, cost: ev.cost_usd }));
        }
      }
    } catch {
      patch((t) => ({ ...t, a: "Engine unreachable.", done: true }));
    } finally {
      setBusy(false);
    }
  }

  // The model surface being off is a state of the deployment, not a failure of the request.
  const paused = ai?.state === "paused" || ai?.posture?.ai_paused === true;
  const pillColor = paused ? "var(--sev-medium)" : "var(--sev-critical)";

  return (
    <>
      {/* the pill: bottom centre, every page */}
      <button
        onClick={() => setOpen((v) => !v)}
        aria-label={paused ? "Ariadne copilot, AI paused" : "Ask Ariadne"}
        className="glass fixed bottom-5 left-1/2 z-[70] flex -translate-x-1/2 items-center gap-2.5 rounded-full px-5 py-3 transition-transform hover:scale-[1.04]"
        data-cursor="ASK"
      >
        <span
          className="live-dot relative h-2 w-2 rounded-full"
          style={{ background: pillColor, color: pillColor }}
        />
        <span className="num text-[12.5px] uppercase tracking-[0.18em] text-text">
          {paused ? "Ariadne · AI paused" : "Ask Ariadne"}
        </span>
      </button>

      {open && (
        <div
          className="fixed inset-0 z-[75] flex items-end justify-center bg-canvas/45 px-4 pb-24 backdrop-blur-[2px]"
          onClick={() => setOpen(false)}
        >
          <div
            ref={sheet}
            onClick={(e) => e.stopPropagation()}
            className="glass flex max-h-[68vh] w-full max-w-2xl flex-col overflow-hidden"
            role="dialog"
            aria-label="Ariadne copilot"
          >
            <div className="flex items-center gap-3 border-b border-hairline/70 px-5 py-3.5">
              <span className="num text-[12px] uppercase tracking-[0.2em] text-muted">Ariadne · agent</span>
              {paused ? (
                <span
                  className="num ml-auto flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10.5px] uppercase tracking-[0.14em]"
                  style={{
                    borderColor: "color-mix(in srgb, var(--sev-medium) 45%, transparent)",
                    color: "var(--sev-medium)",
                  }}
                  title={ai?.detail ?? undefined}
                >
                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: "var(--sev-medium)" }} />
                  AI paused
                </span>
              ) : (
                <span className="num ml-auto text-[11px] text-muted/70">answers · navigates · detonates</span>
              )}
              <button
                onClick={() => setOpen(false)}
                aria-label="Close"
                className="num rounded px-2 py-0.5 text-[12px] text-muted transition-colors hover:text-text"
              >
                esc
              </button>
            </div>

            <div ref={scroller} className="fade-y min-h-[180px] flex-1 overflow-y-auto px-5 py-4">
              {turns.length === 0 && (
                <div className="flex flex-col gap-3">
                  {paused ? (
                    <div
                      className="rounded-lg border px-3.5 py-3"
                      style={{
                        borderColor: "color-mix(in srgb, var(--sev-medium) 35%, transparent)",
                        background: "color-mix(in srgb, var(--sev-medium) 7%, transparent)",
                      }}
                      role="status"
                    >
                      <p className="num text-[12px] uppercase tracking-[0.14em]" style={{ color: "var(--sev-medium)" }}>
                        {ai?.message ?? "AI is currently paused due to payment errors."}
                      </p>
                      <p className="mt-2 text-[13px] leading-relaxed text-muted">
                        {ai?.detail ??
                          "Question answering is unavailable on this deployment. Every number, finding, path and score comes from the deterministic engine and is unaffected."}
                      </p>
                    </div>
                  ) : (
                    <p className="text-[13.5px] leading-relaxed text-muted">
                      Ask about the analysis, or tell it to do something: it queries the engine for
                      answers and executes navigation itself. It never invents a number.
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    {(paused ? ACTION_SUGGESTIONS : [...ASK_SUGGESTIONS, ...ACTION_SUGGESTIONS]).map((s) => (
                      <button
                        key={s}
                        onClick={() => ask(s)}
                        disabled={busy}
                        className="rounded-full border border-hairline px-3 py-1.5 text-[12.5px] text-muted transition-colors hover:border-accent hover:text-text disabled:opacity-40"
                      >
                        {s}
                      </button>
                    ))}
                  </div>
                  {paused && (
                    <p className="num text-[11px] text-muted/60">
                      These still work: navigation is deterministic intent matching, not a model.
                    </p>
                  )}
                </div>
              )}

              <div className="flex flex-col gap-4">
                {turns.map((t, i) => (
                  <div key={i}>
                    <p className="text-[13.5px] font-medium">{t.q}</p>
                    {t.tools.map((tool, j) => (
                      <p key={j} className="num mt-1 text-[11px] text-muted/80">
                        <span style={{ color: "var(--accent)" }}>→ {tool.name}</span>
                        {Object.keys(tool.args).length > 0 && (
                          <span className="text-muted/60">
                            {" ("}
                            {Object.entries(tool.args).map(([k, v]) => `${k}=${v}`).join(", ")}
                            {")"}
                          </span>
                        )}
                      </p>
                    ))}
                    {!t.done && t.a === "" && (
                      <p className="mt-1.5 text-[13px] text-muted">
                        <span
                          className="live-dot relative mr-2 inline-block h-1.5 w-1.5 rounded-full align-middle"
                          style={{ background: "var(--accent)", color: "var(--accent)" }}
                        />
                        working…
                      </p>
                    )}
                    {t.a && t.paused && (
                      <div
                        className="mt-1.5 rounded-lg border px-3.5 py-3"
                        style={{
                          borderColor: "color-mix(in srgb, var(--sev-medium) 35%, transparent)",
                          background: "color-mix(in srgb, var(--sev-medium) 7%, transparent)",
                        }}
                        role="status"
                      >
                        <p
                          className="num text-[12px] uppercase tracking-[0.14em]"
                          style={{ color: "var(--sev-medium)" }}
                        >
                          {t.a}
                        </p>
                        {t.detail && <p className="mt-2 text-[13px] leading-relaxed text-muted">{t.detail}</p>}
                      </div>
                    )}
                    {t.a && !t.paused && (
                      <pre className="mt-1.5 whitespace-pre-wrap font-sans text-[13.5px] leading-relaxed text-muted">{t.a}</pre>
                    )}
                    {t.action && (
                      <p className="num mt-1.5 text-[11.5px]" style={{ color: "var(--accent)" }}>
                        ⇥ {t.action}
                      </p>
                    )}
                    {t.done && !t.action && (
                      <p className="mt-1 text-[10px] uppercase tracking-wider text-muted/50">
                        {t.paused
                          ? "model surface paused · graded numbers unaffected"
                          : t.cached
                            ? "cached"
                            : t.cost
                              ? `${t.tools.length} tool call${t.tools.length === 1 ? "" : "s"} · $${t.cost.toFixed(3)}`
                              : "grounded · no model"}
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
              className="flex gap-2 border-t border-hairline/70 px-4 py-3"
            >
              <input
                ref={input}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={
                  paused
                    ? "AI paused · try “take me to…”, “detonate…”, “open…”"
                    : "Ask, or say “take me to…”, “detonate…”, “open…”"
                }
                className="num flex-1 rounded-md border border-hairline bg-canvas/40 px-3 py-2.5 text-[14px] outline-none placeholder:text-muted/50"
              />
              <button
                type="submit"
                disabled={busy || !q.trim()}
                className="rounded-md border border-hairline bg-raised px-4 py-2 text-[12px] uppercase tracking-wider text-muted transition-colors hover:border-accent hover:text-text disabled:opacity-40"
              >
                {busy ? "…" : "Send"}
              </button>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
