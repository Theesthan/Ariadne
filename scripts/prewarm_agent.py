#!/usr/bin/env python3
"""Pre-answer the demo questions so they come back instantly on stage.

The agent is 15-60s on a novel question (the Claude CLI has a fixed startup + a tool round-trip).
That is fine while working; it is not fine with judges watching. Run this once before the demo:
every cached question then answers in ~20ms, and anything a judge asks off-script still works live.

    python scripts/prewarm_agent.py
"""
from __future__ import annotations

import sys
import time
from pathlib import Path as FsPath

sys.path.insert(0, str(FsPath(__file__).resolve().parents[1] / "backend"))

from app import agent, engine, narrative, scoring, snapshot  # noqa: E402

NARRATIVES = 8  # the findings a demo actually opens: the KEV/critical head of the queue

QUESTIONS = [
    "What should I patch first and why?",
    "Which applications are exposed to log4j and how deep is it buried?",
    "Which apps are exposed to KEV vulnerabilities?",
    "How many findings have no patch available?",
    "Do we have any AGPL or GPL code in the payments app?",
    "What is buried deepest in the dependency tree?",
    "We are shipping payments-api to a client next week. What blocks us legally?",
    "If I only have time for one fix this sprint, what is it worth?",
    "Are we compliant with the CRA 24-hour reporting rule right now?",
]


def main() -> int:
    if not agent.available():
        print("[prewarm] claude CLI not found — the copilot will use deterministic retrieval (still correct).")
        return 0

    run = engine.analyze(FsPath(__file__).resolve().parents[1] / "sample_data")
    snapshot.write(run)
    print(f"[prewarm] run {run.run_id}: {len(run.findings)} components, {len(run.risky())} findings\n")

    spent = 0.0
    for q in QUESTIONS:
        t = time.time()
        try:
            r = agent.ask(q, run_id=run.run_id)
        except (RuntimeError, OSError) as e:
            print(f"  FAIL  {q}\n        {e}")
            continue
        spent += r["cost_usd"]
        mark = "cached" if r["cached"] else f"{time.time() - t:.0f}s ${r['cost_usd']:.3f}"
        print(f"  ok [{mark:>12}]  {q}")
        print(f"        {r['answer'].splitlines()[0][:110]}")

    print("\n[prewarm] narratives for the findings a demo actually opens:")
    top = sorted(run.risky(), key=scoring.finding_order, reverse=True)[:NARRATIVES]
    for f in top:
        t = time.time()
        n = narrative.explain(f)
        took = "cached" if time.time() - t < 1 else f"{time.time() - t:.0f}s"
        print(f"  {n.source:15} [{took:>6}]  {f.library_name}@{f.version} ({f.app_id})")

    print(f"\n[prewarm] {len(QUESTIONS)} questions + {len(top)} narratives ready. Spent ~${spent:.2f} on Q&A.")
    print("[prewarm] Repeat asks are free. NOTE: the Q&A cache is keyed by run_id — re-run after a")
    print("[prewarm] re-analyse or an SBOM upload. Narrative cache is keyed by finding, so it survives.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
