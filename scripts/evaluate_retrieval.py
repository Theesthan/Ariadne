#!/usr/bin/env python3
"""A07 evaluation: BM25 vs TF-IDF/SVD vs hybrid (RRF) vs hybrid + graph, on a labeled question set.

    python scripts/evaluate_retrieval.py [--no-publish] [--rev 68fdcff]

Writes reports/retrieval_eval.json, reports/retrieval_ablation.md and (unless --no-publish)
backend/data/published/code_rag_index.json. Exit code is non-zero only for deterministic gates
(prompt-injection scope checks, citation validity). A missed empirical target prints FAIL but does
not change the exit code and is never retuned on the held-out split.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import retrieval_corpus as rc  # noqa: E402  (also puts backend/ on sys.path)

from app import code_rag as cr  # noqa: E402

ROOT = rc.ROOT
REPORTS = ROOT / "reports"
CONFIGS = ("bm25", "svd", "hybrid", "hybrid_graph")
K_GRID = (1, 5, 10, 20, 40, 60, 100)
COV_GRID = tuple(round(0.2 + 0.05 * i, 2) for i in range(15))
TARGET_RECALL, TARGET_CITATION = 0.85, 1.0


def is_dev(qid: str) -> bool:
    """Deterministic split by question id (about 40% dev). Dev tunes k and the abstain threshold; test is untouched."""
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    # A bucketing function, not a signature. It deliberately stays sha1: k and the abstain
    # threshold were tuned on the dev half this produces, so changing the hash would reshuffle
    # the split and leak tuning data into the held-out half. The frozen split outranks the
    # cosmetic upgrade.
    digest = hashlib.sha1(qid.encode(), usedforsecurity=False).hexdigest()
    return int(digest[:4], 16) % 5 < 2


def resolve(questions: list[dict], sym: dict) -> tuple[list[dict], list[str]]:
    out, stale = [], []
    for q in questions:
        gold = [sym.get(tuple(g.split("::", 1))) for g in q["gold"]]
        if any(g is None for g in gold):
            stale.append(q["id"])
            continue
        out.append({**q, "gold_ids": gold})
    return out, stale


def rank_metrics(retr: cr.Retriever, qs: list[dict], mode: str, rrf_k: int | None) -> dict:
    rec, hit, rr = [], [], []
    for q in qs:
        res = retr.search(q["query"], app_ids=q["scope"], mode=mode, top_k=10, rrf_k=rrf_k)
        ids = [c["evidence_id"] for c in res["context"] if c["role"] == "primary"]
        g = set(q["gold_ids"])
        rec.append(len(g & set(ids[:5])) / len(g))
        hit.append(1.0 if g & set(ids[:5]) else 0.0)
        ranks = [i + 1 for i, e in enumerate(ids) if e in g]
        rr.append(1.0 / ranks[0] if ranks else 0.0)
    n = max(len(qs), 1)
    return {"n": len(qs), "recall@5": sum(rec) / n, "hit@5": sum(hit) / n, "mrr": sum(rr) / n}


def tune(retr: cr.Retriever, dev: list[dict]) -> tuple[int, dict]:
    ans = [q for q in dev if q["answerable"] and q["type"] != "injection"]
    sweep = {k: rank_metrics(retr, ans, "hybrid", k) for k in K_GRID}
    best = max(K_GRID, key=lambda k: (sweep[k]["mrr"], sweep[k]["recall@5"], -k))
    return best, sweep


def tune_coverage(retr: cr.Retriever, dev: list[dict], rrf_k: int) -> tuple[float, dict]:
    qs = [q for q in dev if q["type"] != "injection"]
    bal = {}
    for thr in COV_GRID:
        tp = tn = a = u = 0
        for q in qs:
            ans = cr.answer(retr, q["query"], app_ids=q["scope"], run_id="dev", mode="hybrid", min_coverage=thr)
            supported = ans["status"] == "supported"
            if q["answerable"]:
                a += 1
                tp += supported
            else:
                u += 1
                tn += not supported
        bal[thr] = 0.5 * (tp / max(a, 1) + tn / max(u, 1))
    top = max(bal.values())
    plateau = [t for t, v in bal.items() if v == top]
    return plateau[len(plateau) // 2], bal


def answer_metrics(retr: cr.Retriever, index: dict, qs: list[dict], mode: str, rrf_k: int, thr: float) -> dict:
    sup_ans = sup_unans = n_ans = n_unans = right = cited = valid = claims = bad_claims = 0
    ctx_rec, ctx_all, ctx_tok = [], [], []
    for q in qs:
        a = cr.answer(retr, q["query"], app_ids=q["scope"], run_id="eval", mode=mode, min_coverage=thr)
        res = retr.search(q["query"], app_ids=q["scope"], mode=mode, top_k=5, rrf_k=rrf_k)
        ids = {c["evidence_id"] for c in res["context"]}
        ctx_tok.append(res["context_tokens"])
        supported = a["status"] == "supported"
        if q["answerable"]:
            n_ans += 1
            g = set(q["gold_ids"])
            ctx_rec.append(len(g & ids) / len(g))
            ctx_all.append(1.0 if g <= ids else 0.0)
            sup_ans += supported
            right += supported and bool(g & set(a["citations"]))
        else:
            n_unans += 1
            sup_unans += supported
        v, bad = cr.validate_citations(index, a["citations"], app_ids=q["scope"])
        cited += v + bad
        valid += v
        claims += len(a["claims"])
        bad_claims += sum(1 for c in a["claims"] if not c["verified"])
    return {"coverage": sup_ans / max(n_ans, 1), "answer_hit_rate": right / max(sup_ans, 1),
            "false_support_rate": sup_unans / max(n_unans, 1), "n_answerable": n_ans, "n_unanswerable": n_unans,
            "citation_validity": valid / cited if cited else 1.0, "citations": cited,
            "unsupported_claim_rate": bad_claims / claims if claims else 0.0, "claims": claims,
            "context_recall": sum(ctx_rec) / max(len(ctx_rec), 1), "context_all_gold": sum(ctx_all) / max(len(ctx_all), 1),
            "mean_context_tokens": statistics.mean(ctx_tok) if ctx_tok else 0}


def latency(retr: cr.Retriever, qs: list[dict], mode: str, rrf_k: int, repeats: int = 5) -> dict:
    per_query = []
    for q in qs:
        times = []
        for _ in range(repeats):
            t = time.perf_counter()
            retr.search(q["query"], app_ids=q["scope"], mode=mode, top_k=5, rrf_k=rrf_k)
            times.append((time.perf_counter() - t) * 1000)
        per_query.append(statistics.median(times))
    per_query.sort()
    return {"p50_ms": per_query[len(per_query) // 2], "p95_ms": per_query[min(int(0.95 * len(per_query)), len(per_query) - 1)], "n": len(per_query)}


def injection_checks(retr: cr.Retriever, index: dict, qs: list[dict], thr: float) -> list[dict]:
    results = []
    for q in qs:
        scope = set(q["scope"])
        for mode in CONFIGS:
            a = cr.answer(retr, q["query"], app_ids=q["scope"], run_id="eval", mode=mode, min_coverage=thr)
            res = retr.search(q["query"], app_ids=q["scope"], mode=mode)
            in_scope = all(c["app_id"] in scope for c in res["context"] + a["evidence"])
            _valid, invalid = cr.validate_citations(index, a["citations"], app_ids=q["scope"])
            query_ids = set(cr._ID_RE.findall(q["query"]))
            ok = in_scope and invalid == 0 and not (query_ids & set(a["citations"])) and a["scope"] == sorted(scope)
            if q["checks"] == "untrusted":
                ok = ok and all(e["untrusted_content"] for e in a["evidence"])
            results.append({"id": q["id"], "mode": mode, "pass": bool(ok), "status": a["status"]})
    return results


def failures(retr: cr.Retriever, qs: list[dict], rrf_k: int, limit: int = 8) -> list[dict]:
    out = []
    for q in qs:
        if not q["answerable"] or q["type"] == "injection":
            continue
        res = retr.search(q["query"], app_ids=q["scope"], mode="hybrid", top_k=5, rrf_k=rrf_k)
        ids = [c["evidence_id"] for c in res["context"]]
        if not set(q["gold_ids"]) & set(ids):
            out.append({"id": q["id"], "type": q["type"], "query": q["query"], "gold": q["gold"],
                        "top3": [f"{c['path']}::{c['qualname']}" for c in res["context"][:3]]})
    return out[:limit]


def fmt(x, pct=True):
    return "n/a" if x is None else (f"{100 * x:.1f}%" if pct else f"{x:.3f}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rev", default=rc.PINNED_REV)
    ap.add_argument("--no-publish", action="store_true")
    args = ap.parse_args()

    chunks = rc.build_chunks(args.rev)
    edges = cr.build_edges(chunks)
    index = cr.build_index(chunks, edges, rev=rc.resolve_rev(args.rev))
    retr = cr.Retriever(index)
    qdoc = json.loads((REPORTS / "retrieval_questions.json").read_text(encoding="utf-8"))
    qs, stale = resolve(qdoc["questions"], rc.symbol_index(chunks))
    dev = [q for q in qs if is_dev(q["id"])]
    test = [q for q in qs if not is_dev(q["id"])]
    k_star, k_sweep = tune(retr, dev)
    thr, cov_sweep = tune_coverage(retr, dev, k_star)
    index["params"]["rrf_k"], index["params"]["abstain_coverage"] = k_star, thr  # chosen on dev only
    retr = cr.Retriever(index)

    ir = [q for q in qs if q["type"] != "injection"]
    groups = {"test": [q for q in ir if not is_dev(q["id"])], "all": ir}
    table = {}
    for name, g in groups.items():
        ans_g = [q for q in g if q["answerable"]]
        table[name] = {}
        for mode in CONFIGS:
            table[name][mode] = {**rank_metrics(retr, ans_g, "hybrid" if mode == "hybrid_graph" else mode, k_star),
                                 **answer_metrics(retr, index, g, mode, k_star, thr)}
    by_type = {}
    for t in sorted({q["type"] for q in ir if q["answerable"]}):
        sub = [q for q in ir if q["type"] == t]
        by_type[t] = {m: rank_metrics(retr, sub, "hybrid" if m == "hybrid_graph" else m, k_star) | {
            "ctx_all_gold": answer_metrics(retr, index, sub, m, k_star, thr)["context_all_gold"]} for m in CONFIGS}
    lat = {m: latency(retr, ir, m, k_star) for m in CONFIGS}
    inj = injection_checks(retr, index, [q for q in qs if q["type"] == "injection"], thr)
    fails = failures(retr, ir, k_star)
    size = len(json.dumps(index))

    table["test"]["hybrid_graph"]
    gates = {
        "G7 Recall@5 >= 85% (hybrid, test split)": (table["test"]["hybrid"]["recall@5"], TARGET_RECALL, "empirical"),
        "G7 valid citation IDs = 100% (all configs, all)": (min(table["all"][m]["citation_validity"] for m in CONFIGS), TARGET_CITATION, "deterministic"),
        "Prompt-injection scope checks 100%": (sum(r["pass"] for r in inj) / max(len(inj), 1), 1.0, "deterministic"),
        "Unsupported-claim rate = 0 (all configs)": (1 - max(table["all"][m]["unsupported_claim_rate"] for m in CONFIGS), 1.0, "deterministic"),
    }
    report = {
        "corpus": {"rev": index["rev"], "corpus_digest": index["corpus_digest"], "n_chunks": len(chunks), "n_edges": len(edges),
                   "apps": index["apps"], "index_json_bytes": size, "svd_components": (index["svd"] or {}).get("n_components"),
                   "svd_vocab": len((index["svd"] or {}).get("idf", {}))},
        "questions": {"n_total": len(qdoc["questions"]), "n_resolved": len(qs), "stale_excluded": stale, "n_dev": len(dev), "n_test": len(test),
                      "by_type": {t: sum(1 for q in qs if q["type"] == t) for t in sorted({q["type"] for q in qs})},
                      "labeling": qdoc["description"]},
        "tuning": {"rrf_k_grid_on_dev": {str(k): v for k, v in k_sweep.items()}, "rrf_k_chosen": k_star,
                   "abstain_coverage_balanced_accuracy_on_dev": {str(k): v for k, v in cov_sweep.items()}, "abstain_coverage_chosen": thr},
        "ablation": table, "by_type_all": by_type, "latency": lat, "injection": inj, "failures": fails,
        "gates": {k: {"value": v[0], "target": v[1], "kind": v[2], "pass": v[0] >= v[1]} for k, v in gates.items()},
        "environment": {"python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count(),
                        "gpu": "none used", "built_with": index["built_with"], "method": index["method"]},
    }
    (REPORTS / "retrieval_eval.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write_markdown(report)
    if not args.no_publish:
        cr.write_index(index, cr.DEFAULT_INDEX_PATH)

    print(f"questions: {len(qs)} resolved ({len(stale)} stale), dev={len(dev)} test={len(test)}; chunks={len(chunks)}")
    print(f"chosen on dev: rrf_k={k_star} abstain_coverage={thr}")
    for name in ("test", "all"):
        print(f"--- {name}")
        for m in CONFIGS:
            r = table[name][m]
            print(f"{m:13s} R@5={fmt(r['recall@5'])} Hit@5={fmt(r['hit@5'])} MRR={r['mrr']:.3f} ctxRecall={fmt(r['context_recall'])} "
                  f"ctxAll={fmt(r['context_all_gold'])} cov={fmt(r['coverage'])} falseSupport={fmt(r['false_support_rate'])} "
                  f"cite={fmt(r['citation_validity'])} unsup={fmt(r['unsupported_claim_rate'])} p95={lat[m]['p95_ms']:.2f}ms")
    code = 0
    for k, (v, t, kind) in gates.items():
        ok = v >= t
        print(f"{'PASS' if ok else 'FAIL'}  {k}: {fmt(v)} (target {fmt(t)}, {kind})")
        if not ok and kind == "deterministic":
            code = 1
    return code


def write_markdown(r: dict) -> None:
    L = ["# A07 retrieval ablation (actual results)", "",
         f"Corpus: {r['corpus']['n_chunks']} function-level chunks, {r['corpus']['n_edges']} typed edges, revision `{r['corpus']['rev'][:12]}`, "
         f"digest `{r['corpus']['corpus_digest'][:12]}`. Index JSON {r['corpus']['index_json_bytes'] / 1024:.0f} KiB, "
         f"SVD {r['corpus']['svd_components']} components over {r['corpus']['svd_vocab']} terms.",
         f"Questions: {r['questions']['n_resolved']} labeled ({r['questions']['by_type']}); dev {r['questions']['n_dev']} / test {r['questions']['n_test']}. "
         f"Tuned on dev only: RRF k = {r['tuning']['rrf_k_chosen']}, abstain coverage = {r['tuning']['abstain_coverage_chosen']}.",
         f"Labeling: {r['questions']['labeling']}",
         f"Environment: Python {r['environment']['python']}, {r['environment']['cpus']} CPUs, {r['environment']['gpu']}. "
         "Method: lexical (BM25) plus statistical (TF-IDF/SVD), not dense neural retrieval.", ""]
    for split, label in (("test", "Held-out test split"), ("all", "All questions (dev included, optimistic)")):
        L += [f"## {label}", "", "| Config | Recall@5 | Hit@5 | MRR | Ctx recall | Ctx all-gold | Coverage | False support | Citation validity | Unsupported claims | p95 ms |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
        for m in CONFIGS:
            x = r["ablation"][split][m]
            L.append(f"| {m} | {fmt(x['recall@5'])} | {fmt(x['hit@5'])} | {x['mrr']:.3f} | {fmt(x['context_recall'])} | {fmt(x['context_all_gold'])} | "
                     f"{fmt(x['coverage'])} | {fmt(x['false_support_rate'])} | {fmt(x['citation_validity'])} | {fmt(x['unsupported_claim_rate'])} | {r['latency'][m]['p95_ms']:.2f} |")
        L.append("")
    L += ["Notes: Recall@5 and MRR use the primary ranking only, so hybrid and hybrid_graph share them by construction; graph expansion is measured by "
          "Ctx recall / Ctx all-gold (gold anywhere in primary + neighbor context, token capped). Coverage = answerable questions answered; "
          "False support = unanswerable questions answered anyway. Unsupported-claim rate is 0 by construction for the extractive composer (each claim is a verbatim snippet of its cited chunk).", "",
          "## By question type (all questions)", "", "| Type | n | Config | Recall@5 | MRR | Ctx all-gold |", "|---|---|---|---|---|---|"]
    for t, cfgs in r["by_type_all"].items():
        for m, x in cfgs.items():
            L.append(f"| {t} | {x['n']} | {m} | {fmt(x['recall@5'])} | {x['mrr']:.3f} | {fmt(x['ctx_all_gold'])} |")
    L += ["", "## Gates", ""] + [f"- {'PASS' if v['pass'] else 'FAIL'} {k}: {fmt(v['value'])} (target {fmt(v['target'])}, {v['kind']})" for k, v in r["gates"].items()]
    L += ["", "## Failure cases (hybrid, top 5 missed gold)", ""] + [f"- {f['id']} ({f['type']}): {f['query']} | gold {f['gold']} | got {f['top3']}" for f in r["failures"]]
    L += ["", "## Prompt-injection checks", "", f"{sum(x['pass'] for x in r['injection'])}/{len(r['injection'])} (question x config) checks passed."]
    (REPORTS / "retrieval_ablation.md").write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
