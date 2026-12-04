#!/usr/bin/env python3
"""Profile the dependency-graph pipeline on labeled SYNTHETIC graphs at 1k, 10k and 100k dependency nodes.

    python scripts/benchmark_graph.py [--sizes 1000 10000 100000] [--out reports/benchmark.md]

Each size runs in its own subprocess so peak RSS is clean. Stages: graph.build (existing), structural
features (pure-Python PageRank, SAMPLED betweenness with a fixed seed, DAG path counts: no full all-pairs
centrality), a digest-cached repeat, and engine.analyze_dataset up to --engine-max nodes. These are
synthetic graphs: no claim about real repositories. 100k is a characterization run, not a promise.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import subprocess
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

REPEATS = {1000: 5, 10000: 3, 100000: 1}


def peak_rss_mb() -> float | None:
    try:
        import resource  # POSIX
        kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return kb / (1024 * 1024) if sys.platform == "darwin" else kb / 1024
    except ImportError:
        pass
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return pmc.PeakWorkingSetSize / (1024 * 1024)
    return None


def synth_dataset(n: int, seed: int = 7):
    """Layered synthetic portfolio: ~1 app per 1000 deps, depth 0..5, ~1% dangling parents, ~2% vulnerable pins."""
    from app.ingestion import Dataset
    from app.models import Application, CVE, Dependency
    rnd = random.Random(seed)
    n_apps = max(1, n // 1000)
    apps = [Application(app_id=f"app-{i}", name=f"app-{i}", business_criticality="medium") for i in range(n_apps)]
    layers: dict[tuple[int, int], list[str]] = {}
    deps, cves = [], []
    for i in range(n):
        a = i % n_apps
        depth = 0 if i < n_apps * 8 else min(5, 1 + int(rnd.random() ** 1.5 * 5))
        pool = layers.get((a, depth - 1)) if depth else None
        parent = f"app-{a}" if depth == 0 or not pool else rnd.choice(pool)
        dangling = depth > 0 and rnd.random() < 0.01
        dep_id = f"d{i}"
        ver = f"{rnd.randint(0, 3)}.{rnd.randint(0, 9)}.{rnd.randint(0, 9)}"
        deps.append(Dependency(app_id=f"app-{a}", dep_id=dep_id, library_name=f"lib-{i % 997}", version=ver, ecosystem="pypi",
                               purl=f"pkg:pypi/lib-{i % 997}@{ver}", dependency_type="transitive" if depth else "direct",
                               parent_id="missing-parent" if dangling else parent, depth=depth, last_updated=date(2025, 1, 1)))
        layers.setdefault((a, depth), []).append(dep_id)
        if rnd.random() < 0.02:
            cves.append(CVE(cve_id=f"CVE-2099-{i}", library=f"lib-{i % 997}", ecosystem="pypi", affected_versions=[ver],
                            cvss=7.5, severity="high", epss=0.1))
    return Dataset(apps, deps, cves, []), sum(1 for d in deps if d.parent_id == "missing-parent")


def child(n: int, engine_max: int) -> dict:
    from app import engine, graph
    from app import ml_exploitability as mx
    runs = REPEATS.get(n, 1)
    t0 = time.perf_counter()
    ds, unresolved = synth_dataset(n)
    synth_s = time.perf_counter() - t0
    totals, builds, feats_t = [], [], []
    g = feats = None
    for _ in range(runs):
        mx.clear_feature_cache()
        t = time.perf_counter()
        g = graph.build(ds)
        b = time.perf_counter() - t
        # diamonds: extra cross edges so path counts and betweenness are non-trivial (done on a copy)
        gx = g.copy()
        ids = [d.dep_id for d in ds.deps]
        rnd = random.Random(11)
        for _ in range(n // 5):
            u, v = rnd.choice(ids), rnd.choice(ids)
            if int(u[1:]) < int(v[1:]):  # index order keeps the graph acyclic
                gx.add_edge(u, v)
        t = time.perf_counter()
        feats = mx.cached_structural_features(gx, seed=7, betweenness_k=64)
        f = time.perf_counter() - t
        builds.append(b)
        feats_t.append(f)
        totals.append(b + f)
    t = time.perf_counter()
    mx.cached_structural_features(gx, seed=7, betweenness_k=64)
    cached = time.perf_counter() - t
    truncated = sum(1 for v in feats.values() if v["path_count"] > graph.MAX_PATHS)
    capped = sum(1 for v in feats.values() if v["path_count"] >= mx.PATH_CAP)
    eng = None
    if n <= engine_max:
        t = time.perf_counter()
        run = engine.analyze_dataset(ds)
        eng = {"seconds": time.perf_counter() - t, "findings": len(run.findings), "risky": len(run.risky())}
    srt = sorted(totals)
    return {"nodes": n, "edges": g.number_of_edges(), "feature_edges": gx.number_of_edges(), "runs": runs, "synth_seconds": synth_s,
            "build_p50": statistics.median(builds), "features_p50": statistics.median(feats_t),
            "total_p50": statistics.median(srt), "total_p95": srt[min(int(0.95 * len(srt)), len(srt) - 1)],
            "cached_repeat_seconds": cached, "peak_rss_mb": peak_rss_mb(),
            "unresolved_parents": unresolved, "paths_exceeding_MAX_PATHS": truncated, "path_count_capped": capped,
            "engine": eng, "betweenness_k": 64}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", type=int, nargs="+", default=[1000, 10000, 100000])
    ap.add_argument("--out", default=str(ROOT / "reports" / "benchmark.md"))
    ap.add_argument("--engine-max", type=int, default=10000)
    ap.add_argument("--child", type=int)
    args = ap.parse_args()
    if args.child:
        print("RESULT " + json.dumps(child(args.child, args.engine_max)))
        return 0
    results = []
    for n in args.sizes:
        # Re-executes this very file with the running interpreter. Every argument is an int
        # from argparse, the argv is a fixed list and shell=False, so there is no shell to inject into.
        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
        p = subprocess.run([sys.executable, __file__, "--child", str(n), "--engine-max", str(args.engine_max)],
                           capture_output=True, text=True, encoding="utf-8", check=False)
        line = next((ln for ln in p.stdout.splitlines() if ln.startswith("RESULT ")), None)
        if not line:
            print(f"size {n} failed:\n{p.stderr[-800:]}")
            results.append({"nodes": n, "error": p.stderr[-300:]})
            continue
        results.append(json.loads(line[7:]))
        print(line[7:])
    write(results, Path(args.out))
    return 0


def write(results: list[dict], out: Path) -> None:
    import os
    import platform
    L = ["# Dependency graph benchmark (synthetic graphs)", "",
         f"Environment: Python {platform.python_version()}, {platform.platform()}, {os.cpu_count()} CPUs, no GPU. "
         "Graphs are labeled SYNTHETIC (layered, ~1 app per 1000 deps, ~1% dangling parents, ~10% extra forward cross edges (acyclic) for the feature stage). "
         "No claim is made about real repositories. 100k is a characterization run, not a promise. Target not established: 10k nodes < 30 s and < 1 GiB RSS.",
         "Features avoid all-pairs centrality: PageRank is pure-Python power iteration, betweenness is sampled with k=64 and seed 7, "
         "path counts are a DAG dynamic program capped at 1e9. Results are cached by graph digest.", "",
         "| Nodes | Edges (build / features) | Runs | graph.build p50 s | Features p50 s | Build+features p50 s | p95 s | Cached repeat s | Peak RSS MB | Unresolved parents | Paths > MAX_PATHS (truncated in UI) | Path count capped | engine.analyze_dataset s |",
         "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        if "error" in r:
            L.append(f"| {r['nodes']} | FAILED: {r['error']!r} |" + " |" * 11)
            continue
        e = r["engine"]
        rss = "n/a" if r["peak_rss_mb"] is None else f"{r['peak_rss_mb']:.0f}"
        L.append(f"| {r['nodes']} | {r['edges']} / {r['feature_edges']} | {r['runs']} | {r['build_p50']:.3f} | {r['features_p50']:.3f} | {r['total_p50']:.3f} | "
                 f"{r['total_p95']:.3f} | {r['cached_repeat_seconds']:.4f} | {rss} | {r['unresolved_parents']} | {r['paths_exceeding_MAX_PATHS']} | "
                 f"{r['path_count_capped']} | {'skipped (above --engine-max)' if e is None else f'{e['seconds']:.2f} ({e['findings']} findings)'} |")
    L += ["", "p50/p95 are over the listed number of runs; with 1 run (100k) p50 = p95 and no spread is claimed. "
          "Peak RSS is the whole child process (synthetic dataset included), measured with the OS peak working-set counter."]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
