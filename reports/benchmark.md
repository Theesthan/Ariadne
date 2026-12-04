# Dependency graph benchmark (synthetic graphs)

Environment: Python 3.12.10, Windows-11-10.0.26200-SP0, 12 CPUs, no GPU. Graphs are labeled SYNTHETIC (layered, ~1 app per 1000 deps, ~1% dangling parents, ~10% extra forward cross edges (acyclic) for the feature stage). No claim is made about real repositories. 100k is a characterization run, not a promise. Target not established: 10k nodes < 30 s and < 1 GiB RSS.
Features avoid all-pairs centrality: PageRank is pure-Python power iteration, betweenness is sampled with k=64 and seed 7, path counts are a DAG dynamic program capped at 1e9. Results are cached by graph digest.

| Nodes | Edges (build / features) | Runs | graph.build p50 s | Features p50 s | Build+features p50 s | p95 s | Cached repeat s | Peak RSS MB | Unresolved parents | Paths > MAX_PATHS (truncated in UI) | Path count capped | engine.analyze_dataset s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1000 | 1000 / 1101 | 5 | 0.003 | 0.034 | 0.037 | 0.044 | 0.0011 | 54 | 11 | 0 | 0 | 0.12 (1000 findings) |
| 10000 | 10000 / 10996 | 3 | 0.051 | 0.915 | 0.989 | 1.015 | 0.0237 | 123 | 96 | 0 | 0 | 2.44 (10000 findings) |
| 100000 | 100000 / 110020 | 1 | 0.558 | 18.510 | 19.068 | 19.068 | 0.2914 | 410 | 980 | 0 | 0 | skipped (above --engine-max) |

p50/p95 are over the listed number of runs; with 1 run (100k) p50 = p95 and no spread is claimed. Peak RSS is the whole child process (synthetic dataset included), measured with the OS peak working-set counter.
