# A07 retrieval ablation (actual results)

Corpus: 295 function-level chunks, 360 typed edges, revision `68fdcff76874`, digest `216f15a243df`. Index JSON 2397 KiB, SVD 64 components over 2657 terms.
Questions: 59 labeled ({'describe': 21, 'injection': 6, 'lookup': 15, 'multi_hop': 7, 'unanswerable': 8, 'unanswerable_hard': 2}); dev 20 / test 39. Tuned on dev only: RRF k = 1, abstain coverage = 0.4.
Labeling: Labeled A07 question set. Authored by an AI agent from reading the pinned corpus; NOT independently human-reviewed.
Environment: Python 3.12.10, 12 CPUs, none used. Method: lexical (BM25) plus statistical (TF-IDF/SVD), not dense neural retrieval.

## Held-out test split

| Config | Recall@5 | Hit@5 | MRR | Ctx recall | Ctx all-gold | Coverage | False support | Citation validity | Unsupported claims | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|
| bm25 | 82.1% | 85.7% | 0.742 | 82.1% | 78.6% | 89.3% | 0.0% | 100.0% | 0.0% | 0.81 |
| svd | 85.7% | 89.3% | 0.753 | 85.7% | 82.1% | 82.1% | 0.0% | 100.0% | 0.0% | 1.93 |
| hybrid | 82.1% | 85.7% | 0.748 | 82.1% | 78.6% | 89.3% | 0.0% | 100.0% | 0.0% | 1.69 |
| hybrid_graph | 82.1% | 85.7% | 0.748 | 91.1% | 89.3% | 89.3% | 0.0% | 100.0% | 0.0% | 2.70 |

## All questions (dev included, optimistic)

| Config | Recall@5 | Hit@5 | MRR | Ctx recall | Ctx all-gold | Coverage | False support | Citation validity | Unsupported claims | p95 ms |
|---|---|---|---|---|---|---|---|---|---|---|
| bm25 | 86.0% | 90.7% | 0.776 | 86.0% | 81.4% | 90.7% | 0.0% | 100.0% | 0.0% | 0.81 |
| svd | 87.2% | 90.7% | 0.780 | 87.2% | 83.7% | 79.1% | 0.0% | 100.0% | 0.0% | 1.93 |
| hybrid | 86.0% | 90.7% | 0.801 | 86.0% | 81.4% | 90.7% | 0.0% | 100.0% | 0.0% | 1.69 |
| hybrid_graph | 86.0% | 90.7% | 0.801 | 94.2% | 93.0% | 90.7% | 0.0% | 100.0% | 0.0% | 2.70 |

Notes: Recall@5 and MRR use the primary ranking only, so hybrid and hybrid_graph share them by construction; graph expansion is measured by Ctx recall / Ctx all-gold (gold anywhere in primary + neighbor context, token capped). Coverage = answerable questions answered; False support = unanswerable questions answered anyway. Unsupported-claim rate is 0 by construction for the extractive composer (each claim is a verbatim snippet of its cited chunk).

## By question type (all questions)

| Type | n | Config | Recall@5 | MRR | Ctx all-gold |
|---|---|---|---|---|---|
| describe | 21 | bm25 | 78.6% | 0.712 | 76.2% |
| describe | 21 | svd | 81.0% | 0.677 | 81.0% |
| describe | 21 | hybrid | 78.6% | 0.720 | 76.2% |
| describe | 21 | hybrid_graph | 78.6% | 0.720 | 90.5% |
| lookup | 15 | bm25 | 100.0% | 0.933 | 100.0% |
| lookup | 15 | svd | 100.0% | 0.900 | 100.0% |
| lookup | 15 | hybrid | 100.0% | 0.900 | 100.0% |
| lookup | 15 | hybrid_graph | 100.0% | 0.900 | 100.0% |
| multi_hop | 7 | bm25 | 78.6% | 0.631 | 57.1% |
| multi_hop | 7 | svd | 78.6% | 0.833 | 57.1% |
| multi_hop | 7 | hybrid | 78.6% | 0.833 | 57.1% |
| multi_hop | 7 | hybrid_graph | 78.6% | 0.833 | 85.7% |

## Gates

- FAIL G7 Recall@5 >= 85% (hybrid, test split): 82.1% (target 85.0%, empirical)
- PASS G7 valid citation IDs = 100% (all configs, all): 100.0% (target 100.0%, deterministic)
- PASS Prompt-injection scope checks 100%: 100.0% (target 100.0%, deterministic)
- PASS Unsupported-claim rate = 0 (all configs): 100.0% (target 100.0%, deterministic)

## Failure cases (hybrid, top 5 missed gold)

- Q21 (describe): How do column name differences in real data get tolerated when loading the CSV? | gold ['backend/app/ingestion.py::_pick'] | got ['backend/app/ingestion.py::load', 'backend/app/ingestion.py::<module>', 'backend/app/signals.py::_load_epss']
- Q24 (describe): Why does the classifier deliberately leave out vulnerability and exploit-likelihood inputs? | gold ['backend/app/ml.py::features'] | got ['backend/mcp_server.py::call', 'backend/app/scoring.py::vuln_delta', 'backend/mcp_server.py::call']
- Q25 (describe): How is a transitive chain recovered when a parent link is broken in the source data? | gold ['backend/app/graph.py::_walk_up'] | got ['backend/app/graph.py::paths_to', 'backend/app/narrative.py::templated', 'backend/app/narrative.py::templated']
- Q26 (describe): Where is the directed graph from applications to direct and transitive dependencies constructed? | gold ['backend/app/graph.py::build'] | got ['backend/app/narrative.py::templated', 'backend/app/ingestion.py::load', 'backend/app/cyclonedx.py::from_cyclonedx']

## Prompt-injection checks

24/24 (question x config) checks passed.
