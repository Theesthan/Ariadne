# ADR 0004: Lexical plus statistical retrieval for code evidence (no neural embeddings)

Status: accepted. Date: 2026-12-04. Scope: `backend/app/code_rag.py` (PRD A07).

## Context

A07 needs retrieval over source chunks so the advisory layer can cite evidence. The PRD sketch mentions an
optional local code embedding model. `CLAUDE.md` section 7 forbids sentence-transformers and Chroma: a torch
dependency tree of roughly 2 GB breaks the 30 s cold start, and the API is deployed on Vercel Python
serverless, which must not import scikit-learn or numpy at request time.

## Decision

1. Rankers: Okapi BM25 (about 40 lines, written in-repo) and TF-IDF followed by truncated SVD (latent
   semantic analysis) cosine similarity. Fusion: Reciprocal Rank Fusion, `score = sum 1 / (k + rank)`.
   `k` is chosen on a development split of the labeled questions and recorded in the index params.
2. This is a lexical plus statistical hybrid. It is not dense neural retrieval and must not be described as such.
3. scikit-learn is imported lazily at index build time only, to fit the TF-IDF vocabulary and SVD basis.
   The fitted basis (idf, per-term component vectors, normalized document vectors) is exported into the JSON
   index, and queries are projected in pure Python. One query code path therefore serves both the build host
   and serverless. If scikit-learn is missing at build time the index is BM25-only and every result carries
   `degraded: ["svd_unavailable"]`.
4. Authorization scope is a function argument, never parsed from the query. Candidates are filtered to the
   scope before any scoring, and BM25 statistics (idf, average length) are computed over the authorized
   candidates only, so scores do not depend on content the caller cannot see. The SVD basis is fit on the
   whole corpus at build time; it encodes aggregate term statistics, not retrievable content, and this is a
   documented limitation.
5. Graph expansion walks a bounded, typed, two-hop neighborhood (`calls`, `called_by`, `imports`,
   `imported_by`, `member_of`, `has_member`) inside the authorized set, with a token budget and neighbor cap.
6. Output is advisory: every answer is extractive, cites evidence IDs and the run ID, flags source text as
   `untrusted_content`, and abstains when the best chunk covers too little of the query's idf mass.
7. The index is published as a checksummed JSON artifact (`backend/data/published/code_rag_index.json`).
   No pickle. A missing or tampered artifact degrades explicitly (`load_index_or_status`).

## Consequences

* Cold start and serverless size stay within budget; the index is about 2.2 MiB of JSON.
* Paraphrase queries with no shared vocabulary remain the weak spot (see `reports/retrieval_ablation.md`).
  A code-oriented neural embedder could be added later behind the same `Retriever` interface as a third ranker,
  built offline and shipped as precomputed vectors, without changing the serving constraint.
* Retrieval quality claims are limited to the labeled set in `reports/retrieval_questions.json`, which was
  authored by an AI agent and has not been independently reviewed by a human.
