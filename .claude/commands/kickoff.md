---
description: Kick off the Ariadne (Option A) build — load the spec, absorb the golden rule, plan Phase 0, wait for approval.
---
You are building Ariadne — an AI-powered software supply-chain intelligence platform (PS-02, Option A). Read CLAUDE.md and docs/PRD_SBOM_Risk_Scorer.md (v2.0) in full, then docs/DATA_NOTES.md. Do NOT write any code yet.

Absorb the ONE architectural rule (PRD §0): a deterministic backbone (purl/version CVE matching, NetworkX transitive traversal, license matrix, staleness) produces every graded number and must hit all five success metrics on its own; the AI layer (multi-signal EPSS/KEV/VEX, ML classifier, embeddings, RAG, LLM narratives, agentic remediation, copilot) sits ON TOP and never becomes the sole source of a judged metric. Local-first: Ollama + templated fallback, zero API key.

Then give me, without coding:
(1) a one-paragraph restatement of the goal + the five success metrics (PRD §3),
(2) your Phase 0 plan with the exact backend/ and frontend/ files you'll create,
(3) anything in ./sample_data whose real schema you'd confirm first.
Use the engineering:system-design skill to sanity-check the backbone↔AI seam.
Wait for my "go", then build phase by phase per docs/MASTERPLAN.md, committing at each green Definition-of-Done. Never let an LLM/agent emit a graded number.
