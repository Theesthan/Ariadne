#!/usr/bin/env bash
PHASE_FILE=".claude/state/phase"
if [ -f "$PHASE_FILE" ]; then PHASE="$(cat "$PHASE_FILE")"; else PHASE="Phase 0 — Recon & scaffold"; fi
cat <<MSG
[Ariadne — project rules; full detail in CLAUDE.md + docs/]
- Source of truth: docs/PRD_SBOM_Risk_Scorer.md — build in PHASE ORDER (section 18), respect Non-Goals (section 5).
- Current phase: ${PHASE}
- UI identity: docs/DESIGN_UNIQUENESS_AND_MOTION.md — "colour = risk", the Contagion hero, GSAP motion.
- Deterministic backbone owns every graded number (section 3 metrics); the AI layer sits on top and must degrade to templated narratives with zero model.
- Ask before changing the scoring formula or building anything in the Non-Goals list.
MSG
exit 0
