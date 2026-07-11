---
description: Evaluate the engine against the five judged success metrics.
---
Run the deterministic engine over `sample_data/` and report the five success metrics from PRD section 3: vulnerability detection (>85%), transitive resolution (100%), license-conflict detection (>90%), false-positive rate (<20%), and risk-score error (within +/-10 pts of the severity-band reference: none 5 / low 25 / medium 50 / high 75 / critical 92). Prefer delegating to the `metric-verifier` subagent. If any metric misses, propose the smallest weight/logic fix per PRD section 17 — do not redesign the scoring formula.
