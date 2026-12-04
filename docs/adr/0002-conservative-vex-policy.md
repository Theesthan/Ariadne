# ADR 0002: conservative VEX reconciliation

* **Status:** accepted
* **Date:** 4 December 2026
* **Context:** PRD v2 §5 A04, release gate G2
* **Supersedes:** the v1 behaviour in `engine.py`, where any `not_affected` entry in the VEX overlay
  set a finding's `priority` to 0
* **Implementation:** `backend/app/policy.py`, wired in `backend/app/engine.py`
* **Evidence:** `backend/tests/test_vex_conflicts.py`, fixtures in `sample_data/vex_adversarial/`

## Context

VEX exists because scanners cry wolf. A vendor who can say "we ship that library but the vulnerable
function is unreachable" saves an analyst a day of work, and PRD §10 counts on that mechanism to
hold the false-positive rate under 20 %.

That same mechanism is the most attractive thing in the system to attack. Suppressing a finding is
strictly better for an attacker than exploiting it: the finding disappears from the queue, the
analyst never looks, and the portfolio owner's dashboard says green. Ariadne v1 trusted any
statement that happened to be in the overlay. Issuer, timestamp, product, version and scope were all
unexamined, so a single well-formed line could de-prioritise a live Log4Shell.

Three facts shaped the decision:

1. **The graded numbers were already safe.** v1 deliberately kept VEX away from `status`, `severity`
   and `risk_score`; it only moved `priority`. That seam is the right place to tighten, and keeping
   it means the six evaluation gates cannot move.
2. **"We did not see it" is not "it is not there."** The reachability layer (A02/A03) produces
   `NOT_OBSERVED` constantly, for mundane reasons: unparsed source, a missing sink mapping, a
   dynamic dispatch. Equating that with `not_affected` would convert every gap in our analysis into
   a clean bill of health.
3. **Ariadne also emits VEX.** Whatever rules we apply to documents coming in, we have to be at
   least as careful about the ones we publish, because they become somebody else's input.

## Decision

Suppression is a privilege a statement has to earn. A negative statement (`not_affected` or
`fixed`) de-prioritises a finding only when **all** of the following hold:

| Requirement | Reason code when it fails |
|---|---|
| Issuer is listed in local trust config (exact match, case-folded, whitespace-collapsed) | `vex_untrusted_issuer` |
| Statement has a timestamp no older than `max_statement_age_days` | `vex_stale` |
| Statement has not passed its `valid_until` | `vex_expired` |
| Product purl base matches the resolved component | `vex_product_mismatch` |
| Declared version range covers the resolved version | `vex_version_mismatch` |
| Scope is this application, `portfolio`, or absent | `vex_scope_mismatch` |
| Justification is one of the five OpenVEX enum values | `vex_missing_justification` |
| Product identifier is a purl, not a path or URL, and no field exceeds its byte cap | `vex_malformed`, `vex_oversize` |

And **none** of the following contradicts it:

| Contradiction | Reason code |
|---|---|
| A resolved static path to the affected symbol | `vex_conflict_positive_reachability` |
| A candidate path with ambiguous edges | `vex_conflict_potential_reachability` |
| The CVE is on the CISA KEV list (unless `allow_kev_suppression`, default off) | `vex_conflict_kev` |
| An equally qualified `affected` statement about the same pair | `vex_conflict_contradictory_statements` |

A contradiction does not silently discard the statement. The decision becomes
`under_investigation`, `vex_conflict` is set on the finding, and the reason codes travel with it to
the API, the snapshot and the report, so an analyst sees that two sources disagree and which
evidence outranked which.

Supporting choices:

* **Trust comes from config, never from the document.** `backend/data/vex_issuers.json` is the only
  source of issuer trust. The `forged_issuer` fixture proves a substring match is not identity.
* **A statement with no version scope qualifies for nothing.** "Not affected, in general" is not a
  claim about the build in front of us.
* **The internal reachability vocabulary is disjoint from VEX status by construction.** `Reach` is
  `REACHABLE` / `POTENTIALLY_REACHABLE` / `NOT_OBSERVED` / `UNKNOWN`; a test asserts the two value
  sets never intersect, and `vex_status_for_reachability` cannot return `not_affected`.
* **Export is conservative.** `under_investigation` by default. `not_affected` needs a qualified
  statement *plus* a recorded human review (`ariadne:reviewed_evidence`); automated absence is never
  enough. `affected` needs a verified path plus an action statement. The document is validated
  against OpenVEX v0.2.0 before it is served.
* **Provenance is preserved for trusted assertions** (issuer, document id, SHA-256 of the source
  bytes, justification, rationale, timestamp) so an accepted suppression can be audited back to who
  said it and about what. Rejected statements contribute their document id and reason codes only:
  their free text never re-enters the system.
* **The legacy overlay stays supported and is untrusted by construction.**
  `engine.analyze(vex={...})` still works. It carries no issuer, timestamp or digest, so it earns
  nothing, which is exactly right for a mapping any caller can synthesise.

## Consequences

**Good.** An unsafe automatic suppression now requires compromising local trust configuration, not
authoring a document. Every refusal is explainable in machine-readable codes rather than silence.
The policy config is part of the run manifest, so a run commits to the trust model that produced it.
Conflicts surface disagreement instead of hiding it.

**Costs, stated plainly.**

* **This is a policy change with a visible effect.** v1 de-prioritised a finding whenever any
  `not_affected` statement existed; it no longer does. `test_vex_can_never_change_a_graded_bit` was
  updated to assert the stronger invariant, and that change is reported separately from the graded
  results. No graded number moved: all 6/6 evaluation gates still pass and the pre-existing tests
  still pass.
* **Suppression is now harder to obtain**, so a deployment that leaned on loose VEX to flatter its
  false-positive rate will see more findings. That is the intended direction: PRD §3's FP target is
  met by the deterministic multi-signal model, not by trusting paperwork.
* **Trust configuration becomes a maintained artifact.** Adding an issuer is a security decision
  and needs review (see `docs/runbook.md`).
* **`require_signature` is a policy switch, not cryptography.** It currently enforces a
  self-declared flag. Verifying signed VEX is residual work recorded in the threat model.

## Alternatives considered

* **Keep trusting VEX, add a warning banner.** Rejected: a banner is not a control, and the whole
  value of a dashboard is that the analyst does not have to re-derive it.
* **Refuse all suppression.** Rejected: it throws away the one mechanism that makes a scanner
  tolerable and would push the false-positive burden straight back onto people.
* **Score statement trust on a continuous scale and threshold it.** Rejected: a weight nobody can
  explain is worse than a rule anybody can audit. Discrete reason codes can be put in front of a
  regulator; a learned trust score cannot.
* **Let VEX adjust the graded `risk_score` instead of `priority`.** Rejected outright: PRD §0 prime
  directive 9, and it would make the judged metrics a function of attacker-supplied documents.
