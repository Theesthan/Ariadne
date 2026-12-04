# Security policy

Ariadne is a software supply-chain risk analyzer. It reads documents written by other people for a
living, so its own security posture matters: a vulnerability-management tool that can be talked into
hiding a finding is worse than no tool at all.

## Reporting a vulnerability

Please report privately first. Open a [GitHub security advisory](https://github.com/Theesthan/Ariadne/security/advisories/new)
on the repository, or email the maintainer listed on the repository profile. Do not open a public
issue for an unfixed vulnerability.

Include what you have: the version or commit, the input that triggers it, what you expected, what
happened. A failing test against `backend/tests/` is the most useful possible report.

**What to expect:** acknowledgement within 7 days, an assessment with severity and a fix plan within
14 days. This is a hackathon-origin project maintained by one person, so those are honest targets
rather than a contractual SLA. Credit in the advisory unless you ask otherwise. There is no bug
bounty.

## Supported versions

| Version | Supported |
|---|---|
| `main` | yes |
| tagged releases | the most recent tag only |

## Scope

### In scope, and taken seriously

* **Unsafe automatic suppression.** Any way to make a real finding disappear or drop to zero
  priority without satisfying the policy in `docs/adr/0002-conservative-vex-policy.md`. This is the
  highest-severity class in the project.
* **Tampering with a graded number.** Any path by which a VEX document, an uploaded SBOM, an ML
  prediction or model output changes `status`, `severity` or `risk_score`.
* **Path traversal or scope escape** through an API route, the MCP surface, or an uploaded document's
  embedded paths.
* **Prompt injection that expands privilege**: granting the agent a tool, reaching the filesystem or
  network, fabricating an advisory identifier the engine never produced, or altering a graded number.
* **Resource exhaustion** through the upload path: body size, archive expansion, JSON nesting,
  component count, or an unbounded response.
* **Provenance breakage**: a run whose output cannot be traced to its inputs, a run ID that fails to
  change when an input changes, a non-atomic snapshot write, or a mutated finished run.
* **Secret or source leakage** into snapshots, logs, API responses or the MCP surface.

### Out of scope

These are documented design positions, not oversights. See `docs/THREAT_MODEL.md` §5.

* **Absence of authentication and authorisation.** A PRD non-goal; the default deployment is
  loopback. "Anyone who can reach the port can read the findings" is known. A report that a shared
  deployment needs auth in front of it is a feature request, and a welcome one.
* **Rate limiting being per-process.** It is a courtesy against runaway polling, not a defence
  against a distributed flood.
* **`agent.py` invoking the operator's own `claude` CLI** via `subprocess` with a fixed argv list and
  no shell. Process execution by design, off the graded scoring path.
* **A model being rhetorically influenced by text it reads.** Structural controls stop privilege
  expansion, identifier fabrication and graded tampering; no claim of hallucination-freedom is made.
* **Static reachability not being sound.** `REACHABLE` is a resolved path, not proof of
  exploitability; `NOT_OBSERVED` is not proof of absence. The vocabulary is deliberate.
* Findings that require write access to `backend/data/` or code execution on the host.
* Automated scanner output with no demonstrated impact.

## How this project defends itself

| Control | Where |
|---|---|
| Conservative VEX reconciliation with machine-readable reason codes | `backend/app/policy.py`, ADR 0002 |
| Input validation, scope checks, limits, headers, rate limit, structured logs | `backend/app/security.py` |
| Atomic, immutable, manifest-backed run snapshots | `backend/app/snapshot.py` |
| Read-only MCP surface with a frozen tool registry | `backend/mcp_server.py` |
| Adversarial fixture corpus (13 hostile VEX documents) | `sample_data/vex_adversarial/` |
| Release gates G1, G2, G5, G6 | `.github/workflows/ci.yml`, `.github/workflows/security.yml` |
| bandit, semgrep, pip-audit, npm audit, trivy, all pinned | `.github/workflows/security.yml` |
| Our own CycloneDX SBOM, published as a build artifact | `ci.yml` job `sbom` |
| Threat model with named accepted risks | `docs/THREAT_MODEL.md` |

The gates are the point: `test_gate_zero_unsafe_automatic_suppressions` runs every hostile fixture
against both demo targets at every reachability state, and CI fails if a fixture stops being
exercised. If you find an attack none of them covers, that is exactly the report we want.

## A note on the SBOM

Ariadne analyses SBOMs, so it publishes its own. `ci.yml` generates CycloneDX documents for the
backend and the frontend on every run, uploads them as the `ariadne-sbom` artifact, and then feeds
the backend SBOM back through Ariadne's own validator and parser. A tool that asks for an SBOM and
does not have one is not worth listening to.
