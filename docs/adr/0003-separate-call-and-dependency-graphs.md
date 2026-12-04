# ADR 0003: keep the call graph separate from the dependency graph

- **Status:** accepted
- **Date:** 2026-12-04
- **Scope:** A02, A03 (`backend/app/ast_graph.py`, `ast_reachability.py`, alongside `graph.py`)

## Context

Ariadne already has a graph: `backend/app/graph.py` builds a NetworkX `DiGraph` of
application and dependency nodes joined by `parent_id`, and it owns the graded
transitive-resolution metric. The obvious economy would be to add function nodes
and call edges to that same graph and run one traversal over everything.

That economy is a correctness bug, for three independent reasons.

## Decision

Two graphs, two types, one direction of information flow.

| | dependency graph (`graph.py`) | call graph (`ast_graph.py`) |
|---|---|---|
| nodes | application, package occurrence | module, function, method, class, external symbol |
| edges | `depends_on` (parent to child) | `calls` |
| shape | DAG by construction | cyclic: recursion and mutual calls are real |
| traversal | `all_simple_paths` | bounded BFS with a visited set |
| owns | the graded transitive metric | reachability evidence, graded nothing |
| built from | the SBOM | a read-only source snapshot |

The call graph is a plain set of typed, frozen dataclasses with precomputed
adjacency, not a NetworkX object. Reachability reads the dependency graph's
occurrence identity (`occurrence_id`, purl, version) and never writes to it.

## Rationale

### 1. Package membership is not a call

The decisive reason. If both edge kinds live in one graph, any path-finding over
mixed edges will happily walk `app -> depends_on -> pyyaml -> contains ->
yaml.full_load` and call that a reachable path. It is not evidence of anything
except that the package is installed, which is what the v1 engine already told
us. Keeping the types apart makes the mistake unrepresentable: `_traverse` walks
`call_edges` only, and the advisory link is a separate verified version check
recorded in `mapping_evidence`.

### 2. The dependency graph is a DAG; the call graph is not

`graph.py` relies on acyclicity: `all_simple_paths` enumerates package chains and
`_walk_up` follows `parent_id` to a root. Call graphs cycle routinely. The
`recursion` fixture is the minimal case: `_descend` calls itself, and the sink
sits behind it. Merging the graphs would mean either forcing the call graph into a
DAG (dropping the recursive edge, which can drop the only route to a sink) or
making the dependency traversal cycle-tolerant (slower, and for no benefit). PRD
v2 section 4 is explicit: "Do not force AST graphs into a DAG."

### 3. Different lifetimes, trust levels and failure modes

The SBOM graph is complete by construction. The call graph is partial by nature:
files fail to parse, receivers have unknown types, dispatch is dynamic. Those
unknowns must lower `coverage` and produce UNKNOWN verdicts without touching the
dependency graph, whose completeness the graded transitive metric depends on. A
source snapshot can also be absent entirely, and the engine has to keep working:
no source means no reachability traces, not a broken scorer.

## Path shape, and one deliberate deviation

PRD A03 says paths "traverse call edges and a verified versioned symbol-to-CVE
link". A `TracePath` here contains call edges only and terminates at the external
symbol node; the versioned symbol-to-advisory link is carried as
`mapping_evidence` on the trace, with the observed version, the range, the
`version_in_range` verdict and the catalog's `source_url`, `source_revision`,
`evidence_type` and `review_status`.

This is the same claim with the evidence attached rather than flattened into a
node, and it is enforced, not merely documented: `_trace_for_pair` cannot return
REACHABLE unless at least one catalog entry's range contains the occurrence's
version, so a path never exists without its link. The `symbol_affected_by` edge
type stays in the exported `EdgeType` vocabulary for the integrator that wants to
render the link as a fifth node.

## Consequences

- A reader of `app.graph` sees no call-graph types, and vice versa. The two can be
  changed independently.
- Reachability adds no NetworkX import, so the API's cold start is unaffected when
  no source snapshot is configured.
- The same application appears in both graphs, joined only by `occurrence_id`.
  That join is the integration seam, and it is one-way: reachability consumes
  occurrence identity and returns evidence. It never edits a score. Per prime
  directive 9, nothing here may flip a graded bit.
- Cost: two traversal implementations to maintain. Accepted, because they are
  answering different questions on differently shaped data.
