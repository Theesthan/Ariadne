"""Bounded, deterministic traversal from entrypoints to vulnerable symbols.

`analyze_reachability` is the whole public surface. Give it a source tree, the SBOM
occurrences for that application and the advisories to consider; it returns a
ReachabilityReport whose traces match the PRD v2 A05 contract.

The policy, in one paragraph. A trace is REACHABLE only when a chain of real call
edges runs from a supported entrypoint to a symbol that the catalog ties to this
advisory at this occurrence's version. If any edge on that chain is ambiguous the
answer is POTENTIALLY_REACHABLE. If the analysis could not look properly (no sink
mapping, no entrypoints, an unparseable version, a budget hit, or a dynamic
frontier the entrypoint can reach) the answer is UNKNOWN. Only when the analysis
did look, and found nothing, is the answer NOT_OBSERVED, and NOT_OBSERVED
suppresses nothing: the trace is still in the report. Package membership is never
a call edge.
"""
from __future__ import annotations

import time
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .ast_graph import Entrypoint, SourceGraph, SourceScanLimits, build_source_graph
from .evidence import (
    ANALYZER_VERSION,
    BudgetRecord,
    Coverage,
    DiagnosticRecord,
    MappingEvidence,
    PathEdge,
    PathNode,
    ReachabilityReport,
    ReachabilityStatus,
    ReachabilityTrace,
    SourceLocation,
    TracePath,
)
from .sink_catalog import SinkCatalog, SinkEntry, version_in_range
from .symbol_resolution import (
    CallEdge,
    DistributionResolver,
    ExternalCall,
    normalize_purl_base,
    purl_version,
)

#: The share of an application's own callable symbols that must be reachable from the detected
#: entrypoints before a NOT_OBSERVED verdict is allowed. Below it the analysis did not look widely
#: enough for "not observed" to mean anything, and it abstains instead.
#:
#: The value is a judgement, and it is declared rather than tuned: it was set once, before being
#: measured against the real corpus, and it is deliberately conservative. Raising it makes the
#: engine abstain more and claim fewer negatives; lowering it lets thinner evidence support a
#: suppression. Entrypoint detection recognises route decorators, `__main__` guards, Django URLconf
#: views and DRF routers, Celery tasks, Django template tags and signal receivers, and the names a
#: library's top-level package exports. A project whose real entry surface is none of those (a
#: console script, a worker pool, a Flask-Admin action) lands below this line and is told so.
MIN_ENTRYPOINT_COVERAGE = 0.20

#: The complete status vocabulary. Nothing outside this tuple is ever reported.
REACHABILITY_STATES: tuple[str, ...] = (
    "REACHABLE",
    "POTENTIALLY_REACHABLE",
    "NOT_OBSERVED",
    "UNKNOWN",
)


@dataclass(frozen=True, slots=True)
class ReachabilityBudget:
    """Caps on reading and on traversal. Every breach is reported, never silent."""

    max_files: int = 2000
    max_file_bytes: int = 1_000_000
    max_total_bytes: int = 50_000_000
    max_depth: int = 25
    max_paths_per_finding: int = 8
    max_visited_nodes: int = 50_000
    wall_time_seconds: float = 20.0

    def scan_limits(self) -> SourceScanLimits:
        return SourceScanLimits(
            max_files=self.max_files,
            max_file_bytes=self.max_file_bytes,
            max_total_bytes=self.max_total_bytes,
        )

    def as_record(self) -> BudgetRecord:
        return BudgetRecord(
            max_files=self.max_files,
            max_file_bytes=self.max_file_bytes,
            max_total_bytes=self.max_total_bytes,
            max_depth=self.max_depth,
            max_paths_per_finding=self.max_paths_per_finding,
            max_visited_nodes=self.max_visited_nodes,
            wall_time_seconds=self.wall_time_seconds,
        )


@dataclass(frozen=True, slots=True)
class _Advisory:
    advisory_id: str
    aliases: tuple[str, ...]
    purl_base_hint: str | None


@dataclass(frozen=True, slots=True)
class _Occurrence:
    occurrence_id: str
    purl: str
    purl_base: str
    version: str
    app_id: str


@dataclass(frozen=True, slots=True)
class _Traversal:
    paths: tuple[TracePath, ...]
    truncated: bool
    reasons: tuple[str, ...]
    dynamic_reachable: bool
    #: Application symbols actually visited from the entrypoints. A negative verdict is only
    #: meaningful in proportion to this, so it leaves the traversal rather than being discarded.
    reached: frozenset[str] = frozenset()


def analyze_reachability(
    repo_path: str,
    sbom_occurrences: list[dict],
    advisories: list[dict],
    *,
    budget: ReachabilityBudget | None = None,
    app_id: str | None = None,
    module_map: Mapping[str, object] | None = None,
    lock_metadata: Mapping[str, object] | None = None,
    catalog: SinkCatalog | None = None,
    catalog_path: str | Path | None = None,
    declared_entrypoints: Sequence[str] = (),
    ecosystem: str = "pypi",
) -> ReachabilityReport:
    """Analyse one application's source tree against one set of advisories."""
    budget = budget or ReachabilityBudget()
    parsed_advisories = _normalize_advisories(advisories)
    occurrences = _normalize_occurrences(sbom_occurrences)
    resolved_app_id = app_id or next((o.app_id for o in occurrences if o.app_id), "") or "unknown"

    graph = build_source_graph(
        repo_path, limits=budget.scan_limits(), declared_entrypoints=declared_entrypoints
    )
    resolver = DistributionResolver(
        module_map=module_map,  # type: ignore[arg-type]
        lock_metadata=lock_metadata,  # type: ignore[arg-type]
        occurrences=sbom_occurrences,
        ecosystem=ecosystem,
    )
    catalog = catalog or SinkCatalog.load(catalog_path)
    coverage = _coverage(graph)

    traces: list[ReachabilityTrace] = []
    notes: list[DiagnosticRecord] = []
    by_base: dict[str, list[_Occurrence]] = {}
    for occurrence in occurrences:
        by_base.setdefault(occurrence.purl_base, []).append(occurrence)

    for advisory in parsed_advisories:
        entries = catalog.for_advisory(advisory.advisory_id, advisory.aliases)
        if not entries:
            targets = by_base.get(advisory.purl_base_hint or "", ())
            if not targets:
                notes.append(
                    DiagnosticRecord(
                        code="advisory_without_occurrence",
                        path="",
                        message=(
                            f"{advisory.advisory_id} has no catalog entry and no SBOM occurrence "
                            f"could be identified for it"
                        ),
                    )
                )
                continue
            for occurrence in targets:
                traces.append(
                    _unmapped_trace(resolved_app_id, advisory, occurrence, coverage)
                )
            continue

        grouped: dict[str, list[SinkEntry]] = {}
        for entry in entries:
            grouped.setdefault(entry.package_purl_base, []).append(entry)
        matched = False
        for purl_base, group in sorted(grouped.items()):
            for occurrence in by_base.get(purl_base, ()):
                matched = True
                traces.append(
                    _trace_for_pair(
                        app_id=resolved_app_id,
                        advisory=advisory,
                        occurrence=occurrence,
                        entries=tuple(group),
                        graph=graph,
                        resolver=resolver,
                        coverage=coverage,
                        budget=budget,
                    )
                )
        if not matched:
            notes.append(
                DiagnosticRecord(
                    code="advisory_without_occurrence",
                    path="",
                    message=(
                        f"{advisory.advisory_id} is catalogued for "
                        f"{', '.join(sorted(grouped))} but no SBOM occurrence carries it"
                    ),
                )
            )

    traces.sort(key=lambda t: (t.cve_id, t.package_occurrence_id or ""))
    diagnostics = tuple(
        [
            DiagnosticRecord(
                code=d.code,
                path=d.path,
                message=d.message,
                location=SourceLocation.from_span(d.span) if d.span else None,
            )
            for d in graph.diagnostics
        ]
        + notes
    )
    return ReachabilityReport(
        analyzer_version=ANALYZER_VERSION,
        app_id=resolved_app_id,
        source_digest=graph.source_digest,
        catalog_versions=catalog.catalog_versions,
        uses_synthetic_sinks=any(
            evidence.synthetic for trace in traces for evidence in trace.mapping_evidence
        ),
        truncated=graph.stats.truncated or any(trace.truncated for trace in traces),
        coverage=coverage,
        traces=tuple(traces),
        diagnostics=diagnostics,
        budget=budget.as_record(),
    )


# --------------------------------------------------------------------------
# input normalization: fail explicitly, never guess
# --------------------------------------------------------------------------

def _normalize_advisories(advisories: Iterable[Mapping[str, object]]) -> tuple[_Advisory, ...]:
    out: list[_Advisory] = []
    for raw in advisories or ():
        identifier = str(raw.get("advisory_id") or raw.get("cve_id") or "").strip()
        if not identifier:
            raise ValueError(f"advisory is missing advisory_id (or cve_id): {dict(raw)!r}")
        aliases = raw.get("aliases") or ()
        if isinstance(aliases, str):
            aliases = (aliases,)
        hint = raw.get("package_purl_base") or raw.get("purl")
        out.append(
            _Advisory(
                advisory_id=identifier,
                aliases=tuple(str(a) for a in aliases),
                purl_base_hint=normalize_purl_base(str(hint)) if hint else None,
            )
        )
    return tuple(sorted(out, key=lambda a: a.advisory_id))


def _normalize_occurrences(occurrences: Iterable[Mapping[str, object]]) -> tuple[_Occurrence, ...]:
    out: list[_Occurrence] = []
    for raw in occurrences or ():
        occurrence_id = str(raw.get("occurrence_id") or raw.get("dep_id") or "").strip()
        if not occurrence_id:
            raise ValueError(f"SBOM occurrence is missing occurrence_id: {dict(raw)!r}")
        purl = str(raw.get("purl") or "").strip()
        if not purl:
            raise ValueError(f"SBOM occurrence {occurrence_id!r} is missing a purl")
        version = str(raw.get("version") or purl_version(purl) or "").strip()
        if not version:
            raise ValueError(
                f"SBOM occurrence {occurrence_id!r} has no version, in the purl or otherwise"
            )
        out.append(
            _Occurrence(
                occurrence_id=occurrence_id,
                purl=purl,
                purl_base=normalize_purl_base(purl),
                version=version,
                app_id=str(raw.get("app_id") or ""),
            )
        )
    return tuple(sorted(out, key=lambda o: o.occurrence_id))


# --------------------------------------------------------------------------
# per-pair verdicts
# --------------------------------------------------------------------------

def _unmapped_trace(
    app_id: str, advisory: _Advisory, occurrence: _Occurrence, coverage: Coverage
) -> ReachabilityTrace:
    return ReachabilityTrace.build(
        app_id=app_id,
        cve_id=advisory.advisory_id,
        package_occurrence_id=occurrence.occurrence_id,
        status="UNKNOWN",
        paths=(),
        mapping_evidence=(),
        coverage=coverage,
        unresolved_reasons=("no_sink_mapping",),
        truncated=False,
    )


def _trace_for_pair(
    *,
    app_id: str,
    advisory: _Advisory,
    occurrence: _Occurrence,
    entries: tuple[SinkEntry, ...],
    graph: SourceGraph,
    resolver: DistributionResolver,
    coverage: Coverage,
    budget: ReachabilityBudget,
) -> ReachabilityTrace:
    mapping: list[MappingEvidence] = []
    applicable: list[SinkEntry] = []
    unparseable = False
    for entry in entries:
        verdict = version_in_range(occurrence.version, entry.affected_version_range)
        if verdict:
            applicable.append(entry)
        elif verdict is None:
            unparseable = True
        mapping.append(
            MappingEvidence(
                advisory_id=entry.advisory_id,
                symbol_fqn=entry.symbol_fqn,
                package_purl_base=entry.package_purl_base,
                affected_version_range=entry.affected_version_range,
                observed_version=occurrence.version,
                version_in_range=verdict,
                source_url=entry.source_url,
                source_revision=entry.source_revision,
                evidence_type=entry.evidence_type,
                review_status=entry.review_status,
                catalog_version=entry.catalog_version,
                synthetic=entry.synthetic,
            )
        )

    def finish(
        status: ReachabilityStatus,
        paths: tuple[TracePath, ...],
        reasons: Sequence[str],
        truncated: bool = False,
    ) -> ReachabilityTrace:
        return ReachabilityTrace.build(
            app_id=app_id,
            cve_id=advisory.advisory_id,
            package_occurrence_id=occurrence.occurrence_id,
            status=status,
            paths=paths,
            mapping_evidence=tuple(mapping),
            coverage=coverage,
            unresolved_reasons=tuple(dict.fromkeys(reasons)),
            truncated=truncated,
        )

    if unparseable and not applicable:
        return finish("UNKNOWN", (), ("version_unparseable",))
    if not applicable:
        return finish("NOT_OBSERVED", (), ("version_outside_affected_range",))
    if not graph.entrypoints:
        return finish("UNKNOWN", (), ("no_entrypoints_detected",))

    sink_symbols = {entry.symbol_fqn for entry in applicable}
    traversal = _traverse(graph, resolver, sink_symbols, occurrence, budget)
    reasons = list(traversal.reasons)
    if unparseable:
        reasons.append("version_unparseable")

    if traversal.paths:
        status: ReachabilityStatus = (
            "REACHABLE"
            if any(path.certainty == "resolved" for path in traversal.paths)
            else "POTENTIALLY_REACHABLE"
        )
        if status == "POTENTIALLY_REACHABLE":
            reasons.append("ambiguous_edge_on_every_path")
        return finish(status, traversal.paths, reasons, traversal.truncated)

    if traversal.truncated:
        return finish("UNKNOWN", (), reasons, True)
    if traversal.dynamic_reachable:
        reasons.append("dynamic_frontier_reachable")
        return finish("UNKNOWN", (), reasons)
    # The vulnerable call exists, and the function holding it, or one that leads to it, is
    # mentioned somewhere the engine did not connect: a callback handed to a worker pool, a method
    # on an object of unknown type. That is the engine losing the thread, not dead code, and
    # "we looked and found nothing" would be false. The held-out run of analyser 1.1.0 found five
    # such negatives. Code nothing mentions at all is still dead, and still NOT_OBSERVED: that is
    # the case the verdict exists for (sample_data/repos/unreachable_known_call). Like the coverage
    # rule below, this can only turn NOT_OBSERVED into UNKNOWN.
    lost = _lost_thread(graph, _sink_callers(graph, resolver, sink_symbols, occurrence))
    if lost is not None:
        reasons.append(f"unconnected_sink_caller:{lost}")
        return finish("UNKNOWN", (), reasons)
    # A negative is only worth as much as the scope that was actually searched. Found by the
    # real-repository evaluation: on django/djangosnippets.org the only entrypoint the detector
    # recognised was a `__main__` guard across 92 files, so "no path from the entrypoint" was
    # reported as NOT_OBSERVED while `bleach.clean` sat at cab/utils.py:164. Claiming that from a
    # scope that covers a few
    # per cent of the application tells a reader "we looked and found nothing" when nothing of the
    # kind happened. NOT_OBSERVED suppresses nothing here (policy.py only adds a reason and leaves
    # the finding affected), so this is an integrity bug about what the verdict claims, not an
    # unsafe suppression. People de-prioritise on that sentence even where the code does not.
    #
    # This can only turn NOT_OBSERVED into UNKNOWN, never the reverse, so it cannot raise precision
    # or recall: on the real corpus an abstention already counts as a miss and a lost true negative
    # lowers coverage. That is what makes it a correctness fix rather than a way to chase a number.
    share = _entrypoint_coverage(graph, traversal.reached)
    if share < MIN_ENTRYPOINT_COVERAGE:
        reasons.append(f"entrypoint_coverage_insufficient:{share:.2f}")
        return finish("UNKNOWN", (), reasons)
    reasons.append("no_resolved_path_from_entrypoint")
    return finish("NOT_OBSERVED", (), reasons)


# --------------------------------------------------------------------------
# traversal
# --------------------------------------------------------------------------

#: Edges the engine adds itself. No identifier in the source corresponds to them, so they do not
#: account for a mention.
SYNTHETIC_EDGE_RULES = frozenset({"class_construction", "module_import"})


def _sink_callers(
    graph: SourceGraph,
    resolver: DistributionResolver,
    sink_symbols: set[str],
    occurrence: _Occurrence,
) -> set[str]:
    """Application symbols holding a call to this advisory's symbol in this occurrence."""
    return {
        call.caller_symbol_id
        for call in graph.external_calls
        if call.symbol_fqn in sink_symbols and _link_certainty(resolver, call, occurrence) is not None
    }


def _lost_thread(graph: SourceGraph, starts: set[str]) -> str | None:
    """The first symbol above a sink call that is mentioned more often than it is resolvably called.

    Walks resolved call edges backwards from each sink caller. A function or class whose name is
    read more times than the engine resolved a call into it is referenced by something the engine
    could not follow, so whatever it leads to may run. Dunder methods are skipped, because their
    caller is the interpreter, not a name (`__init__` runs through its class, checked instead).
    """
    seen: set[str] = set()
    queue: deque[str] = deque(sorted(starts))
    while queue:
        symbol_id = queue.popleft()
        if symbol_id in seen:
            continue
        seen.add(symbol_id)
        incoming = graph.callers(symbol_id)
        symbol = graph.symbols.get(symbol_id)
        if symbol is not None and symbol.kind in {"function", "method", "class"}:
            name = symbol.qualname.rpartition(".")[2]
            accounted = sum(1 for e in incoming if e.resolver_rule not in SYNTHETIC_EDGE_RULES)
            if not (name.startswith("__") and name.endswith("__")) and (
                graph.name_mentions.get(name, 0) > accounted
            ):
                return symbol_id
        queue.extend(sorted(e.caller_symbol_id for e in incoming))
    return None


def _entrypoint_coverage(graph: SourceGraph, reached: frozenset[str]) -> float:
    """Share of the application's own callable symbols that the entrypoints actually reach.

    Measured against symbols defined in this source tree, not against external ones: the question
    is how much of the application was searched, and a dependency's symbols were never candidates.
    An application with no callable symbols at all has nothing to search, and returns 0.0 so that
    such a tree abstains rather than asserting a negative about itself.
    """
    own = [
        symbol_id
        for symbol_id, symbol in graph.symbols.items()
        if getattr(symbol, "kind", "") in ("function", "method")
    ]
    if not own:
        return 0.0
    return len([s for s in own if s in reached]) / len(own)


def _traverse(
    graph: SourceGraph,
    resolver: DistributionResolver,
    sink_symbols: set[str],
    occurrence: _Occurrence,
    budget: ReachabilityBudget,
) -> _Traversal:
    """Breadth-first from every entrypoint, with stable ordering and visited sets.

    The call graph contains cycles (recursion, mutual calls), so a visited set is
    what makes this terminate; it is not a DAG assumption.
    """
    collected: list[TracePath] = []
    reasons: list[str] = []
    truncated = False
    dynamic_reachable = False
    visited_total = 0
    reached_all: set[str] = set()
    deadline = time.monotonic() + budget.wall_time_seconds

    for entrypoint in graph.entrypoints:
        previous: dict[str, tuple[str, CallEdge] | None] = {entrypoint.symbol_id: None}
        depth: dict[str, int] = {entrypoint.symbol_id: 0}
        queue: deque[str] = deque([entrypoint.symbol_id])
        reached: list[str] = []

        while queue:
            if time.monotonic() > deadline:
                reasons.append("time_budget_exhausted")
                truncated = True
                break
            node = queue.popleft()
            if visited_total >= budget.max_visited_nodes:
                reasons.append("node_budget_exhausted")
                truncated = True
                break
            visited_total += 1
            reached.append(node)
            if node in graph.dynamic_frontier:
                dynamic_reachable = True
            if depth[node] >= budget.max_depth:
                if graph.callees(node):
                    reasons.append("depth_budget_exhausted")
                    truncated = True
                continue
            for edge in sorted(graph.callees(node), key=_edge_sort_key):
                if edge.callee_symbol_id in depth:
                    continue
                depth[edge.callee_symbol_id] = depth[node] + 1
                previous[edge.callee_symbol_id] = (node, edge)
                queue.append(edge.callee_symbol_id)

        reached_all.update(reached)
        for node in reached:
            for call in sorted(graph.external_from(node), key=_external_sort_key):
                if call.symbol_fqn not in sink_symbols:
                    continue
                link = _link_certainty(resolver, call, occurrence)
                if link is None:
                    continue
                certainty, note = link
                if note:
                    reasons.append(note)
                collected.append(_build_path(graph, entrypoint, node, previous, call, certainty))

    collected.sort(key=lambda path: (len(path.nodes), tuple(n.node_id for n in path.nodes)))
    deduplicated: dict[str, TracePath] = {path.digest: path for path in collected}
    paths = tuple(deduplicated.values())
    if len(paths) > budget.max_paths_per_finding:
        paths = paths[: budget.max_paths_per_finding]
        reasons.append("path_budget_exhausted")
        truncated = True
    return _Traversal(
        paths, truncated, tuple(dict.fromkeys(reasons)), dynamic_reachable, frozenset(reached_all)
    )


def _link_certainty(
    resolver: DistributionResolver, call: ExternalCall, occurrence: _Occurrence
) -> tuple[str, str] | None:
    """Tie an imported module to this occurrence, or decline to.

    Returning None means the call reaches a same-named symbol from a different
    distribution, which is not evidence about this occurrence at all.
    """
    resolution = resolver.resolve(call.module)
    if resolution.purl_base is None:
        return "ambiguous", "module_distribution_unresolved"
    if resolution.purl_base != occurrence.purl_base:
        return None
    if occurrence.occurrence_id not in resolution.occurrence_ids:
        return None
    if resolution.certainty == "name_match":
        return "ambiguous", "module_distribution_inferred_from_name"
    return "resolved", ""


def _build_path(
    graph: SourceGraph,
    entrypoint: Entrypoint,
    sink_caller: str,
    previous: Mapping[str, tuple[str, CallEdge] | None],
    call: ExternalCall,
    link_certainty: str,
) -> TracePath:
    chain: list[tuple[str, CallEdge | None]] = []
    cursor: str | None = sink_caller
    while cursor is not None:
        step = previous.get(cursor)
        if step is None:
            chain.append((cursor, None))
            break
        parent, edge = step
        chain.append((cursor, edge))
        cursor = parent
    chain.reverse()

    nodes: list[PathNode] = []
    edges: list[PathEdge] = []
    for index, (symbol_id, edge) in enumerate(chain):
        symbol = graph.symbols.get(symbol_id)
        nodes.append(
            PathNode(
                node_id=symbol_id,
                node_type="entrypoint" if index == 0 else (symbol.kind if symbol else "function"),
                label=symbol.qualname if symbol else symbol_id,
                location=SourceLocation.from_span(symbol.span) if symbol else None,
            )
        )
        if edge is not None:
            edges.append(
                PathEdge(
                    from_node=edge.caller_symbol_id,
                    to_node=edge.callee_symbol_id,
                    edge_type="calls",
                    certainty=edge.certainty,
                    resolver_rule=edge.resolver_rule,
                    location=SourceLocation.from_span(edge.span),
                )
            )

    nodes.append(
        PathNode(
            node_id=call.symbol_fqn,
            node_type="external_symbol",
            label=call.symbol_fqn,
            location=SourceLocation.from_span(call.span),
        )
    )
    edges.append(
        PathEdge(
            from_node=sink_caller,
            to_node=call.symbol_fqn,
            edge_type="calls",
            certainty=(
                "resolved"
                if link_certainty == "resolved" and call.certainty == "resolved"
                else "ambiguous"
            ),
            resolver_rule=call.resolver_rule,
            location=SourceLocation.from_span(call.span),
        )
    )
    certainty = (
        "resolved"
        if link_certainty == "resolved" and all(edge.certainty == "resolved" for edge in edges)
        else "ambiguous"
    )
    return TracePath.build(
        entrypoint=entrypoint.symbol_id,
        sink_symbol=call.symbol_fqn,
        certainty=certainty,  # type: ignore[arg-type]
        nodes=tuple(nodes),
        edges=tuple(edges),
    )


def _edge_sort_key(edge: CallEdge) -> tuple:
    return (edge.callee_symbol_id, edge.span.start_line, edge.span.start_col)


def _external_sort_key(call: ExternalCall) -> tuple:
    return (call.symbol_fqn, call.span.start_line, call.span.start_col)


def _coverage(graph: SourceGraph) -> Coverage:
    resolved = sum(1 for e in graph.call_edges if e.certainty == "resolved") + sum(
        1 for c in graph.external_calls if c.certainty == "resolved"
    )
    total = len(graph.call_edges) + len(graph.external_calls) + len(graph.unresolved_calls)
    return Coverage(
        total_files=graph.stats.total_files,
        parsed_files=graph.stats.parsed_files,
        skipped_files=graph.stats.skipped_files,
        total_edges=total,
        resolved_edges=resolved,
        unresolved_edges=total - resolved,
        entrypoints=len(graph.entrypoints),
        parse_errors=graph.stats.parse_errors,
        dynamic_frontier_nodes=len(graph.dynamic_frontier),
    )
