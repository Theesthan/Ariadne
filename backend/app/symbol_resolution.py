"""Resolve call sites to symbols, and modules to distributions and purls.

Two independent jobs that both answer "what does this name actually refer to":

1. `resolve_calls` turns the adapters' unresolved call sites into typed edges, using
   lexical scope so a shadowed name is never reported as a library call, and the
   full set of parsed modules so cross-file and relative imports resolve.
2. `DistributionResolver` maps an imported module to an installed distribution, a
   purl base and the SBOM occurrences that carry it. Ambiguity and missing
   metadata are reported, never guessed.

Nothing here mutates its inputs; every function returns new objects.
"""
from __future__ import annotations

import builtins
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Literal

from .languages import BindingKind, Diagnostic, ParsedModule, RawCall, SourceSpan, SymbolDef
from .languages.python import (
    DJANGO_URLCONF,
    DYNAMIC_IMPORT_SYMBOLS,
    ENTRY_REFERENCES,
    INHERITED_CONSTRUCTION,
    REFLECTION_NAMES,
)

BUILTIN_NAMES = frozenset(dir(builtins))
Certainty = Literal["resolved", "ambiguous"]
MODULE_QUALNAME = "<module>"
_NAME_SEPARATORS = re.compile(r"[-_.]+")


# ==========================================================================
# call resolution
# ==========================================================================

@dataclass(frozen=True, slots=True)
class CallEdge:
    """A call from one symbol in this repository to another."""

    caller_symbol_id: str
    callee_symbol_id: str
    certainty: Certainty
    resolver_rule: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class ExternalCall:
    """A call from this repository into a symbol outside it."""

    caller_symbol_id: str
    symbol_fqn: str
    module: str
    certainty: Certainty
    resolver_rule: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class UnresolvedCall:
    """A call site the resolver refused to guess at."""

    caller_symbol_id: str
    reason: str
    detail: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class ResolutionResult:
    call_edges: tuple[CallEdge, ...]
    external_calls: tuple[ExternalCall, ...]
    unresolved_calls: tuple[UnresolvedCall, ...]
    diagnostics: tuple[Diagnostic, ...]
    builtin_calls: int
    dynamic_frontier: frozenset[str]
    #: Entry references (a view a URLconf serves, a name a package exports) that resolved to a
    #: symbol here. Kept apart from call edges: nothing calls these, a framework or a user does.
    references: tuple[CallEdge, ...] = ()


def resolve_calls(
    parsed_by_module: Mapping[str, ParsedModule],
    symbols_by_id: Mapping[str, SymbolDef],
    calls: Sequence[RawCall],
) -> ResolutionResult:
    """Bind every call site, recording exactly how each one was decided."""
    edges: list[CallEdge] = []
    references: list[CallEdge] = []
    external: list[ExternalCall] = []
    unresolved: list[UnresolvedCall] = []
    diagnostics: list[Diagnostic] = []
    frontier: set[str] = set()
    builtin_calls = 0

    for call in sorted(calls, key=_call_sort_key):
        outcome = _resolve_call(call, parsed_by_module, symbols_by_id)
        if call.note in ENTRY_REFERENCES:
            # A reference that resolves outside this repository (a framework's own view, a
            # re-exported library name) names no application code. Only an unresolvable one is
            # worth a diagnostic, and neither is a call site, so neither counts toward coverage.
            if isinstance(outcome, CallEdge):
                references.append(replace(outcome, resolver_rule=call.note))
            elif isinstance(outcome, UnresolvedCall) and call.note == DJANGO_URLCONF:
                # A package `__init__` exports submodules and constants as often as callables, so
                # only a route that names nothing resolvable is worth telling a reader about.
                diagnostics.append(
                    Diagnostic(
                        code="unresolved_entry_reference",
                        path=call.span.path,
                        message=f"{call.note} names {'.'.join(call.dotted)}, which did not resolve",
                        span=call.span,
                    )
                )
            continue
        if call.note == INHERITED_CONSTRUCTION and isinstance(outcome, (CallEdge, ExternalCall)):
            outcome = replace(outcome, resolver_rule=INHERITED_CONSTRUCTION)
        if call.deferred and isinstance(outcome, (CallEdge, ExternalCall)):
            outcome = replace(outcome, certainty="ambiguous")
        if isinstance(outcome, CallEdge):
            edges.append(outcome)
        elif isinstance(outcome, ExternalCall):
            external.append(outcome)
            if outcome.symbol_fqn in DYNAMIC_IMPORT_SYMBOLS:
                frontier.add(outcome.caller_symbol_id)
                diagnostics.append(
                    Diagnostic(
                        code="dynamic_import",
                        path=outcome.span.path,
                        message=f"{outcome.symbol_fqn} imports a module chosen at run time",
                        span=outcome.span,
                    )
                )
        elif isinstance(outcome, UnresolvedCall):
            unresolved.append(outcome)
            if outcome.reason in {"reflection", "dynamic_import"}:
                frontier.add(outcome.caller_symbol_id)
        else:
            builtin_calls += 1

    return ResolutionResult(
        call_edges=tuple(edges),
        external_calls=tuple(external),
        unresolved_calls=tuple(unresolved),
        diagnostics=tuple(diagnostics),
        builtin_calls=builtin_calls,
        dynamic_frontier=frozenset(frontier),
        references=tuple(references),
    )


def _call_sort_key(call: RawCall) -> tuple:
    return (
        call.span.path,
        call.span.start_line,
        call.span.start_col,
        call.caller_symbol_id,
        call.dotted,
    )


def _resolve_call(
    call: RawCall,
    parsed_by_module: Mapping[str, ParsedModule],
    symbols_by_id: Mapping[str, SymbolDef],
    *,
    local_types: bool = True,
) -> CallEdge | ExternalCall | UnresolvedCall | None:
    module = call.caller_symbol_id.split(":", 1)[0]
    parsed = parsed_by_module.get(module)
    if parsed is None:
        return UnresolvedCall(call.caller_symbol_id, "caller_module_missing", module, call.span)
    if call.receiver_kind == "dynamic":
        return UnresolvedCall(call.caller_symbol_id, "reflection", call.note, call.span)
    if call.receiver_kind == "self":
        return _resolve_self_call(call, parsed, symbols_by_id)
    if not call.dotted:
        return UnresolvedCall(call.caller_symbol_id, "opaque_callee", call.note, call.span)

    head = call.dotted[0]
    found = _lookup(parsed, call.scope, head)
    if found is None:
        if head in REFLECTION_NAMES:
            return UnresolvedCall(call.caller_symbol_id, "reflection", head, call.span)
        if head in BUILTIN_NAMES:
            return None
        return UnresolvedCall(call.caller_symbol_id, "unresolved_name", head, call.span)

    scope_id, kind = found
    if kind == "import":
        return _resolve_import_call(call, parsed, symbols_by_id, scope_id, head)
    if kind in {"def", "class"}:
        if len(call.dotted) > 1:
            return UnresolvedCall(
                call.caller_symbol_id, "unresolved_receiver_type", ".".join(call.dotted), call.span
            )
        qualname = _qualname_in(scope_id, module, head)
        target = f"{module}:{qualname}"
        if target in symbols_by_id:
            return CallEdge(call.caller_symbol_id, target, "resolved", "local_definition", call.span)
        return UnresolvedCall(call.caller_symbol_id, "unresolved_local_definition", head, call.span)
    if local_types and kind == "assign" and len(call.dotted) == 2:
        typed = _resolve_constructed_receiver(call, parsed_by_module, symbols_by_id, scope_id, head)
        if typed is not None:
            return typed
    return _resolve_shadowed_call(call, parsed, kind, head)


def _resolve_constructed_receiver(
    call: RawCall,
    parsed_by_module: Mapping[str, ParsedModule],
    symbols_by_id: Mapping[str, SymbolDef],
    scope_id: str,
    head: str,
) -> CallEdge | None:
    """`md = ArticleMarkdown(a); md.convert(t)` -> `ArticleMarkdown.convert`.

    Only when the name is bound once in its scope, by a call that resolves to a class in this
    repository, and that class defines the method itself. An inherited method is not looked up
    (base lists are not modelled), and the constructor is resolved without local typing, so
    `a = b.m(); b = a.n()` cannot recurse.
    """
    module = call.caller_symbol_id.split(":", 1)[0]
    ctor = parsed_by_module[module].constructed.get(scope_id, {}).get(head)
    if ctor is None:
        return None
    probe = replace(call, dotted=ctor, scope=scope_id, receiver_kind="name" if len(ctor) == 1 else "attribute")
    owner = _resolve_call(probe, parsed_by_module, symbols_by_id, local_types=False)
    if not isinstance(owner, CallEdge):
        return None
    cls = symbols_by_id.get(owner.callee_symbol_id)
    if cls is None or cls.kind != "class":
        return None
    method = f"{owner.callee_symbol_id}.{call.dotted[1]}"
    target = symbols_by_id.get(method)
    if target is None or target.kind != "method":
        return None
    return CallEdge(call.caller_symbol_id, method, "resolved", "local_constructor_type", call.span)


def _resolve_self_call(
    call: RawCall, parsed: ParsedModule, symbols_by_id: Mapping[str, SymbolDef]
) -> CallEdge | UnresolvedCall:
    module = call.caller_symbol_id.split(":", 1)[0]
    class_scope = _enclosing_class_scope(parsed, call.scope)
    if class_scope is None or len(call.dotted) != 2:
        return UnresolvedCall(
            call.caller_symbol_id, "unresolved_receiver_type", ".".join(call.dotted), call.span
        )
    target = f"{module}:{_qualname_in(class_scope, module, call.dotted[1])}"
    if target in symbols_by_id:
        return CallEdge(call.caller_symbol_id, target, "resolved", "self_method", call.span)
    return UnresolvedCall(
        call.caller_symbol_id, "unresolved_receiver_type", ".".join(call.dotted), call.span
    )


def _resolve_import_call(
    call: RawCall,
    parsed: ParsedModule,
    symbols_by_id: Mapping[str, SymbolDef],
    scope_id: str,
    head: str,
) -> CallEdge | ExternalCall | UnresolvedCall:
    binding = next(
        (b for b in parsed.imports if b.local_name == head and b.scope == scope_id),
        next((b for b in parsed.imports if b.local_name == head), None),
    )
    if binding is None:
        return UnresolvedCall(call.caller_symbol_id, "import_binding_missing", head, call.span)

    tail = ([binding.attr] if binding.attr else []) + list(call.dotted[1:])
    rule = "relative_import_binding" if binding.level else "import_binding"

    if _is_internal(binding.module, symbols_by_id):
        if not tail:
            return UnresolvedCall(
                call.caller_symbol_id, "module_object_called", binding.module, call.span
            )
        target = _internal_target(binding.module, tail, symbols_by_id)
        if target is not None:
            return CallEdge(call.caller_symbol_id, target, "resolved", rule, call.span)
        return UnresolvedCall(
            call.caller_symbol_id,
            "unresolved_internal_attribute",
            f"{binding.module}:{'.'.join(tail)}",
            call.span,
        )

    if not tail:
        return UnresolvedCall(call.caller_symbol_id, "module_object_called", binding.module, call.span)
    return ExternalCall(
        caller_symbol_id=call.caller_symbol_id,
        symbol_fqn=".".join([binding.module, *tail]),
        module=binding.module,
        certainty="resolved",
        resolver_rule=rule,
        span=call.span,
    )


def _resolve_shadowed_call(
    call: RawCall, parsed: ParsedModule, kind: BindingKind, head: str
) -> UnresolvedCall:
    """A local value is being called. Say why we cannot name it, and stop."""
    if len(call.dotted) > 1:
        return UnresolvedCall(
            call.caller_symbol_id, "unresolved_receiver_type", ".".join(call.dotted), call.span
        )
    shadows_import = any(b.local_name == head for b in parsed.imports)
    if shadows_import:
        reason = "shadowed_parameter" if kind == "param" else "shadowed_assignment"
        return UnresolvedCall(call.caller_symbol_id, reason, head, call.span)
    return UnresolvedCall(call.caller_symbol_id, "opaque_callee", f"{kind}:{head}", call.span)


def _internal_target(
    module: str, tail: Sequence[str], symbols_by_id: Mapping[str, SymbolDef]
) -> str | None:
    """Find which prefix of `tail` is a submodule: `from . import views; views.render()`.

    Tries the attribute on the module itself first, then on each deeper submodule, and returns
    the first that names a symbol. Python resolves it the same way: a submodule imported into a
    package is an attribute of it.
    """
    for split in range(len(tail)):
        owner = ".".join([module, *tail[:split]])
        candidate = f"{owner}:{'.'.join(tail[split:])}"
        if candidate in symbols_by_id:
            return candidate
    return None


def _is_internal(module: str, symbols_by_id: Mapping[str, SymbolDef]) -> bool:
    return f"{module}:{MODULE_QUALNAME}" in symbols_by_id


def _lookup(parsed: ParsedModule, scope_id: str, name: str) -> tuple[str, BindingKind] | None:
    """Walk the lexical scope chain, skipping enclosing class scopes as Python does."""
    cursor: str | None = scope_id
    first = True
    while cursor is not None:
        scope = parsed.scopes.get(cursor)
        if scope is None:
            return None
        if first or scope.kind != "class":
            kind = scope.bindings.get(name)
            if kind is not None:
                return cursor, kind
        first = False
        cursor = scope.parent
    return None


def _enclosing_class_scope(parsed: ParsedModule, scope_id: str) -> str | None:
    cursor: str | None = scope_id
    while cursor is not None:
        scope = parsed.scopes.get(cursor)
        if scope is None:
            return None
        if scope.kind == "class":
            return cursor
        cursor = scope.parent
    return None


def _qualname_in(scope_id: str, module: str, name: str) -> str:
    root = module or "<root>"
    if scope_id == root:
        return name
    prefix = scope_id[len(root) + 1 :] if scope_id.startswith(f"{root}.") else scope_id
    return f"{prefix}.{name}" if prefix else name


# ==========================================================================
# module to distribution to purl to occurrence
# ==========================================================================

def normalize_distribution_name(name: str) -> str:
    """PEP 503 normalization: the only comparison that is safe between ecosystems."""
    return _NAME_SEPARATORS.sub("-", name.strip()).lower()


def normalize_purl_base(purl: str) -> str:
    """Strip version, qualifiers and subpath, then normalize the package name."""
    base = purl.strip().split("?", 1)[0].split("#", 1)[0]
    head, sep, tail = base.rpartition("@")
    if sep and "/" not in tail:
        base = head
    prefix, slash, name = base.rpartition("/")
    if not slash:
        return base.lower()
    return f"{prefix.lower()}/{normalize_distribution_name(name)}"


def purl_version(purl: str) -> str | None:
    base = purl.strip().split("?", 1)[0].split("#", 1)[0]
    _, sep, tail = base.rpartition("@")
    return tail if sep and "/" not in tail else None


@dataclass(frozen=True, slots=True)
class DistributionResolution:
    module: str
    distribution: str | None
    purl_base: str | None
    occurrence_ids: tuple[str, ...]
    certainty: Literal["declared_mapping", "lock_metadata", "name_match", "ambiguous", "unresolved"]
    reason: str = ""
    candidates: tuple[str, ...] = ()


class DistributionResolver:
    """Answer "which installed distribution does this module come from".

    Sources, in descending order of trust: an explicit mapping, supplied lock or
    environment metadata, then exact name equality with a distribution already in
    the SBOM. A module with two plausible distributions is reported as ambiguous.
    """

    def __init__(
        self,
        *,
        module_map: Mapping[str, str | Sequence[str]] | None = None,
        lock_metadata: Mapping[str, str | Sequence[str]] | None = None,
        occurrences: Iterable[Mapping[str, object]] = (),
        ecosystem: str = "pypi",
    ):
        self.ecosystem = ecosystem
        self._declared = _as_candidate_map(module_map)
        self._lock = _as_candidate_map(lock_metadata)
        self._by_purl_base: dict[str, list[str]] = {}
        self._names: dict[str, str] = {}
        for raw in occurrences:
            occurrence_id = str(raw.get("occurrence_id") or raw.get("dep_id") or "").strip()
            if not occurrence_id:
                raise ValueError(f"SBOM occurrence is missing occurrence_id: {dict(raw)!r}")
            purl = str(raw.get("purl") or "").strip()
            if not purl:
                raise ValueError(f"SBOM occurrence {occurrence_id!r} is missing a purl")
            base = normalize_purl_base(purl)
            self._by_purl_base.setdefault(base, []).append(occurrence_id)
            name = raw.get("library_name") or base.rpartition("/")[2]
            self._names.setdefault(base, str(name))
        for base in self._by_purl_base:
            self._by_purl_base[base] = sorted(set(self._by_purl_base[base]))
        self._cache: dict[str, DistributionResolution] = {}

    def occurrence_ids_for(self, purl_base: str) -> tuple[str, ...]:
        return tuple(self._by_purl_base.get(normalize_purl_base(purl_base), ()))

    def resolve(self, module: str) -> DistributionResolution:
        cached = self._cache.get(module)
        if cached is None:
            cached = self._resolve(module)
            self._cache[module] = cached
        return cached

    def _resolve(self, module: str) -> DistributionResolution:
        for source, table in (("declared_mapping", self._declared), ("lock_metadata", self._lock)):
            hit = self._longest_prefix(module, table)
            if hit is None:
                continue
            distributions = table[hit]
            bases = tuple(sorted(self._purl_base(d) for d in distributions))
            if len(set(bases)) > 1:
                return DistributionResolution(
                    module, None, None, (), "ambiguous", "multiple_declared_distributions", bases
                )
            base = bases[0]
            return DistributionResolution(
                module,
                distributions[0],
                base,
                tuple(self._by_purl_base.get(base, ())),
                source,  # type: ignore[arg-type]
            )

        base = self._purl_base(module.split(".")[0])
        if base in self._by_purl_base:
            return DistributionResolution(
                module, self._names.get(base), base, tuple(self._by_purl_base[base]), "name_match"
            )
        return DistributionResolution(
            module, None, None, (), "unresolved", "no_distribution_metadata"
        )

    def _purl_base(self, distribution: str) -> str:
        return f"pkg:{self.ecosystem}/{normalize_distribution_name(distribution)}"

    @staticmethod
    def _longest_prefix(module: str, table: Mapping[str, tuple[str, ...]]) -> str | None:
        parts = module.split(".")
        for size in range(len(parts), 0, -1):
            candidate = ".".join(parts[:size])
            if candidate in table:
                return candidate
        return None


def _as_candidate_map(
    raw: Mapping[str, str | Sequence[str]] | None,
) -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for module, value in (raw or {}).items():
        if isinstance(value, str):
            out[module] = (value,)
        else:
            out[module] = tuple(str(v) for v in value)
        if not out[module]:
            raise ValueError(f"module mapping for {module!r} is empty")
    return out
