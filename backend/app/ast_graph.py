"""Turn a source tree into a typed symbol and call graph.

This module owns the boundary: it decides which files are allowed to be read, how
big they may be, and how many. Everything it refuses is recorded as a diagnostic,
because an analysis that quietly skipped half a repository is worse than one that
admits it only saw half.

The call graph is kept separate from the dependency graph in `app.graph`, and it
is NOT a DAG: recursion and mutual calls are real edges. See
docs/adr/0003-separate-call-and-dependency-graphs.md.
"""
from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from .languages import (
    Diagnostic,
    EntrypointHint,
    LanguageAdapter,
    ParsedModule,
    ParseFailure,
    RawCall,
    SourceSpan,
    SymbolDef,
    module_name_for,
)
from .languages.python import MODULE_QUALNAME, PACKAGE_EXPORT, PythonAdapter
from .symbol_resolution import CallEdge, ExternalCall, UnresolvedCall, resolve_calls

#: Directories that never contain first-party application source.
SKIP_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        "site-packages",
        "dist-packages",
        "build",
        "dist",
        ".next",
        ".eggs",
    }
)


@dataclass(frozen=True, slots=True)
class SourceScanLimits:
    """Hard caps on what a single scan may read."""

    max_files: int = 2000
    max_file_bytes: int = 1_000_000
    max_total_bytes: int = 50_000_000


@dataclass(frozen=True, slots=True)
class ModuleNode:
    module: str
    path: str
    source_digest: str


@dataclass(frozen=True, slots=True)
class Entrypoint:
    symbol_id: str
    kind: str
    detail: str
    span: SourceSpan
    #: Never inferred. Only trusted configuration could make this anything else.
    authenticated: str = "unknown"


@dataclass(frozen=True, slots=True)
class ScanStats:
    total_files: int
    parsed_files: int
    skipped_files: int
    parse_errors: int
    truncated: bool
    builtin_calls: int = 0
    directories_skipped: int = 0


@dataclass(frozen=True)
class SourceGraph:
    """The typed result of one scan. Treat every field as read-only."""

    root: str
    source_digest: str
    modules: tuple[ModuleNode, ...]
    symbols: Mapping[str, SymbolDef]
    call_edges: tuple[CallEdge, ...]
    external_calls: tuple[ExternalCall, ...]
    unresolved_calls: tuple[UnresolvedCall, ...]
    entrypoints: tuple[Entrypoint, ...]
    diagnostics: tuple[Diagnostic, ...]
    stats: ScanStats
    dynamic_frontier: frozenset[str]
    #: Identifier reads summed over every parsed file. See ParsedModule.mentions.
    name_mentions: Mapping[str, int] = field(default_factory=dict)
    _callees: Mapping[str, tuple[CallEdge, ...]] = field(repr=False, default_factory=dict)
    _external: Mapping[str, tuple[ExternalCall, ...]] = field(repr=False, default_factory=dict)
    _callers: Mapping[str, tuple[CallEdge, ...]] = field(repr=False, default_factory=dict)

    def callees(self, symbol_id: str) -> tuple[CallEdge, ...]:
        return self._callees.get(symbol_id, ())

    def callers(self, symbol_id: str) -> tuple[CallEdge, ...]:
        return self._callers.get(symbol_id, ())

    def external_from(self, symbol_id: str) -> tuple[ExternalCall, ...]:
        return self._external.get(symbol_id, ())


def build_source_graph(
    repo_path: str | Path,
    *,
    adapters: Sequence[LanguageAdapter] | None = None,
    limits: SourceScanLimits | None = None,
    declared_entrypoints: Sequence[str] = (),
) -> SourceGraph:
    """Parse every supported file under `repo_path` and resolve its call sites."""
    root = _validated_root(repo_path)
    limits = limits or SourceScanLimits()
    adapter_by_extension = _adapter_index(adapters or (PythonAdapter(),))

    diagnostics: list[Diagnostic] = []
    files, truncated, directories_skipped = _discover(
        root, tuple(adapter_by_extension), limits, diagnostics
    )

    parsed_by_module: dict[str, ParsedModule] = {}
    symbols: dict[str, SymbolDef] = {}
    calls: list[RawCall] = []
    hints: list[EntrypointHint] = []
    skipped = 0
    parse_errors = 0
    total_bytes = 0

    for path, rel_path in files:
        try:
            size = path.stat().st_size
        except OSError as exc:
            diagnostics.append(Diagnostic("file_unreadable", rel_path, str(exc)))
            skipped += 1
            continue
        if size > limits.max_file_bytes:
            diagnostics.append(
                Diagnostic(
                    "file_too_large",
                    rel_path,
                    f"{size} bytes exceeds the {limits.max_file_bytes} byte per-file limit",
                )
            )
            skipped += 1
            continue
        if total_bytes + size > limits.max_total_bytes:
            diagnostics.append(
                Diagnostic(
                    "total_byte_budget_exhausted",
                    rel_path,
                    f"stopped after {total_bytes} bytes; limit is {limits.max_total_bytes}",
                )
            )
            truncated = True
            break
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            diagnostics.append(Diagnostic("file_unreadable", rel_path, str(exc)))
            skipped += 1
            continue
        total_bytes += size

        module, is_package = module_name_for(rel_path)
        adapter = adapter_by_extension[path.suffix]
        try:
            parsed = adapter.parse(source, rel_path, module, is_package=is_package)
        except ParseFailure as failure:
            diagnostics.append(failure.diagnostic)
            parse_errors += 1
            continue
        parsed_by_module[module] = parsed
        diagnostics.extend(parsed.diagnostics)
        for symbol in adapter.extract_symbols(parsed):
            symbols[symbol.symbol_id] = symbol
        calls.extend(adapter.extract_calls(parsed))
        hints.extend(adapter.detect_entrypoints(parsed))

    resolution = resolve_calls(parsed_by_module, symbols, calls)
    diagnostics.extend(resolution.diagnostics)
    references = tuple(
        ref
        for ref in resolution.references
        if ref.resolver_rule != PACKAGE_EXPORT or _declares_api(ref.caller_symbol_id, parsed_by_module)
    )
    entrypoints = _entrypoints(hints, declared_entrypoints, symbols, references)
    call_edges = (
        resolution.call_edges + _construction_edges(symbols) + _import_edges(parsed_by_module, symbols)
    )

    modules = tuple(
        sorted(
            (ModuleNode(p.module, p.path, p.source_digest) for p in parsed_by_module.values()),
            key=lambda m: m.path,
        )
    )
    callees: dict[str, list[CallEdge]] = {}
    callers: dict[str, list[CallEdge]] = {}
    for edge in call_edges:
        callees.setdefault(edge.caller_symbol_id, []).append(edge)
        callers.setdefault(edge.callee_symbol_id, []).append(edge)
    mentions: dict[str, int] = {}
    for parsed_module in parsed_by_module.values():
        for name, count in parsed_module.mentions.items():
            mentions[name] = mentions.get(name, 0) + count
        # `from .work import worker as job` makes every read of `job` in this file a read of
        # `worker`. Without this, `pool.map(job, xs)` left `worker` looking unmentioned (dead).
        for binding in parsed_module.imports:
            if binding.attr and binding.local_name != binding.attr:
                aliased = parsed_module.mentions.get(binding.local_name, 0)
                if aliased:
                    mentions[binding.attr] = mentions.get(binding.attr, 0) + aliased
    external: dict[str, list[ExternalCall]] = {}
    for call in resolution.external_calls:
        external.setdefault(call.caller_symbol_id, []).append(call)

    return SourceGraph(
        root=root.as_posix(),
        source_digest=_digest(modules),
        modules=modules,
        symbols=MappingProxyType(dict(sorted(symbols.items()))),
        call_edges=call_edges,
        external_calls=resolution.external_calls,
        unresolved_calls=resolution.unresolved_calls,
        entrypoints=entrypoints,
        diagnostics=tuple(sorted(diagnostics, key=_diagnostic_sort_key)),
        stats=ScanStats(
            total_files=len(files),
            parsed_files=len(parsed_by_module),
            skipped_files=skipped,
            parse_errors=parse_errors,
            truncated=truncated,
            builtin_calls=resolution.builtin_calls,
            directories_skipped=directories_skipped,
        ),
        dynamic_frontier=resolution.dynamic_frontier,
        name_mentions=MappingProxyType(dict(sorted(mentions.items()))),
        _callees=MappingProxyType({k: tuple(v) for k, v in sorted(callees.items())}),
        _external=MappingProxyType({k: tuple(v) for k, v in sorted(external.items())}),
        _callers=MappingProxyType({k: tuple(v) for k, v in sorted(callers.items())}),
    )


# --------------------------------------------------------------------------
# boundary validation and discovery
# --------------------------------------------------------------------------

def _validated_root(repo_path: str | Path) -> Path:
    candidate = Path(repo_path)
    if not candidate.exists():
        raise ValueError(f"source root does not exist: {candidate}")
    if not candidate.is_dir():
        raise ValueError(f"source root is not a directory: {candidate}")
    return candidate.resolve()


def _adapter_index(adapters: Sequence[LanguageAdapter]) -> dict[str, LanguageAdapter]:
    index: dict[str, LanguageAdapter] = {}
    for adapter in adapters:
        for extension in adapter.extensions:
            index[extension] = adapter
    if not index:
        raise ValueError("at least one language adapter is required")
    return index


def _discover(
    root: Path,
    extensions: tuple[str, ...],
    limits: SourceScanLimits,
    diagnostics: list[Diagnostic],
) -> tuple[list[tuple[Path, str]], bool, int]:
    """Collect candidate files in a stable order, refusing anything suspicious."""
    found: list[tuple[Path, str]] = []
    directories_skipped = 0
    queue: list[Path] = [root]
    while queue:
        current = queue.pop(0)
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError as exc:
            diagnostics.append(Diagnostic("directory_unreadable", _rel(root, current), str(exc)))
            continue
        for entry in entries:
            path = Path(entry.path)
            rel = _rel(root, path)
            if entry.is_symlink():
                diagnostics.append(
                    Diagnostic("symlink_refused", rel, "symlinked paths are not analysed")
                )
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name in SKIP_DIRECTORIES:
                    directories_skipped += 1
                    diagnostics.append(
                        Diagnostic("directory_skipped", rel, "excluded from source analysis")
                    )
                    continue
                if not _inside(root, path):
                    diagnostics.append(
                        Diagnostic("path_outside_root", rel, "refused: escapes the source root")
                    )
                    continue
                queue.append(path)
                continue
            if path.suffix not in extensions:
                continue
            if not _inside(root, path):
                diagnostics.append(
                    Diagnostic("path_outside_root", rel, "refused: escapes the source root")
                )
                continue
            found.append((path, rel))

    found.sort(key=lambda item: item[1])
    truncated = False
    if len(found) > limits.max_files:
        diagnostics.append(
            Diagnostic(
                "file_budget_exhausted",
                "",
                f"found {len(found)} files; analysed the first {limits.max_files}",
            )
        )
        found = found[: limits.max_files]
        truncated = True
    return found, truncated, directories_skipped


def _inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except (ValueError, OSError):
        return False
    return True


def _rel(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return path.name


def _entrypoints(
    hints: Sequence[EntrypointHint],
    declared: Sequence[str],
    symbols: Mapping[str, SymbolDef],
    references: Sequence[CallEdge] = (),
) -> tuple[Entrypoint, ...]:
    chosen: dict[str, Entrypoint] = {}
    for hint in hints:
        if hint.symbol_id not in symbols:
            continue
        chosen.setdefault(
            hint.symbol_id, Entrypoint(hint.symbol_id, hint.kind, hint.detail, hint.span)
        )
    methods = _public_methods_by_class(symbols) if references else {}
    for ref in references:
        target = symbols.get(ref.callee_symbol_id)
        if target is None:
            continue
        detail = f"{ref.resolver_rule} at {ref.span.path}:{ref.span.start_line}"
        # A class handed to a framework is constructed and then dispatched to by method name
        # (`get`, `post`, `list`, `create`), so its own public methods are where requests land.
        # Private helpers are left to ordinary `self.` call resolution.
        # ponytail: every public method, not a per-framework hook list. A public method nothing
        # dispatches to is over-counted; an allowlist of Django verbs and DRF hooks is the upgrade
        # if a false positive is ever traced to it.
        targets = [target.symbol_id, *methods.get(target.symbol_id, ())]
        for symbol_id in targets:
            chosen.setdefault(symbol_id, Entrypoint(symbol_id, ref.resolver_rule, detail, ref.span))
    for symbol_id in declared:
        symbol = symbols.get(symbol_id)
        if symbol is None:
            raise ValueError(f"declared entrypoint not found in the source tree: {symbol_id}")
        chosen.setdefault(
            symbol_id, Entrypoint(symbol_id, "declared", "supplied by configuration", symbol.span)
        )
    # Whatever runs an entrypoint imported its module first, and importing a module runs its top
    # level. Found by gorschal/wanish, where `Cleaner(...)` at module scope was reported
    # NOT_OBSERVED once the package's exports made the engine confident enough to answer. Last,
    # so that every kind of entrypoint above, declared ones included, gets its module body.
    for entry in list(chosen.values()):
        body = symbols.get(f"{entry.symbol_id.split(':', 1)[0]}:{MODULE_QUALNAME}")
        if body is not None:
            chosen.setdefault(
                body.symbol_id,
                Entrypoint(body.symbol_id, "import_time", f"module of {entry.symbol_id}", body.span),
            )
    return tuple(sorted(chosen.values(), key=lambda e: e.symbol_id))


#: Top-level package names that hold tests, whose exports no user of the library calls.
TEST_PACKAGES = frozenset({"test", "tests", "testing"})


def _declares_api(exporter_symbol_id: str, parsed: Mapping[str, ParsedModule]) -> bool:
    """Whether a package `__init__` is the distribution's top-level package, and so its API.

    A sub-package's re-exports are an internal convenience and a test package's helpers are not
    called by anyone using the library, so neither is an entry surface. A package is top-level
    when its parent directory is not itself a package, which also covers `src/` layouts.
    """
    module = exporter_symbol_id.split(":", 1)[0]
    exporter = parsed.get(module)
    if exporter is None or not exporter.is_package:
        return False
    parent = module.rpartition(".")[0]
    if parent and parent in parsed and parsed[parent].is_package:
        return False
    name = module.rpartition(".")[2]
    return name not in TEST_PACKAGES and not name.startswith("test_")


def _public_methods_by_class(symbols: Mapping[str, SymbolDef]) -> dict[str, list[str]]:
    """Index once: class symbol id -> its own public methods. One pass, not one per reference,
    because a Django project can route two thousand views."""
    index: dict[str, list[str]] = {}
    for symbol in symbols.values():
        if symbol.kind != "method":
            continue
        owner, _, name = symbol.qualname.rpartition(".")
        if owner and not name.startswith("_"):
            index.setdefault(f"{symbol.module}:{owner}", []).append(symbol.symbol_id)
    return index


def _import_edges(
    parsed: Mapping[str, ParsedModule], symbols: Mapping[str, SymbolDef]
) -> tuple[CallEdge, ...]:
    """An edge from whatever executes an import to the top level of the module it imports.

    `from . import config` runs config.py's top level, so code at module scope in config.py runs
    whenever the importer does. At module scope the importer is the module's own body; inside a
    function it is that function, because the import runs when the function does. Imports in a
    scope that is not a symbol (a lambda, a comprehension) are not modelled.
    """
    owner = {(s.module, s.own_scope): s.symbol_id for s in symbols.values()}
    edges: dict[tuple[str, str], CallEdge] = {}
    for module, parsed_module in parsed.items():
        for binding in parsed_module.imports:
            importer = owner.get((module, binding.scope))
            if importer is None or not binding.runtime:
                continue
            candidates = ([f"{binding.module}.{binding.attr}"] if binding.attr else []) + [binding.module]
            target = next((c for c in candidates if c in parsed and c != module), None)
            if target is None:
                continue
            body = f"{target}:{MODULE_QUALNAME}"
            if body in symbols:
                edges.setdefault(
                    (importer, body), CallEdge(importer, body, "resolved", "module_import", binding.span)
                )
    return tuple(edges[key] for key in sorted(edges))


def _construction_edges(symbols: Mapping[str, SymbolDef]) -> tuple[CallEdge, ...]:
    """An edge from every class to its own `__init__`: constructing the class runs it.

    A construction call already resolves to the class symbol; without this edge the traversal
    stopped there. Found by Aqcurate/lsb-steganography, where `LSBEncode(...)` was reached and
    everything its `__init__` does was not, and the engine answered NOT_OBSERVED. Only `__init__`
    is linked. The class's other methods run only when something calls them.
    """
    edges = []
    for symbol in symbols.values():
        if symbol.kind != "method" or not symbol.qualname.endswith(".__init__"):
            continue
        owner = symbols.get(f"{symbol.module}:{symbol.qualname.removesuffix('.__init__')}")
        if owner is not None and owner.kind == "class":
            edges.append(
                CallEdge(owner.symbol_id, symbol.symbol_id, "resolved", "class_construction", symbol.span)
            )
    return tuple(sorted(edges, key=lambda e: e.caller_symbol_id))


def _diagnostic_sort_key(diagnostic: Diagnostic) -> tuple:
    span = diagnostic.span
    return (
        diagnostic.path,
        span.start_line if span else 0,
        span.start_col if span else 0,
        diagnostic.code,
        diagnostic.message,
    )


def _digest(modules: Sequence[ModuleNode]) -> str:
    sha = hashlib.sha256()
    for module in modules:
        sha.update(f"{module.path}\x00{module.source_digest}\n".encode())
    return sha.hexdigest()
