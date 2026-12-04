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
from .languages.python import PythonAdapter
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
    _callees: Mapping[str, tuple[CallEdge, ...]] = field(repr=False, default_factory=dict)
    _external: Mapping[str, tuple[ExternalCall, ...]] = field(repr=False, default_factory=dict)

    def callees(self, symbol_id: str) -> tuple[CallEdge, ...]:
        return self._callees.get(symbol_id, ())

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
    entrypoints = _entrypoints(hints, declared_entrypoints, symbols)

    modules = tuple(
        sorted(
            (ModuleNode(p.module, p.path, p.source_digest) for p in parsed_by_module.values()),
            key=lambda m: m.path,
        )
    )
    callees: dict[str, list[CallEdge]] = {}
    for edge in resolution.call_edges:
        callees.setdefault(edge.caller_symbol_id, []).append(edge)
    external: dict[str, list[ExternalCall]] = {}
    for call in resolution.external_calls:
        external.setdefault(call.caller_symbol_id, []).append(call)

    return SourceGraph(
        root=root.as_posix(),
        source_digest=_digest(modules),
        modules=modules,
        symbols=MappingProxyType(dict(sorted(symbols.items()))),
        call_edges=resolution.call_edges,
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
        _callees=MappingProxyType({k: tuple(v) for k, v in sorted(callees.items())}),
        _external=MappingProxyType({k: tuple(v) for k, v in sorted(external.items())}),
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
) -> tuple[Entrypoint, ...]:
    chosen: dict[str, Entrypoint] = {}
    for hint in hints:
        if hint.symbol_id not in symbols:
            continue
        chosen.setdefault(
            hint.symbol_id, Entrypoint(hint.symbol_id, hint.kind, hint.detail, hint.span)
        )
    for symbol_id in declared:
        symbol = symbols.get(symbol_id)
        if symbol is None:
            raise ValueError(f"declared entrypoint not found in the source tree: {symbol_id}")
        chosen.setdefault(
            symbol_id, Entrypoint(symbol_id, "declared", "supplied by configuration", symbol.span)
        )
    return tuple(sorted(chosen.values(), key=lambda e: e.symbol_id))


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
