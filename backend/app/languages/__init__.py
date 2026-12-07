"""Language adapter protocol and the value types every adapter speaks.

Extraction is deliberately dependency-light: plain frozen dataclasses, no pydantic
and no parser library. `app.evidence` owns the pydantic export models, so importing
this package costs nothing on a serverless cold start.

An adapter has four jobs, in this order:

    parse(source, rel_path, module)   read text into a ParsedModule (and its scopes)
    extract_symbols(parsed)           the module's functions, classes and methods
    extract_calls(parsed)             every call site, still unresolved
    detect_entrypoints(parsed)        routes, CLI mains and other reachability roots

Resolution is NOT an adapter job. `app.symbol_resolution` resolves call sites once
every module in the repository has been parsed, which is what makes cross-file and
relative imports work. Adding a language therefore means adding one module here,
not touching the graph or the traversal.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

BindingKind = Literal[
    "import", "def", "class", "param", "assign", "loop", "with", "except", "comprehension"
]
SymbolKind = Literal["module", "function", "method", "class"]
ScopeKind = Literal["module", "function", "class", "main_guard"]
ReceiverKind = Literal["name", "attribute", "self", "dynamic", "other"]

# Bindings that take precedence over an import of the same name in the same scope.
# A local `def load` wins over `from yaml import load`, which is exactly what stops a
# shadowed name from being reported as a library call.
_PRECEDENCE: dict[str, int] = {
    "def": 4,
    "class": 4,
    "param": 3,
    "assign": 3,
    "loop": 3,
    "with": 3,
    "except": 3,
    "comprehension": 3,
    "import": 2,
}


def binding_precedence(kind: str) -> int:
    return _PRECEDENCE.get(kind, 0)


@dataclass(frozen=True, slots=True)
class SourceSpan:
    """Repo-relative file plus an inclusive line range and zero-based columns."""

    path: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "start_line": self.start_line,
            "start_col": self.start_col,
            "end_line": self.end_line,
            "end_col": self.end_col,
        }


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """Something the analyzer could not do, recorded rather than swallowed."""

    code: str
    path: str
    message: str
    span: SourceSpan | None = None


@dataclass(frozen=True, slots=True)
class ImportBinding:
    """One name this module binds to something outside it.

    `module` is already absolute: relative imports are resolved during parse, so
    downstream code never has to know about leading dots.
    """

    local_name: str
    module: str
    attr: str | None
    span: SourceSpan
    scope: str
    level: int = 0
    #: False under `if TYPE_CHECKING:`, which is never true at run time.
    runtime: bool = True


@dataclass(frozen=True, slots=True)
class DecoratorRef:
    dotted: tuple[str, ...]
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class SymbolDef:
    symbol_id: str
    module: str
    qualname: str
    kind: SymbolKind
    span: SourceSpan
    scope: str
    own_scope: str
    decorators: tuple[DecoratorRef, ...] = ()


@dataclass(frozen=True, slots=True)
class RawCall:
    """An unresolved call site.

    `dotted` is the attribute chain rooted at a plain name, so `yaml.full_load(x)`
    gives ("yaml", "full_load") and `_yload(x)` gives ("_yload",). An empty tuple
    means the callee is not a name at all.
    """

    dotted: tuple[str, ...]
    span: SourceSpan
    caller_symbol_id: str
    scope: str
    receiver_kind: ReceiverKind
    note: str = ""
    #: Inside a lambda body: it runs when the lambda is called, which nothing here tracks.
    deferred: bool = False


@dataclass(frozen=True, slots=True)
class EntrypointHint:
    symbol_id: str
    kind: str
    detail: str
    span: SourceSpan


@dataclass(frozen=True, slots=True)
class Scope:
    scope_id: str
    parent: str | None
    kind: ScopeKind
    bindings: Mapping[str, BindingKind] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ParsedModule:
    """A successfully parsed file plus the scope table computed while parsing.

    `tree` is opaque to everything outside the adapter that produced it.
    """

    module: str
    path: str
    source_digest: str
    is_package: bool
    tree: Any
    scopes: Mapping[str, Scope]
    imports: tuple[ImportBinding, ...]
    diagnostics: tuple[Diagnostic, ...] = ()
    #: How often each identifier is read in this file, as a name or an attribute. Lets the engine
    #: tell code nothing mentions (dead) from code mentioned somewhere it could not follow.
    mentions: Mapping[str, int] = field(default_factory=dict)
    #: scope id -> local name -> the callee of the one call it was assigned from, for names bound
    #: exactly once in that scope. The resolver uses it to type `md = C(); md.m()`.
    constructed: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)


class ParseFailure(Exception):
    """Raised by an adapter when a file cannot be parsed at all."""

    def __init__(self, diagnostic: Diagnostic):
        super().__init__(diagnostic.message)
        self.diagnostic = diagnostic


@runtime_checkable
class LanguageAdapter(Protocol):
    """What a language has to provide to join the reachability analysis."""

    name: str
    extensions: tuple[str, ...]

    def parse(self, source: str, rel_path: str, module: str, *, is_package: bool) -> ParsedModule:
        """Parse one file. Raise ParseFailure with a diagnostic if it cannot be read."""

    def extract_symbols(self, parsed: ParsedModule) -> tuple[SymbolDef, ...]:
        ...

    def extract_calls(self, parsed: ParsedModule) -> tuple[RawCall, ...]:
        ...

    def detect_entrypoints(self, parsed: ParsedModule) -> tuple[EntrypointHint, ...]:
        ...


def module_name_for(rel_path: str) -> tuple[str, bool]:
    """Map a repo-relative path to a dotted module name and a package flag."""
    parts = rel_path.replace("\\", "/").split("/")
    stem = parts[-1].rsplit(".", 1)[0]
    is_package = stem == "__init__"
    parts = parts[:-1] if is_package else [*parts[:-1], stem]
    return ".".join(p for p in parts if p), is_package


def resolve_relative_module(current: str, level: int, target: str, *, is_package: bool) -> str | None:
    """Turn `from ..x import y` inside `current` into an absolute module name."""
    if level <= 0:
        return target or None
    parts = current.split(".") if current else []
    if not is_package:
        parts = parts[:-1]
    if level - 1 > len(parts):
        return None
    base = parts[: len(parts) - (level - 1)]
    tail = [p for p in target.split(".") if p] if target else []
    combined = base + tail
    return ".".join(combined) if combined else None
