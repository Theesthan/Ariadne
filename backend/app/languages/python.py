"""Python adapter built on the standard library `ast` module.

See docs/adr/0001-stdlib-ast-over-tree-sitter.md for why this is stdlib `ast` and
not tree-sitter. Nothing here imports anything outside the standard library, and
no fixture code is ever executed: `ast.parse` reads text, it does not run it.

`parse()` does the whole single pass (scopes, imports, symbols, call sites,
entrypoints) and stashes the projections on the returned ParsedModule's `tree`,
which the protocol declares opaque. The three extract methods are then pure
readers. One pass keeps line numbers and ordering identical between them.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field

from . import (
    BindingKind,
    DecoratorRef,
    Diagnostic,
    EntrypointHint,
    ImportBinding,
    ParsedModule,
    ParseFailure,
    RawCall,
    ReceiverKind,
    Scope,
    SourceSpan,
    SymbolDef,
    binding_precedence,
    resolve_relative_module,
)

#: Callables whose return value cannot be named statically.
REFLECTION_NAMES = frozenset(
    {"getattr", "eval", "exec", "compile", "__import__", "vars", "globals", "locals"}
)
#: Library symbols that import a module chosen at run time.
DYNAMIC_IMPORT_SYMBOLS = frozenset({"importlib.import_module", "importlib.__import__"})
#: Decorator attributes that register an HTTP or websocket handler.
ROUTE_ATTRS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "trace", "route", "api_route", "websocket"}
)
#: (module, attribute) pairs whose construction marks a web-framework object.
FRAMEWORK_CONSTRUCTORS: dict[tuple[str, str], str] = {
    ("fastapi", "FastAPI"): "fastapi",
    ("fastapi", "APIRouter"): "fastapi",
    ("flask", "Flask"): "flask",
    ("flask", "Blueprint"): "flask",
}
MODULE_QUALNAME = "<module>"
MAIN_GUARD_QUALNAME = "__main__"


@dataclass
class _MutScope:
    scope_id: str
    parent: str | None
    kind: str
    bindings: dict[str, BindingKind] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PythonTree:
    """Opaque payload handed back through ParsedModule.tree."""

    ast_module: ast.Module
    symbols: tuple[SymbolDef, ...]
    calls: tuple[RawCall, ...]
    entrypoints: tuple[EntrypointHint, ...]


class PythonAdapter:
    """Extraction for Python source. Stateless: every call is independent."""

    name = "python"
    extensions = (".py",)

    def parse(self, source: str, rel_path: str, module: str, *, is_package: bool) -> ParsedModule:
        digest = hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()
        try:
            tree = ast.parse(source, filename=rel_path)
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", None) or 1
            col = getattr(exc, "offset", None) or 0
            raise ParseFailure(
                Diagnostic(
                    code="parse_error",
                    path=rel_path,
                    message=f"{type(exc).__name__}: {exc}",
                    span=SourceSpan(rel_path, max(line, 1), max(col, 0), max(line, 1), max(col, 0)),
                )
            ) from exc
        extractor = _Extractor(module=module, rel_path=rel_path, is_package=is_package)
        extractor.run(tree)
        return ParsedModule(
            module=module,
            path=rel_path,
            source_digest=digest,
            is_package=is_package,
            tree=PythonTree(
                ast_module=tree,
                symbols=tuple(extractor.symbols),
                calls=tuple(extractor.calls),
                entrypoints=tuple(extractor.entrypoints),
            ),
            scopes={
                sid: Scope(sid, s.parent, s.kind, dict(s.bindings))  # type: ignore[arg-type]
                for sid, s in extractor.scopes.items()
            },
            imports=tuple(extractor.imports),
            diagnostics=tuple(extractor.diagnostics),
        )

    def extract_symbols(self, parsed: ParsedModule) -> tuple[SymbolDef, ...]:
        return _payload(parsed).symbols

    def extract_calls(self, parsed: ParsedModule) -> tuple[RawCall, ...]:
        return _payload(parsed).calls

    def detect_entrypoints(self, parsed: ParsedModule) -> tuple[EntrypointHint, ...]:
        return _payload(parsed).entrypoints


def _payload(parsed: ParsedModule) -> PythonTree:
    if not isinstance(parsed.tree, PythonTree):
        raise TypeError(f"{parsed.path}: not parsed by the Python adapter")
    return parsed.tree


class _Extractor:
    """One recursive pass over a module, maintaining explicit scope stacks."""

    def __init__(self, *, module: str, rel_path: str, is_package: bool):
        self.module = module
        self.path = rel_path
        self.is_package = is_package
        self.scopes: dict[str, _MutScope] = {}
        self.imports: list[ImportBinding] = []
        self.symbols: list[SymbolDef] = []
        self.calls: list[RawCall] = []
        self.entrypoints: list[EntrypointHint] = []
        self.diagnostics: list[Diagnostic] = []
        self.framework_objects: dict[str, str] = {}
        self._scopes: list[str] = []
        self._symbols: list[str] = []
        self._quals: list[str] = []

    # -- infrastructure ----------------------------------------------------
    def _span(self, node: ast.AST) -> SourceSpan:
        start = getattr(node, "lineno", 1) or 1
        end = getattr(node, "end_lineno", None) or start
        return SourceSpan(
            self.path,
            start,
            getattr(node, "col_offset", 0) or 0,
            end,
            getattr(node, "end_col_offset", 0) or 0,
        )

    def _push_scope(self, scope_id: str, kind: str) -> None:
        parent = self._scopes[-1] if self._scopes else None
        self.scopes.setdefault(scope_id, _MutScope(scope_id, parent, kind))
        self._scopes.append(scope_id)

    def _bind(self, name: str, kind: BindingKind, node: ast.AST) -> None:
        scope = self.scopes[self._scopes[-1]]
        existing = scope.bindings.get(name)
        if existing is not None and binding_precedence(existing) >= binding_precedence(kind):
            return
        if existing == "import":
            self.diagnostics.append(
                Diagnostic(
                    code="shadowed_import",
                    path=self.path,
                    message=(
                        f"{name} is bound as {kind} in scope {scope.scope_id}, shadowing an "
                        f"import of the same name; calls here are not library calls"
                    ),
                    span=self._span(node),
                )
            )
        scope.bindings[name] = kind

    def _symbol_id(self, qualname: str) -> str:
        return f"{self.module}:{qualname}"

    # -- entry point -------------------------------------------------------
    def run(self, tree: ast.Module) -> None:
        module_scope = self.module or "<root>"
        self._push_scope(module_scope, "module")
        module_symbol = self._symbol_id(MODULE_QUALNAME)
        self._symbols.append(module_symbol)
        last_line = tree.body[-1].end_lineno if tree.body else None
        span = SourceSpan(self.path, 1, 0, max(last_line or 1, 1), 0)
        self.symbols.append(
            SymbolDef(
                symbol_id=module_symbol,
                module=self.module,
                qualname=MODULE_QUALNAME,
                kind="module",
                span=span,
                scope=module_scope,
                own_scope=module_scope,
            )
        )
        self._block(tree.body)
        self._symbols.pop()
        self._scopes.pop()

    def _block(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            self._stmt(stmt)

    # -- statements --------------------------------------------------------
    def _stmt(self, node: ast.stmt) -> None:
        if isinstance(node, ast.Import):
            self._import(node)
        elif isinstance(node, ast.ImportFrom):
            self._import_from(node)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._function(node)
        elif isinstance(node, ast.ClassDef):
            self._class(node)
        elif isinstance(node, ast.If) and self._is_main_guard(node):
            self._main_guard(node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind_target(target, "assign")
            self._assign_value(node)
            self._expr(node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            self._bind_target(node.target, "assign")
            if node.value is not None:
                self._expr(node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self._bind_target(node.target, "loop")
            self._expr(node.iter)
            self._block(node.body)
            self._block(node.orelse)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._expr(item.context_expr)
                if item.optional_vars is not None:
                    self._bind_target(item.optional_vars, "with")
            self._block(node.body)
        elif isinstance(node, ast.Try):
            self._block(node.body)
            for handler in node.handlers:
                if handler.name:
                    self._bind(handler.name, "except", handler)
                if handler.type is not None:
                    self._expr(handler.type)
                self._block(handler.body)
            self._block(node.orelse)
            self._block(node.finalbody)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            return
        else:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.stmt):
                    self._stmt(child)
                elif isinstance(child, ast.expr):
                    self._expr(child)

    def _import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                local, target = alias.asname, alias.name
            else:
                local = target = alias.name.split(".")[0]
            self.imports.append(
                ImportBinding(local, target, None, self._span(node), self._scopes[-1])
            )
            self._bind(local, "import", node)

    def _import_from(self, node: ast.ImportFrom) -> None:
        level = node.level or 0
        target = resolve_relative_module(
            self.module, level, node.module or "", is_package=self.is_package
        )
        if target is None:
            self.diagnostics.append(
                Diagnostic(
                    code="unresolved_relative_import",
                    path=self.path,
                    message=f"cannot resolve a level-{level} relative import from {self.module}",
                    span=self._span(node),
                )
            )
            return
        for alias in node.names:
            if alias.name == "*":
                self.diagnostics.append(
                    Diagnostic(
                        code="star_import",
                        path=self.path,
                        message=f"star import from {target} hides which names are bound",
                        span=self._span(node),
                    )
                )
                continue
            local = alias.asname or alias.name
            self.imports.append(
                ImportBinding(local, target, alias.name, self._span(node), self._scopes[-1], level)
            )
            self._bind(local, "import", node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._bind(node.name, "def", node)
        decorators = self._decorators(node)
        parent_scope = self.scopes[self._scopes[-1]]
        qualname = ".".join([*self._quals, node.name])
        symbol_id = self._symbol_id(qualname)
        own_scope = f"{self._scopes[-1]}.{node.name}"
        self.symbols.append(
            SymbolDef(
                symbol_id=symbol_id,
                module=self.module,
                qualname=qualname,
                kind="method" if parent_scope.kind == "class" else "function",
                span=self._span(node),
                scope=self._scopes[-1],
                own_scope=own_scope,
                decorators=decorators,
            )
        )
        self._register_route(symbol_id, decorators)
        self._push_scope(own_scope, "function")
        self._symbols.append(symbol_id)
        self._quals.append(node.name)
        for arg in self._args(node.args):
            self._bind(arg, "param", node)
        for default in list(node.args.defaults) + [d for d in node.args.kw_defaults if d]:
            self._expr(default)
        self._block(node.body)
        self._quals.pop()
        self._symbols.pop()
        self._scopes.pop()

    @staticmethod
    def _args(args: ast.arguments) -> list[str]:
        names = [a.arg for a in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)]
        if args.vararg:
            names.append(args.vararg.arg)
        if args.kwarg:
            names.append(args.kwarg.arg)
        return names

    def _class(self, node: ast.ClassDef) -> None:
        self._bind(node.name, "class", node)
        decorators = self._decorators(node)
        qualname = ".".join([*self._quals, node.name])
        own_scope = f"{self._scopes[-1]}.{node.name}"
        self.symbols.append(
            SymbolDef(
                symbol_id=self._symbol_id(qualname),
                module=self.module,
                qualname=qualname,
                kind="class",
                span=self._span(node),
                scope=self._scopes[-1],
                own_scope=own_scope,
                decorators=decorators,
            )
        )
        for base in node.bases:
            self._expr(base)
        self._push_scope(own_scope, "class")
        self._quals.append(node.name)
        self._block(node.body)
        self._quals.pop()
        self._scopes.pop()

    def _decorators(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        refs: list[DecoratorRef] = []
        for dec in node.decorator_list:
            expr = dec.func if isinstance(dec, ast.Call) else dec
            dotted, _, _ = self._callee(expr)
            refs.append(DecoratorRef(dotted, self._span(dec)))
        return tuple(refs)

    def _register_route(self, symbol_id: str, decorators: tuple[DecoratorRef, ...]) -> None:
        for ref in decorators:
            if len(ref.dotted) < 2 or ref.dotted[-1] not in ROUTE_ATTRS:
                continue
            framework = self.framework_objects.get(ref.dotted[0])
            kind = f"{framework}_route" if framework else "route_unverified"
            detail = ".".join(ref.dotted)
            self.entrypoints.append(EntrypointHint(symbol_id, kind, detail, ref.span))
            return

    def _assign_value(self, node: ast.Assign) -> None:
        """Record `app = FastAPI()` so route decorators can name their framework."""
        if self._scopes[-1] != (self.module or "<root>") or not isinstance(node.value, ast.Call):
            return
        dotted, _, _ = self._callee(node.value.func)
        if not dotted:
            return
        pair = self._import_pair(dotted)
        framework = FRAMEWORK_CONSTRUCTORS.get(pair) if pair else None
        if framework is None:
            return
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.framework_objects[target.id] = framework

    def _import_pair(self, dotted: tuple[str, ...]) -> tuple[str, str] | None:
        """Expand a dotted callee through this module's imports to (module, attr)."""
        binding = next((b for b in self.imports if b.local_name == dotted[0]), None)
        if binding is None:
            return None
        parts = [binding.module] + ([binding.attr] if binding.attr else []) + list(dotted[1:])
        if len(parts) < 2:
            return None
        return parts[0], parts[-1]

    def _main_guard(self, node: ast.If) -> None:
        qualname = MAIN_GUARD_QUALNAME
        symbol_id = self._symbol_id(qualname)
        own_scope = f"{self._scopes[-1]}.{qualname}"
        self.symbols.append(
            SymbolDef(
                symbol_id=symbol_id,
                module=self.module,
                qualname=qualname,
                kind="function",
                span=self._span(node),
                scope=self._scopes[-1],
                own_scope=own_scope,
            )
        )
        self.entrypoints.append(
            EntrypointHint(symbol_id, "main_guard", '__name__ == "__main__"', self._span(node))
        )
        self._push_scope(own_scope, "main_guard")
        self._symbols.append(symbol_id)
        self._quals.append(qualname)
        self._block(node.body)
        self._quals.pop()
        self._symbols.pop()
        self._scopes.pop()
        self._block(node.orelse)

    @staticmethod
    def _is_main_guard(node: ast.If) -> bool:
        test = node.test
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return False
        if not isinstance(test.ops[0], ast.Eq):
            return False

        def is_name(n: ast.AST) -> bool:
            return isinstance(n, ast.Name) and n.id == "__name__"

        def is_main(n: ast.AST) -> bool:
            return isinstance(n, ast.Constant) and n.value == "__main__"

        left, right = test.left, test.comparators[0]
        return (is_name(left) and is_main(right)) or (is_main(left) and is_name(right))

    def _bind_target(self, target: ast.expr, kind: BindingKind) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, kind, target)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind_target(element, kind)

    # -- expressions -------------------------------------------------------
    def _expr(self, node: ast.expr | None) -> None:
        if node is None:
            return
        if isinstance(node, ast.Call):
            dotted, receiver, note = self._callee(node.func)
            self.calls.append(
                RawCall(
                    dotted=dotted,
                    span=self._span(node),
                    caller_symbol_id=self._symbols[-1],
                    scope=self._scopes[-1],
                    receiver_kind=receiver,
                    note=note,
                )
            )
            if receiver == "dynamic":
                self.diagnostics.append(
                    Diagnostic(
                        code="reflection",
                        path=self.path,
                        message=f"callee resolved at run time via {note or 'a call result'}",
                        span=self._span(node),
                    )
                )
            if not dotted or receiver in {"dynamic", "other"}:
                self._expr(node.func)
            for arg in node.args:
                self._expr(arg)
            for keyword in node.keywords:
                self._expr(keyword.value)
            return
        if isinstance(node, ast.Lambda):
            own_scope = f"{self._scopes[-1]}.<lambda>"
            self._push_scope(own_scope, "function")
            for arg in self._args(node.args):
                self._bind(arg, "param", node)
            self._expr(node.body)
            self._scopes.pop()
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                self._bind_target(generator.target, "comprehension")
                self._expr(generator.iter)
                for condition in generator.ifs:
                    self._expr(condition)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self._expr(child)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._expr(child)
            elif isinstance(child, ast.stmt):
                self._stmt(child)

    def _callee(self, func: ast.expr) -> tuple[tuple[str, ...], ReceiverKind, str]:
        parts: list[str] = []
        cursor: ast.expr = func
        while isinstance(cursor, ast.Attribute):
            parts.append(cursor.attr)
            cursor = cursor.value
        if isinstance(cursor, ast.Name):
            parts.append(cursor.id)
            dotted = tuple(reversed(parts))
            if dotted[0] == "self" and len(dotted) > 1:
                return dotted, "self", ""
            return dotted, ("attribute" if len(dotted) > 1 else "name"), ""
        if isinstance(cursor, ast.Call):
            inner, _, _ = self._callee(cursor.func)
            if inner and inner[-1] in REFLECTION_NAMES:
                return (), "dynamic", inner[-1]
            return (), "other", "call_result_callee"
        return (), "other", type(cursor).__name__
