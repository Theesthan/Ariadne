# ADR 0001: use the standard library `ast` module, not tree-sitter

- **Status:** accepted
- **Date:** 2026-12-04
- **Scope:** A02, A03 (`backend/app/languages/python.py`, `ast_graph.py`)
- **Supersedes:** the tree-sitter choice proposed in `docs/PRD_v2_proposed.md` section 5, A02

## Context

PRD v2 A02 says: "Use pinned tree-sitter Python bindings and grammar; test
compatible versions." Tree-sitter is the right default for a multi-language
analyzer: one parser interface, incremental reparsing, error recovery inside a
broken file, and grammars for JS, TS, Java and Go.

Ariadne's P0 scope is Python only, and its deployment target is a Python
serverless function. Those two facts change the calculus.

## Decision

Implement the Python adapter on the standard library `ast` module. Keep a
`LanguageAdapter` protocol (`parse`, `extract_symbols`, `extract_calls`,
`detect_entrypoints`) so a tree-sitter adapter for JS/TS or Java can be added as
one new module, with no change to the graph, the resolver, the catalog or the
traversal.

## Rationale

1. **A native wheel is a deployment liability.** `tree_sitter` plus
   `tree_sitter_python` ship compiled artifacts per interpreter version, ABI and
   platform. On Vercel's Python runtime a wheel that resolves locally and fails in
   the build is a class of outage that buys us nothing at P0, and it works against
   the project's cold-start-under-30-seconds requirement.
2. **`ast` is already pinned, by the interpreter.** The grammar version is the
   Python version. There is no second thing to pin, no grammar/binding
   compatibility matrix to test, and no supply-chain surface added to a
   supply-chain security tool. That last point is not rhetorical: every dependency
   we add is a dependency a reviewer may reasonably ask us about.
3. **The positions are exact.** Since 3.8, every `ast` node carries `lineno`,
   `col_offset`, `end_lineno` and `end_col_offset`. Evidence has to resolve to a
   file and a line range a reviewer can open, and `ast` gives that directly.
4. **Scope analysis is the hard part, and it is parser-independent.** What makes
   `full_load(raw)` a library call in one scope and a local call in another is the
   binding table, not the parse tree. Tree-sitter would not have helped with the
   work that actually took the effort.
5. **Zero install cost.** `import ast` is free, which matters because the API
   imports this module on a cold start.

## Consequences

**Accepted costs**

- **Python only.** `ast` parses Python. A second language needs a second adapter,
  and if that language is JS/TS or Java, tree-sitter is the natural choice. The
  protocol exists for exactly that.
- **No error recovery within a file.** `ast.parse` is all-or-nothing: one syntax
  error loses the whole module, where tree-sitter would still yield a partial
  tree. We handle this by reporting a `parse_error` diagnostic naming the file and
  line and counting it in `coverage.parse_errors`, so a lost file lowers reported
  coverage instead of silently lowering recall. Sibling files still parse.
- **Version skew.** Source using syntax newer than the running interpreter fails
  to parse. It fails loudly, as a diagnostic, which is the acceptable failure.
- **No comments or formatting.** `ast` discards them. We do not need them;
  advisory text and comments are untrusted input, not evidence.

**Reversal path**

Add `backend/app/languages/javascript.py` (or `java.py`) implementing
`LanguageAdapter` on tree-sitter, and pass it in `adapters=`. Per PRD A02, a new
adapter must publish its own coverage matrix and tests before it is enabled.
Nothing in `ast_graph.py`, `symbol_resolution.py`, `sink_catalog.py`,
`ast_reachability.py` or `evidence.py` needs to change: the adapter boundary
returns `SourceSpan`, `SymbolDef`, `RawCall`, `ImportBinding` and
`EntrypointHint`, none of which mention Python.

## Safety note

Parsing is not execution. `ast.parse` reads text and builds a tree; it does not
import, evaluate or run the file. The fixtures under `sample_data/repos/` import
`yaml`, `PIL`, `jinja2` and a package that does not exist at all, and none of
those imports is ever performed. No fixture dependency needs to be installed for
the analysis or the tests to run.
