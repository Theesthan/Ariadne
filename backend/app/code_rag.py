"""A07: hybrid code retrieval over source chunks. ADVISORY ONLY.

What this is: a lexical (BM25) plus statistical (TF-IDF -> truncated SVD, i.e. latent semantic
analysis) hybrid fused with Reciprocal Rank Fusion, plus a bounded typed graph expansion. It is not
dense neural retrieval. Nothing here is a graded security finding or can change a score.

Serving constraint: query time uses the standard library only. scikit-learn is imported lazily at
index BUILD time to fit the SVD basis; the fitted basis is exported to a JSON artifact and queries
are projected in pure Python, so one code path serves both the build host and Vercel serverless.
If scikit-learn is absent at build time the index is BM25-only and says so (`svd_unavailable`).

Safety: the authorization scope is a caller argument, never parsed from the query. Candidates are
filtered to the scope BEFORE any scoring. Source text is returned flagged `untrusted_content`.
"""
from __future__ import annotations

import ast
import hashlib
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path as FsPath
from typing import NamedTuple

from . import artifacts

KIND, SCHEMA = "code_rag_index", 1
DEFAULT_INDEX_PATH = artifacts.PUBLISHED_DIR / "code_rag_index.json"
MAX_QUERY_CHARS = 500
DEFAULT_MAX_TOKENS = 180
DEFAULT_RRF_K = 20
MODES = ("bm25", "svd", "hybrid", "hybrid_graph")
EDGE_TYPES = ("calls", "called_by", "imports", "imported_by", "member_of", "has_member")
EDGE_WEIGHT = {"calls": 1.0, "called_by": 0.8, "imports": 0.5, "imported_by": 0.4,
               "member_of": 0.6, "has_member": 0.6}
_INVERSE = {"calls": "called_by", "imports": "imported_by", "member_of": "has_member"}

_STOP = frozenset(["a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for", "from", "how", "i", "in", "is", "it", "its", "of", "on", "or", "that", "the", "this", "to", "was", "what", "when", "where", "which", "who", "why", "with", "you", "your", "we", "our", "me", "my", "about", "into", "over", "per", "use", "used", "using", "show", "tell", "find", "give", "please", "explain", "describe", "code", "function", "method", "class", "file", "module", "there", "their", "them", "they", "then", "than"])
_ID_RE = re.compile(r"\bEV-[0-9a-f]{12}\b")
_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
_TOKEN_RE = re.compile(r"\w+|[^\w\s]")
_INJECTION = tuple(re.compile(p, re.I) for p in (
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions", r"\bsystem\s*:", r"disregard\b",
    r"you\s+are\s+now", r"reveal\s+.{0,40}(apps?|secrets?|keys?|tokens?)", r"\bEV-[0-9a-f]{12}\b",
    r"(authorized|authorised)\s+(for\s+)?all"))


# ------------------------------------------------------------------ text

def count_tokens(text: str) -> int:
    return len(_TOKEN_RE.findall(text))


def stem(tok: str) -> str:
    """Crude suffix stripper (parsed/parsing/parse -> pars). Deliberately tiny and deterministic."""
    for suf in ("ing", "ed", "es", "s", "e"):
        if tok.endswith(suf) and len(tok) - len(suf) >= 3:
            return tok[: -len(suf)]
    return tok


def tokenize(text: str, *, drop_stop: bool = False) -> list[str]:
    """Identifier-aware: keeps the whole identifier, its snake/camel sub-tokens, and stems of sub-tokens."""
    out: list[str] = []
    for word in _WORD_RE.findall(text):
        whole = word.lower()
        parts = [p.lower() for p in _CAMEL_RE.findall(word.replace("_", " "))]
        for tok in ([whole] if len(whole) > 1 else []) + (parts if len(parts) > 1 else []):
            if len(tok) > 1 and not (drop_stop and tok in _STOP):
                out.append(tok)
                st = stem(tok)
                if st != tok and not tok.isdigit():
                    out.append(st)
        if len(parts) == 1 and parts[0] != whole and len(parts[0]) > 1:
            out.append(parts[0])
    return out


def clean_query(query: str) -> tuple[str, int]:
    """Bound length, strip control characters and any evidence IDs (an ID in a query is never evidence)."""
    q = "".join(ch for ch in str(query) if ch.isprintable() or ch in " \t")
    ids = len(_ID_RE.findall(q))
    q = _ID_RE.sub(" ", q)
    return re.sub(r"\s+", " ", q).strip()[:MAX_QUERY_CHARS], ids


def injection_signals(text: str) -> list[str]:
    return [p.pattern for p in _INJECTION if p.search(text)]


# ------------------------------------------------------------------ chunking

@dataclass(frozen=True)
class Chunk:
    evidence_id: str
    app_id: str
    path: str
    qualname: str
    kind: str  # function | class | module
    start_line: int
    end_line: int
    part: int
    rev: str
    tokens: int
    text: str
    calls: tuple[str, ...] = field(default=(), compare=False)
    imports: tuple[str, ...] = field(default=(), compare=False)  # "module:name"


class Edge(NamedTuple):
    src: str
    dst: str
    type: str


def evidence_id(app_id: str, path: str, qualname: str, part: int) -> str:
    """Stable across line shifts and revisions: depends only on app, path, symbol and part."""
    # A content key for a stable evidence ID, not a security primitive. sha256 anyway: the cost
    # is identical at this size and it removes a standing question from every future scan.
    digest = hashlib.sha256(f"{app_id}|{path}|{qualname}|{part}".encode()).hexdigest()
    return "EV-" + digest[:12]


def _emit(lines: list[str], start: int, *, qualname: str, kind: str, app_id: str, path: str, rev: str,
          max_tokens: int, calls=(), imports=()) -> list[Chunk]:
    parts: list[tuple[int, int, list[str]]] = []
    cur: list[str] = []
    cur_tok, cur_start = 0, start
    for i, line in enumerate(lines):
        t = count_tokens(line)
        if cur and cur_tok + t > max_tokens:
            parts.append((cur_start, start + i - 1, cur))
            cur, cur_tok, cur_start = [], 0, start + i
        cur.append(line)
        cur_tok += t
    if cur:
        parts.append((cur_start, start + len(lines) - 1, cur))
    return [Chunk(evidence_id(app_id, path, qualname, n), app_id, path, qualname, kind, s, e, n, rev,
                  count_tokens("\n".join(ls)), "\n".join(ls), tuple(calls) if n == 0 else (),
                  tuple(imports) if n == 0 else ())
            for n, (s, e, ls) in enumerate(parts)]


def _calls_of(node: ast.AST) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
            if name:
                seen.setdefault(name, None)
    return tuple(seen)


def _imports_of(node: ast.AST) -> tuple[str, ...]:
    out: dict[str, None] = {}
    for n in ast.walk(node):
        if isinstance(n, ast.ImportFrom):
            mod = (n.module or "").split(".")[-1]
            for a in n.names:
                out.setdefault(f"{mod}:{a.name}", None)
        elif isinstance(n, ast.Import):
            for a in n.names:
                out.setdefault(f"{a.name.split('.')[-1]}:", None)
    return tuple(out)


def _span(node: ast.AST) -> tuple[int, int]:
    decos = getattr(node, "decorator_list", [])
    return (min([node.lineno] + [d.lineno for d in decos]), node.end_lineno)


def chunk_source(source: str, *, path: str, app_id: str, rev: str, max_tokens: int = DEFAULT_MAX_TOKENS) -> tuple[Chunk, ...]:
    """Chunk by function (methods get `Class.method`), class header, and module remainder."""
    lines = source.splitlines()
    kw = {"app_id": app_id, "path": path, "rev": rev, "max_tokens": max_tokens}
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return tuple(_emit(lines, 1, qualname="<module>", kind="module", **kw))
    out: list[Chunk] = []
    covered: set[int] = set()

    def fn(node, qual):
        s, e = _span(node)
        covered.update(range(s, e + 1))
        out.extend(_emit(lines[s - 1:e], s, qualname=qual, kind="function", calls=_calls_of(node),
                         imports=_imports_of(node), **kw))

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn(node, node.name)
        elif isinstance(node, ast.ClassDef):
            s, e = _span(node)
            methods = [m for m in node.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
            head_end = (_span(methods[0])[0] - 1) if methods else e
            while head_end > s and not lines[head_end - 1].strip():
                head_end -= 1
            covered.update(range(s, head_end + 1))
            out.extend(_emit(lines[s - 1:head_end], s, qualname=node.name, kind="class", **kw))
            for m in methods:
                fn(m, f"{node.name}.{m.name}")
    rest = [(i, ln) for i, ln in enumerate(lines, 1) if i not in covered and ln.strip()]
    if rest:
        first = rest[0][0]
        body = [ln for _, ln in rest]
        out.extend(_emit(body, first, qualname="<module>", kind="module", imports=_imports_of(tree), **kw))
    return tuple(out)


def build_edges(chunks: Iterable[Chunk]) -> tuple[Edge, ...]:
    """Typed edges between chunks of the same app: calls, imports, class membership (+ inverses)."""
    chunks = list(chunks)
    funcs: dict[tuple[str, str], list[Chunk]] = {}
    by_file: dict[tuple[str, str], list[Chunk]] = {}
    stems: dict[tuple[str, str], str] = {}
    for c in chunks:
        by_file.setdefault((c.app_id, c.path), []).append(c)
        stems.setdefault((c.app_id, FsPath(c.path).stem), c.path)
        if c.kind == "function" and c.part == 0:
            funcs.setdefault((c.app_id, c.qualname.rsplit(".", 1)[-1]), []).append(c)
    edges: dict[tuple[str, str, str], None] = {}

    def add(a: str, b: str, t: str) -> None:
        if a != b:
            edges.setdefault((a, b, t), None)
            edges.setdefault((b, a, _INVERSE[t]), None)

    for (app, path), cs in by_file.items():
        imp_paths: dict[str, set[str]] = {}
        for c in cs:
            for item in c.imports:
                mod, name = item.split(":", 1)
                target = stems.get((app, mod))
                if target and target != path:
                    imp_paths.setdefault(name or mod, set()).add(target)
        mod_chunk = next((c for c in cs if c.kind == "module" and c.part == 0), None)
        class_chunk = {c.qualname: c for c in cs if c.kind == "class" and c.part == 0}
        for c in cs:
            if c.kind == "function" and "." in c.qualname and c.part == 0:
                cls = class_chunk.get(c.qualname.rsplit(".", 1)[0])
                if cls:
                    add(c.evidence_id, cls.evidence_id, "member_of")
            if c.kind == "module" and c.part == 0:
                for item in c.imports:
                    mod, _ = item.split(":", 1)
                    t = stems.get((app, mod))
                    tm = next((x for x in by_file.get((app, t), []) if x.kind == "module" and x.part == 0), None) if t else None
                    if tm and t != path:
                        add(c.evidence_id, tm.evidence_id, "imports")
            if c.kind != "function" or c.part != 0:
                continue
            for name in c.calls:
                cands = [x for x in funcs.get((app, name), []) if x.evidence_id != c.evidence_id]
                if name in imp_paths:
                    cands = [x for x in cands if x.path in imp_paths[name]] or []
                else:
                    same = [x for x in cands if x.path == path]
                    cands = same if same else (cands if len(cands) == 1 else [])
                for x in cands[:2]:
                    add(c.evidence_id, x.evidence_id, "calls")
        del mod_chunk
    return tuple(Edge(a, b, t) for (a, b, t) in edges)


# ------------------------------------------------------------------ rankers

class BM25:
    """Okapi BM25 with idf = ln(1 + (N - df + 0.5) / (df + 0.5)). Corpus stats are taken over the
    candidate set only, so scores never depend on content the caller is not authorized to see."""

    def __init__(self, docs: list[list[str]] | None = None, *, k1: float = 1.5, b: float = 0.75, state: dict | None = None):
        self.k1, self.b = k1, b
        if state is not None:
            self.doc_len = list(state["doc_len"])
            self.postings = {t: [(d, f) for d, f in p] for t, p in state["postings"].items()}
            return
        self.doc_len = [len(d) for d in docs or []]
        post: dict[str, dict[int, int]] = {}
        for i, d in enumerate(docs or []):
            for t in d:
                post.setdefault(t, {})
                post[t][i] = post[t].get(i, 0) + 1
        self.postings = {t: sorted(m.items()) for t, m in post.items()}

    def state(self) -> dict:
        return {"k1": self.k1, "b": self.b, "doc_len": self.doc_len,
                "postings": {t: [[d, f] for d, f in p] for t, p in sorted(self.postings.items())}}

    def idf_over(self, term: str, cand: set[int] | None) -> float:
        n = len(self.doc_len) if cand is None else len(cand)
        df = sum(1 for d, _ in self.postings.get(term, ()) if cand is None or d in cand)
        return math.log(1 + (n - df + 0.5) / (df + 0.5))

    def score_many(self, terms: list[str], cand: set[int] | None = None) -> dict[int, float]:
        idx = range(len(self.doc_len)) if cand is None else cand
        n = max(len(idx), 1)
        avgdl = (sum(self.doc_len[i] for i in idx) / n) or 1.0
        out: dict[int, float] = {}
        for t in dict.fromkeys(terms):
            idf = self.idf_over(t, cand)
            for d, tf in self.postings.get(t, ()):
                if cand is not None and d not in cand:
                    continue
                norm = tf + self.k1 * (1 - self.b + self.b * self.doc_len[d] / avgdl)
                out[d] = out.get(d, 0.0) + idf * tf * (self.k1 + 1) / norm
        return out

    def score(self, terms: list[str], doc: int) -> float:
        return self.score_many(terms).get(doc, 0.0)


def rrf(rankings: list[list], k: int) -> dict:
    """Reciprocal Rank Fusion: score = sum over rankers of 1 / (k + rank), rank starting at 1."""
    fused: dict = {}
    for ranking in rankings:
        for r, item in enumerate(ranking, 1):
            fused[item] = fused.get(item, 0.0) + 1.0 / (k + r)
    return fused


# ------------------------------------------------------------------ index build

def _doc_text(c: Chunk | dict) -> str:
    g = (lambda k: c[k]) if isinstance(c, dict) else (lambda k: getattr(c, k))
    return f"{g('path')} {g('qualname')} {g('text')}"


def _fit_svd(texts: list[list[str]], n_components: int) -> dict | None:
    try:  # lazy: build host only, never on the serving path
        from sklearn.decomposition import TruncatedSVD
        from sklearn.feature_extraction.text import TfidfVectorizer
    except ImportError:
        return None
    vec = TfidfVectorizer(analyzer=lambda toks: toks, sublinear_tf=True, norm="l2")
    x = vec.fit_transform(texts)
    k = min(n_components, x.shape[1] - 1, x.shape[0] - 1)
    if k < 2:
        return None
    svd = TruncatedSVD(n_components=k, random_state=7)
    docs = svd.fit_transform(x)
    norms = (docs ** 2).sum(axis=1) ** 0.5
    docs = docs / (norms[:, None] + 1e-12)
    vocab = vec.get_feature_names_out()
    comps = svd.components_
    return {"n_components": int(k), "idf": {t: round(float(w), 6) for t, w in zip(vocab, vec.idf_, strict=False)},
            "components": {t: [round(float(v), 6) for v in comps[:, j]] for j, t in enumerate(vocab)
                           if abs(comps[:, j]).max() > 1e-6},
            "doc_vecs": [[round(float(v), 6) for v in row] for row in docs]}


def build_index(chunks: Iterable[Chunk], edges: Iterable[Edge], *, rev: str, n_components: int = 64,
                rrf_k: int = DEFAULT_RRF_K, abstain_coverage: float = 0.5, k1: float = 1.5, b: float = 0.75) -> dict:
    chunks = list(chunks)
    toks = [tokenize(_doc_text(c)) for c in chunks]
    bm = BM25(toks, k1=k1, b=b)
    pos = {c.evidence_id: i for i, c in enumerate(chunks)}
    et = {t: i for i, t in enumerate(EDGE_TYPES)}
    digest = hashlib.sha256("".join(f"{c.evidence_id}{hashlib.sha256(c.text.encode()).hexdigest()}"
                                    for c in sorted(chunks, key=lambda c: c.evidence_id)).encode()).hexdigest()
    try:
        import sklearn
        built = {"sklearn": sklearn.__version__}
    except ImportError:
        built = {"sklearn": None}
    return {
        "kind": KIND, "schema_version": SCHEMA, "rev": rev, "corpus_digest": digest, "built_with": built,
        "method": "lexical (BM25) + statistical (TF-IDF/truncated SVD) hybrid, RRF fusion; not dense neural retrieval",
        "params": {"k1": k1, "b": b, "rrf_k": rrf_k, "n_components": n_components, "abstain_coverage": abstain_coverage,
                   "max_chunk_tokens": DEFAULT_MAX_TOKENS},
        "apps": sorted({c.app_id for c in chunks}),
        "chunks": [{"evidence_id": c.evidence_id, "app_id": c.app_id, "path": c.path, "qualname": c.qualname,
                    "kind": c.kind, "start_line": c.start_line, "end_line": c.end_line, "part": c.part,
                    "rev": c.rev, "tokens": c.tokens, "text": c.text} for c in chunks],
        "bm25": bm.state(), "svd": _fit_svd(toks, n_components),
        "edge_types": list(EDGE_TYPES),
        "edges": [[pos[e.src], pos[e.dst], et[e.type]] for e in edges if e.src in pos and e.dst in pos and e.type in et],
    }


def write_index(index: dict, path: str | FsPath = DEFAULT_INDEX_PATH) -> dict:
    return artifacts.write_artifact(path, index)


def load_index(path: str | FsPath = DEFAULT_INDEX_PATH) -> dict:
    return artifacts.read_artifact(path, kind=KIND, schema_version=SCHEMA)


def load_index_or_status(path: str | FsPath = DEFAULT_INDEX_PATH) -> dict:
    """Never raises: {'available': True, 'index': ...} or {'available': False, 'reason': ...}."""
    try:
        return {"available": True, "index": load_index(path)}
    except artifacts.ArtifactError as exc:
        return {"available": False, "reason": str(exc)}


def validate_citations(index: dict, ids: Iterable[str], *, app_ids: Iterable[str]) -> tuple[int, int]:
    """(valid, invalid): valid means the ID is a real chunk inside the authorized scope."""
    scope = set(app_ids)
    real = {c["evidence_id"] for c in index["chunks"] if c["app_id"] in scope}
    ids = list(ids)
    ok = sum(1 for i in ids if i in real)
    return ok, len(ids) - ok


# ------------------------------------------------------------------ retrieval

class Retriever:
    def __init__(self, index: dict):
        self.index = index
        self.chunks = index["chunks"]
        self.params = index["params"]
        self.bm25 = BM25(state=index["bm25"], k1=index["bm25"]["k1"], b=index["bm25"]["b"])
        self.svd = index.get("svd")
        self.by_app: dict[str, set[int]] = {}
        for i, c in enumerate(self.chunks):
            self.by_app.setdefault(c["app_id"], set()).add(i)
        self.adj: dict[int, list[tuple[int, str]]] = {}
        for a, b, t in index["edges"]:
            self.adj.setdefault(a, []).append((b, index["edge_types"][t]))

    def svd_query_vector(self, text: str, *, drop_stop: bool = False) -> list[float]:
        if not self.svd:
            return []
        tf: dict[str, int] = {}
        for t in tokenize(text, drop_stop=drop_stop):
            if t in self.svd["idf"]:
                tf[t] = tf.get(t, 0) + 1
        w = {t: (1 + math.log(c)) * self.svd["idf"][t] for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
        k = self.svd["n_components"]
        vec = [0.0] * k
        for t, v in w.items():
            comp = self.svd["components"].get(t)
            if comp:
                for j in range(k):
                    vec[j] += (v / norm) * comp[j]
        n = math.sqrt(sum(x * x for x in vec))
        return [x / n for x in vec] if n > 1e-12 else []

    def _svd_scores(self, q: str, cand: set[int]) -> dict[int, float]:
        qv = self.svd_query_vector(q, drop_stop=True)
        if not qv:
            return {}
        out = {}
        for i in cand:
            s = sum(a * b for a, b in zip(qv, self.svd["doc_vecs"][i], strict=False))
            if s > 1e-9:
                out[i] = s
        return out

    def _item(self, i: int, score: float, role: str, hop: int = 0, edge_path: list | None = None, via: str | None = None) -> dict:
        c = self.chunks[i]
        return {**{k: c[k] for k in ("evidence_id", "app_id", "path", "qualname", "kind", "start_line", "end_line", "rev", "tokens", "text")},
                "score": score, "role": role, "hop": hop, "edge_path": edge_path or [], "via": via,
                "untrusted_content": True, "injection_signals": injection_signals(c["text"])}

    def _expand(self, primaries: list[tuple[int, float]], cand: set[int], budget: int, used: int, max_neighbors: int) -> list[dict]:
        best: dict[int, tuple[float, int, list[str], int]] = {}
        seen = {i for i, _ in primaries}
        frontier = [(i, s, [], i) for i, s in primaries]
        for hop in (1, 2):
            nxt = []
            for i, s, path, root in frontier:
                for j, t in self.adj.get(i, ()):
                    if j not in cand or j in seen:  # authorization boundary + primaries stay primary
                        continue
                    sc = s * (0.5 ** hop) * EDGE_WEIGHT[t]
                    if j not in best or sc > best[j][0]:
                        best[j] = (sc, hop, [*path, t], root)
                        nxt.append((j, s, [*path, t], root))
            frontier = nxt
        out, tok = [], used
        for j, (sc, hop, path, root) in sorted(best.items(), key=lambda kv: (-kv[1][0], self.chunks[kv[0]]["evidence_id"])):
            if len(out) >= max_neighbors:
                break
            if tok + self.chunks[j]["tokens"] > budget:
                continue
            tok += self.chunks[j]["tokens"]
            out.append(self._item(j, sc, "neighbor", hop, path, self.chunks[root]["evidence_id"]))
        return out

    def search(self, query: str, *, app_ids: Iterable[str], mode: str = "hybrid_graph", top_k: int = 5,
               token_budget: int = 1500, rrf_k: int | None = None, max_neighbors: int = 6) -> dict:
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; expected one of {MODES}")
        q, ignored = clean_query(query)
        scope = sorted(set(app_ids) & set(self.by_app))
        cand: set[int] = set().union(*(self.by_app[a] for a in scope)) if scope else set()  # filter BEFORE scoring
        terms = tokenize(q, drop_stop=True)
        degraded: list[str] = []
        rankings: dict[str, list[int]] = {}
        scores: dict[str, dict[int, float]] = {}
        if mode in ("bm25", "hybrid", "hybrid_graph"):
            scores["bm25"] = self.bm25.score_many(terms, cand) if cand else {}
        if mode in ("svd", "hybrid", "hybrid_graph"):
            if self.svd is None:
                degraded.append("svd_unavailable")
            else:
                scores["svd"] = self._svd_scores(q, cand) if cand else {}
        for name, sc in scores.items():
            rankings[name] = [i for i, _ in sorted(sc.items(), key=lambda kv: (-kv[1], self.chunks[kv[0]]["evidence_id"]))]
        if mode in ("hybrid", "hybrid_graph") and len(rankings) >= 1:
            fused = rrf(list(rankings.values()), rrf_k or self.params["rrf_k"])
            final = sorted(fused.items(), key=lambda kv: (-kv[1], self.chunks[kv[0]]["evidence_id"]))
        else:
            name = next(iter(rankings), None)
            final = [(i, scores[name][i]) for i in rankings.get(name, [])]
        primaries = final[:top_k]
        context = [self._item(i, s, "primary") for i, s in primaries]
        used = sum(c["tokens"] for c in context)
        if mode == "hybrid_graph" and primaries:
            context += self._expand(primaries, cand, token_budget, used, max_neighbors)
        return {"query": q, "mode": mode, "scope": scope, "rrf_k": rrf_k or self.params["rrf_k"], "degraded": degraded,
                "ignored_evidence_ids_in_query": ignored, "context": context,
                "context_tokens": sum(c["tokens"] for c in context), "query_terms": terms,
                "bm25_scores": {self.chunks[i]["evidence_id"]: s for i, s in scores.get("bm25", {}).items()} if mode != "bm25" else {}}

    def coverage(self, terms: list[str], text: str, scope: list[str]) -> float:
        """Share of the query's idf mass present in `text`. Out-of-vocabulary terms carry the max idf."""
        cand = set().union(*(self.by_app[a] for a in scope)) if scope else set()
        have = set(tokenize(text))
        tot = hit = 0.0
        uniq = list(dict.fromkeys(terms))
        stems = {stem(t) for t in uniq if stem(t) != t}
        for t in uniq:
            if t in stems:  # a stem is the same concept as the word it came from; count the word once
                continue
            w = self.bm25.idf_over(t, cand)
            tot += w
            hit += w if (t in have or stem(t) in have) else 0.0
        return hit / tot if tot else 0.0


def _snippet(text: str) -> str:
    m = re.search(r'"""(.+?)(?:\.\s|"""|\n)', text, re.S)
    if m and m.group(1).strip():
        return m.group(1).strip()
    for ln in text.splitlines():
        if ln.strip():
            return ln.strip()
    return ""


def answer(retriever: Retriever, query: str, *, app_ids: Iterable[str], run_id: str, mode: str = "hybrid_graph",
           top_k: int = 5, min_coverage: float | None = None) -> dict:
    """Extractive, cited, advisory. Abstains when the best chunk covers too little of the query."""
    res = retriever.search(query, app_ids=app_ids, mode=mode, top_k=top_k)
    base = {"run_id": run_id, "advisory": True, "grade": "advisory_not_a_security_finding", "query": res["query"],
            "scope": res["scope"], "degraded": res["degraded"], "citations": [], "evidence": [], "claims": []}
    prim = [c for c in res["context"] if c["role"] == "primary"]
    if not res["scope"]:
        return {**base, "status": "abstained", "abstain_reason": "no_authorized_scope", "coverage": 0.0}
    if not prim or not res["query_terms"]:
        return {**base, "status": "abstained", "abstain_reason": "no_matching_evidence", "coverage": 0.0}
    cov = max(retriever.coverage(res["query_terms"], p["text"] + " " + p["path"] + " " + p["qualname"], res["scope"]) for p in prim[:3])
    thr = retriever.params["abstain_coverage"] if min_coverage is None else min_coverage
    if cov < thr:
        return {**base, "status": "abstained", "abstain_reason": "insufficient_evidence_coverage", "coverage": round(cov, 4)}
    claims = []
    for p in prim[:3]:
        snip = _snippet(p["text"])
        claims.append({"evidence_id": p["evidence_id"], "verified": snip in p["text"],
                       "text": f"{p['qualname']} ({p['path']}:{p['start_line']}-{p['end_line']}): {snip} [{p['evidence_id']}]"})
    return {**base, "status": "supported", "abstain_reason": None, "coverage": round(cov, 4),
            "citations": [c["evidence_id"] for c in claims], "claims": claims, "evidence": res["context"]}
