"""Loader and validator for the real-repository reachability corpus.

The rules here are `eval/real_corpus/PROTOCOL.md` turned into code that refuses. The protocol was
frozen before any case existed; this module is what stops a later case bending it.

It exists as a module rather than inline in the evaluator because the fetcher and the evaluator both
need the same notion of a valid case, and two code paths deriving "valid" differently is how a
corpus quietly drifts from the protocol it claims to follow.

Nothing here touches the network or runs cloned code.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

#: A case is its commit. A branch name moves, so it cannot identify a result.
SHA_RE = re.compile(r"\A[0-9a-f]{40}\Z")

#: `path:line`, the only form of evidence a reviewer can check in seconds.
SITE_RE = re.compile(r"\A[^\s:]+\.py:\d+\Z")

#: How a repository entered the corpus. Closed set, because selection bias is the main threat to
#: this evaluation's validity and an unrecorded route hides it. See PROTOCOL.md section 3.
SELECTION_ROUTES = frozenset({"code_search_positive", "dependent_negative", "named_project"})

#: Where the scored version came from. `constructed` is allowed and must carry its reason.
VERSION_SOURCES = frozenset({"declared", "constructed"})

#: Labels. UNKNOWN is an abstention that gets counted, never a case that gets dropped.
LABELS = frozenset({"REACHABLE", "NOT_OBSERVED", "UNKNOWN"})

#: Catalog entries that may never back a real case: they say nothing about any real package.
SYNTHETIC_REVIEW_STATUS = "synthetic"


class CorpusError(ValueError):
    """The corpus or its labels break the protocol. Loud, because silence is how a corpus rots."""


@dataclass(frozen=True)
class Case:
    case_id: str
    repo: str
    commit: str
    package: str
    version: str
    purl: str
    advisory_id: str
    symbol_fqn: str
    module_map: dict[str, str]
    selection: str
    version_source: str
    version_source_note: str
    source_root: str
    entrypoints: tuple[str, ...]
    exclude: tuple[str, ...]
    note: str

    @property
    def slug(self) -> str:
        """A filesystem-safe directory name for this case's clone."""
        owner_repo = self.repo.rstrip("/").removesuffix(".git").split("/")[-2:]
        return "-".join([*owner_repo, self.commit[:12]]).lower()


@dataclass(frozen=True)
class Label:
    case_id: str
    label: str
    evidence: tuple[str, ...]
    method: str
    labelled_at: str
    note: str


def _require(mapping: dict[str, Any], field: str, *, where: str) -> str:
    value = mapping.get(field)
    if not isinstance(value, str) or not value.strip():
        raise CorpusError(f"{where}: {field} is required and must be a non-empty string")
    return value.strip()


def parse_case(raw: dict[str, Any]) -> Case:
    case_id = _require(raw, "case_id", where="case")
    where = f"case {case_id}"

    commit = str(raw.get("commit", "")).strip()
    if not SHA_RE.fullmatch(commit):
        raise CorpusError(
            f"{where}: commit must be a full 40-character lowercase SHA, got {commit!r}. "
            "A branch or short SHA cannot identify a result."
        )

    selection = str(raw.get("selection", "")).strip()
    if selection not in SELECTION_ROUTES:
        raise CorpusError(
            f"{where}: selection must be one of {sorted(SELECTION_ROUTES)}, got {selection!r}"
        )

    version_source = str(raw.get("version_source", "")).strip()
    if version_source not in VERSION_SOURCES:
        raise CorpusError(
            f"{where}: version_source must be one of {sorted(VERSION_SOURCES)}, got {version_source!r}"
        )
    note = str(raw.get("version_source_note", "")).strip()
    if version_source == "constructed" and not note:
        raise CorpusError(
            f"{where}: version_source_note is required when the version is constructed. "
            "Pinning into the affected range is defensible; doing it silently is not."
        )

    module_map = raw.get("module_map") or {}
    if not isinstance(module_map, dict) or not module_map:
        raise CorpusError(f"{where}: module_map is required to resolve imports to the package")

    return Case(
        case_id=case_id,
        repo=_require(raw, "repo", where=where),
        commit=commit,
        package=_require(raw, "package", where=where),
        version=_require(raw, "version", where=where),
        purl=_require(raw, "purl", where=where),
        advisory_id=_require(raw, "advisory_id", where=where),
        symbol_fqn=_require(raw, "symbol_fqn", where=where),
        module_map={str(k): str(v) for k, v in module_map.items()},
        selection=selection,
        version_source=version_source,
        version_source_note=note,
        source_root=str(raw.get("source_root", "")).strip(),
        entrypoints=tuple(str(e) for e in (raw.get("entrypoints") or ())),
        exclude=tuple(str(e) for e in (raw.get("exclude") or ())),
        note=str(raw.get("note", "")).strip(),
    )


def parse_label(raw: dict[str, Any]) -> Label:
    case_id = _require(raw, "case_id", where="label")
    where = f"label for {case_id}"

    value = str(raw.get("label", "")).strip()
    if value not in LABELS:
        raise CorpusError(f"{where}: label must be one of {sorted(LABELS)}, got {value!r}")

    evidence = tuple(str(e).strip() for e in (raw.get("evidence") or ()) if str(e).strip())
    if not evidence:
        raise CorpusError(
            f"{where}: evidence is required. A REACHABLE label names the call site; a NOT_OBSERVED "
            "label records the search that found nothing, because absence is a claim too."
        )
    if value == "REACHABLE" and not any(SITE_RE.fullmatch(item) for item in evidence):
        raise CorpusError(
            f"{where}: a REACHABLE label needs at least one path:line call site in its evidence, "
            f"got {list(evidence)}"
        )

    return Label(
        case_id=case_id,
        label=value,
        evidence=evidence,
        method=_require(raw, "method", where=where),
        labelled_at=_require(raw, "labelled_at", where=where),
        note=str(raw.get("note", "")).strip(),
    )


def load(corpus_dir: str | Path) -> tuple[list[Case], list[Label]]:
    """Read `corpus.json` and `labels.json`, rejecting anything the protocol forbids."""
    directory = Path(corpus_dir)
    cases_raw = json.loads((directory / "corpus.json").read_text(encoding="utf-8"))
    labels_raw = json.loads((directory / "labels.json").read_text(encoding="utf-8"))
    cases = [parse_case(item) for item in cases_raw.get("cases", [])]
    labels = [parse_label(item) for item in labels_raw.get("labels", [])]
    return cases, labels


def validate_against_catalog(cases: list[Case], catalog_path: str | Path | None = None) -> None:
    """Every case must name an advisory and symbol somebody verified against OSV.

    Without this a case could be scored against a symbol that exists only in the corpus file, which
    would make the whole evaluation a measurement of my own typing.
    """
    import sys

    sys.path.insert(0, str(REPO_ROOT / "backend"))
    from app.sink_catalog import SinkCatalog

    catalog = SinkCatalog.load(catalog_path)
    for case in cases:
        entries = catalog.for_advisory(case.advisory_id)
        matching = [e for e in entries if e.symbol_fqn == case.symbol_fqn]
        if not matching:
            raise CorpusError(
                f"case {case.case_id}: {case.advisory_id} with symbol {case.symbol_fqn} is not in "
                "the sink catalog. Add a cited entry first, or the case scores against nothing."
            )
        for entry in matching:
            if entry.review_status == SYNTHETIC_REVIEW_STATUS:
                raise CorpusError(
                    f"case {case.case_id}: {case.advisory_id} is a synthetic catalog entry and "
                    "says nothing about any real package, so it cannot back a real case."
                )


def pair(cases: list[Case], labels: list[Label]) -> list[tuple[Case, Label]]:
    """Join cases to labels, refusing a corpus where the two do not line up exactly."""
    seen: dict[str, Case] = {}
    for case in cases:
        if case.case_id in seen:
            raise CorpusError(f"duplicate case_id {case.case_id}")
        seen[case.case_id] = case

    by_case: dict[str, Label] = {}
    for label in labels:
        if label.case_id not in seen:
            raise CorpusError(f"label references no such case: {label.case_id}")
        by_case[label.case_id] = label

    unlabelled = sorted(set(seen) - set(by_case))
    if unlabelled:
        raise CorpusError(
            f"unlabelled cases: {unlabelled}. Skipping them would shrink the denominator silently."
        )
    return [(seen[case_id], by_case[case_id]) for case_id in sorted(seen)]


def repo_key(repo: str) -> str:
    """Canonical identity of a repository, so a leak cannot hide behind spelling.

    The same repository arrives as `https://github.com/Foo/Bar`, `.../foo/bar.git`, with a trailing
    slash, over http, or as an SSH remote. A plain string compare would wave every one of those
    through, and the whole point of the dev/held-out split is that it cannot be waved through.
    """
    text = repo.strip().lower()
    for prefix in ("https://", "http://", "ssh://", "git://"):
        text = text.removeprefix(prefix)
    if text.startswith("git@"):
        text = text[4:].replace(":", "/", 1)
    return text.removesuffix(".git").rstrip("/")


def assert_disjoint(held_out: list[Case], development: list[Case]) -> None:
    """Refuse a repository that appears in both corpora.

    `eval/SPLIT_PROTOCOL.md` rule 1. A repository in both leaks the held-out set into development,
    and the leak is silent: every number still looks fine, it just stops meaning anything. Advisory
    and symbol overlap is expected and allowed, because the sink catalog is shared and few
    advisories carry a citable symbol.
    """
    held = {repo_key(case.repo) for case in held_out}
    shared = sorted({repo_key(case.repo) for case in development} & held)
    if shared:
        raise CorpusError(
            "the development and held-out corpora share "
            f"{len(shared)} repository(ies): {', '.join(shared)}. "
            "That leaks the test set into development without changing any number, which is why "
            "eval/SPLIT_PROTOCOL.md makes it a hard rule."
        )


def shape(cases: list[Case]) -> dict[str, int]:
    """Case count alone overstates the evidence, so the correlated dimensions are reported too."""
    return {
        "cases": len(cases),
        "repositories": len({case.repo for case in cases}),
        "advisories": len({case.advisory_id for case in cases}),
        "packages": len({case.package.lower() for case in cases}),
    }


def labels_digest(corpus_dir: str | Path) -> str:
    """SHA-256 of the label file's bytes, pinned in the report so a relabel cannot pass unnoticed."""
    return hashlib.sha256((Path(corpus_dir) / "labels.json").read_bytes()).hexdigest()
