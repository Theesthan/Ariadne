"""The versioned vulnerable-symbol catalog.

A sink entry is a claim that one named symbol, in one package, across one version
range, is the code an advisory is about. That claim is what turns "the package is
installed" into "the vulnerable function is called", so every entry has to carry
its own provenance and be rejected outright if it does not.

Two rules the loader enforces mechanically:

* the schema is exact. A missing field or an unknown field is an error, never a
  default, because a silently defaulted `review_status` would launder a guess into
  reviewed evidence.
* synthetic entries stay visibly synthetic all the way into the exported trace.

A symbol is never inferred from CVE prose. Entries come from an advisory that
names the symbol, from a maintainer's fix commit, or from a human reading both.
"""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .symbol_resolution import normalize_purl_base

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "data" / "sinks" / "manifest.jsonl"

REQUIRED_FIELDS: tuple[str, ...] = (
    "advisory_id",
    "aliases",
    "package_purl_base",
    "affected_version_range",
    "symbol_fqn",
    "source_url",
    "source_revision",
    "evidence_type",
    "review_status",
    "catalog_version",
)
EVIDENCE_TYPES = frozenset(
    {"advisory_affected_symbol", "maintainer_patch", "manual_review", "synthetic_fixture"}
)
REVIEW_STATUSES = frozenset({"reviewed", "unreviewed", "synthetic"})


class CatalogError(ValueError):
    """The catalog on disk is not usable as written."""


@dataclass(frozen=True, slots=True)
class SinkEntry:
    advisory_id: str
    aliases: tuple[str, ...]
    package_purl_base: str
    affected_version_range: str
    symbol_fqn: str
    source_url: str
    source_revision: str
    evidence_type: str
    review_status: str
    catalog_version: str

    @property
    def synthetic(self) -> bool:
        """True for test-only sinks. Never a statement about a real package."""
        return self.review_status == "synthetic" or self.evidence_type == "synthetic_fixture"

    @property
    def identifiers(self) -> tuple[str, ...]:
        return (self.advisory_id, *self.aliases)


def version_in_range(version: str, specifier: str) -> bool | None:
    """True in range, False out of range, None when the version cannot be parsed.

    None is not "safe". It is the caller's cue to report UNKNOWN.
    """
    try:
        parsed = Version(str(version))
    except (InvalidVersion, TypeError):
        return None
    try:
        spec = SpecifierSet(specifier)
    except InvalidSpecifier as exc:
        raise CatalogError(f"invalid affected_version_range {specifier!r}: {exc}") from exc
    return spec.contains(parsed, prereleases=True)


class SinkCatalog:
    """An immutable, indexed view of one catalog file."""

    def __init__(self, entries: Sequence[SinkEntry]):
        self.entries: tuple[SinkEntry, ...] = tuple(
            sorted(entries, key=lambda e: (e.advisory_id, e.package_purl_base, e.symbol_fqn))
        )
        by_advisory: dict[str, list[SinkEntry]] = {}
        by_symbol: dict[str, list[SinkEntry]] = {}
        for entry in self.entries:
            for identifier in entry.identifiers:
                by_advisory.setdefault(identifier.upper(), []).append(entry)
            by_symbol.setdefault(entry.symbol_fqn, []).append(entry)
        self._by_advisory: Mapping[str, tuple[SinkEntry, ...]] = {
            key: tuple(value) for key, value in by_advisory.items()
        }
        self._by_symbol: Mapping[str, tuple[SinkEntry, ...]] = {
            key: tuple(value) for key, value in by_symbol.items()
        }

    @classmethod
    def load(cls, path: str | Path | None = None) -> SinkCatalog:
        target = Path(path) if path is not None else DEFAULT_CATALOG_PATH
        if not target.exists():
            raise CatalogError(f"sink catalog not found: {target}")
        entries: list[SinkEntry] = []
        for number, raw in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            entries.append(_parse_entry(line, target, number))
        if not entries:
            raise CatalogError(f"sink catalog {target} contains no entries")
        return cls(entries)

    @property
    def catalog_versions(self) -> tuple[str, ...]:
        return tuple(sorted({entry.catalog_version for entry in self.entries}))

    def for_advisory(self, advisory_id: str, aliases: Sequence[str] = ()) -> tuple[SinkEntry, ...]:
        """Entries for this advisory, looked up by its id or any of its aliases."""
        seen: dict[str, SinkEntry] = {}
        for identifier in (advisory_id, *aliases):
            for entry in self._by_advisory.get(str(identifier).upper(), ()):
                seen[f"{entry.package_purl_base}|{entry.symbol_fqn}|{entry.advisory_id}"] = entry
        return tuple(
            sorted(seen.values(), key=lambda e: (e.symbol_fqn, e.package_purl_base, e.advisory_id))
        )

    def for_symbol(self, symbol_fqn: str) -> tuple[SinkEntry, ...]:
        return self._by_symbol.get(symbol_fqn, ())

    def purl_bases_for(self, advisory_id: str, aliases: Sequence[str] = ()) -> tuple[str, ...]:
        return tuple(sorted({e.package_purl_base for e in self.for_advisory(advisory_id, aliases)}))


def _parse_entry(line: str, source: Path, number: int) -> SinkEntry:
    where = f"{source}:{number}"
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise CatalogError(f"{where}: not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise CatalogError(f"{where}: expected a JSON object, got {type(payload).__name__}")

    missing = [field for field in REQUIRED_FIELDS if field not in payload]
    if missing:
        raise CatalogError(f"{where}: missing required field(s): {', '.join(sorted(missing))}")
    unknown = sorted(set(payload) - set(REQUIRED_FIELDS))
    if unknown:
        raise CatalogError(f"{where}: unknown field(s): {', '.join(unknown)}")

    aliases = payload["aliases"]
    if not isinstance(aliases, list) or any(not isinstance(a, str) for a in aliases):
        raise CatalogError(f"{where}: aliases must be a list of strings")
    if payload["evidence_type"] not in EVIDENCE_TYPES:
        raise CatalogError(
            f"{where}: evidence_type {payload['evidence_type']!r} is not one of "
            f"{', '.join(sorted(EVIDENCE_TYPES))}"
        )
    if payload["review_status"] not in REVIEW_STATUSES:
        raise CatalogError(
            f"{where}: review_status {payload['review_status']!r} is not one of "
            f"{', '.join(sorted(REVIEW_STATUSES))}"
        )
    for field in ("advisory_id", "package_purl_base", "symbol_fqn", "source_url", "source_revision",
                  "affected_version_range", "catalog_version"):
        if not isinstance(payload[field], str) or not payload[field].strip():
            raise CatalogError(f"{where}: {field} must be a non-empty string")
    try:
        SpecifierSet(payload["affected_version_range"])
    except InvalidSpecifier as exc:
        raise CatalogError(
            f"{where}: affected_version_range {payload['affected_version_range']!r} "
            f"is not a valid specifier: {exc}"
        ) from exc

    return SinkEntry(
        advisory_id=payload["advisory_id"].strip(),
        aliases=tuple(aliases),
        package_purl_base=normalize_purl_base(payload["package_purl_base"]),
        affected_version_range=payload["affected_version_range"].strip(),
        symbol_fqn=payload["symbol_fqn"].strip(),
        source_url=payload["source_url"].strip(),
        source_revision=payload["source_revision"].strip(),
        evidence_type=payload["evidence_type"],
        review_status=payload["review_status"],
        catalog_version=payload["catalog_version"].strip(),
    )
