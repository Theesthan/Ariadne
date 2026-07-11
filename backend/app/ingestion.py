"""Load sample_data into typed models. Tolerant of column-name drift in the real exam data."""
from __future__ import annotations

import csv
import json
from datetime import date
from pathlib import Path as FsPath

from .models import Application, CVE, Dependency, LicenseRule

# Real exam files may name columns differently — map them here rather than editing parsers.
ALIASES: dict[str, tuple[str, ...]] = {
    "app_id": ("app_id", "application_id", "app"),
    "dep_id": ("dep_id", "dependency_id", "id"),
    "library_name": ("library_name", "library", "name", "component"),
    "version": ("version", "component_version"),
    "ecosystem": ("ecosystem", "type", "package_type"),
    "purl": ("purl", "package_url"),
    "license": ("license", "license_id", "licenses"),
    "dependency_type": ("dependency_type", "dep_type", "scope"),
    "parent_id": ("parent_id", "parent", "depends_on"),
    "depth": ("depth", "level"),
    "last_updated": ("last_updated", "updated_at", "release_date"),
}


def _pick(row: dict, field: str, default=None):
    for key in ALIASES.get(field, (field,)):
        if key in row and row[key] not in ("", None):
            return row[key]
    return default


def _as_date(value) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _purl(eco: str, name: str, version: str) -> str:
    return f"pkg:{eco}/{name}@{version}"


class Dataset:
    """The parsed corpus. Cheap to build (<50ms on the fixture), so no caching layer."""

    def __init__(self, apps, deps, cves, license_rules):
        self.apps: list[Application] = apps
        self.deps: list[Dependency] = deps
        self.cves: list[CVE] = cves
        self.license_rules: dict[str, LicenseRule] = {r.license: r for r in license_rules}
        self.apps_by_id = {a.app_id: a for a in apps}
        self.deps_by_id = {d.dep_id: d for d in deps}

    def deps_of(self, app_id: str) -> list[Dependency]:
        return [d for d in self.deps if d.app_id == app_id]


def load(data_dir: str | FsPath = "sample_data") -> Dataset:
    root = FsPath(data_dir)

    apps = [Application(**a) for a in json.loads((root / "applications.json").read_text())]

    deps: list[Dependency] = []
    with (root / "sbom_dependencies.csv").open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            eco = _pick(row, "ecosystem", "generic")
            name = _pick(row, "library_name", "")
            version = str(_pick(row, "version", "0"))
            dep_type = _pick(row, "dependency_type", "direct")
            depth = int(_pick(row, "depth", 0) or 0)
            deps.append(
                Dependency(
                    app_id=_pick(row, "app_id", ""),
                    dep_id=_pick(row, "dep_id", ""),
                    library_name=name,
                    version=version,
                    ecosystem=eco,
                    purl=_pick(row, "purl") or _purl(eco, name, version),
                    license=_pick(row, "license", "NOASSERTION"),
                    dependency_type="transitive" if dep_type == "transitive" or depth > 0 else "direct",
                    parent_id=_pick(row, "parent_id", _pick(row, "app_id", "")),
                    depth=depth,
                    last_updated=_as_date(_pick(row, "last_updated")),
                )
            )

    cves = [CVE(**_normalize_cve(c)) for c in json.loads((root / "vulnerability_db.json").read_text())]
    rules = [LicenseRule(**r) for r in json.loads((root / "license_rules.json").read_text())]
    return Dataset(apps, deps, cves, rules)


def _normalize_cve(raw: dict) -> dict:
    out = dict(raw)
    out.setdefault("library", raw.get("package") or raw.get("component", ""))
    versions = out.get("affected_versions") or out.get("versions") or []
    out["affected_versions"] = [versions] if isinstance(versions, str) else list(versions)
    out["published"] = _as_date(out.get("published"))
    # Real NVD-style feeds carry no EPSS/KEV — enrich from the offline snapshot (signals.py).
    out.setdefault("epss", 0.0)
    out.setdefault("kev", False)
    return out
