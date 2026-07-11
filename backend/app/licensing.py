"""License compatibility. Owns the >90% license-conflict metric. Pure lookup against license_rules.json."""
from __future__ import annotations

from .ingestion import Dataset
from .models import Application, Dependency, LicenseRule, Severity

# Fallback matrix for licenses absent from license_rules.json (real data will have more).
FALLBACK: dict[str, tuple[str, bool, str]] = {
    "GPL": ("strong-copyleft", True, "critical"),
    "AGPL": ("strong-copyleft", True, "critical"),
    "SSPL": ("strong-copyleft", True, "critical"),
    "LGPL": ("weak-copyleft", False, "review"),
    "MPL": ("weak-copyleft", False, "review"),
    "EPL": ("weak-copyleft", False, "review"),
    "NOASSERTION": ("unknown", True, "high"),
    "UNKNOWN": ("unknown", True, "high"),
}


def rule_for(ds: Dataset, license_id: str) -> LicenseRule:
    if license_id in ds.license_rules:
        return ds.license_rules[license_id]
    upper = (license_id or "NOASSERTION").upper()
    for prefix, (category, conflict, level) in FALLBACK.items():
        if upper.startswith(prefix):
            return LicenseRule(
                license=license_id,
                category=category,
                proprietary_conflict=conflict,
                risk_level=level,
                note=f"Matched by prefix rule ({prefix}).",
            )
    return LicenseRule(
        license=license_id,
        category="permissive",
        proprietary_conflict=False,
        risk_level="none",
        note="Not in the rules file; treated as permissive.",
    )


def evaluate(ds: Dataset, app: Application, dep: Dependency) -> tuple[bool, Severity, LicenseRule]:
    """(conflict?, severity, rule). Only proprietary distribution can conflict."""
    rule = rule_for(ds, dep.license)
    proprietary = app.distribution.lower() == "proprietary"
    conflict = proprietary and rule.proprietary_conflict
    if not conflict:
        return False, "none", rule
    severity: Severity = "critical" if rule.category == "strong-copyleft" else "high"
    return True, severity, rule
