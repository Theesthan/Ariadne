"""Remediation planner — deterministic math. The P6 agent only sequences and narrates these; it never recomputes them."""
from __future__ import annotations

from pydantic import BaseModel

from .engine import Run
from .models import Finding


class Action(BaseModel):
    action: str
    kind: str  # upgrade | replace_license | refresh
    library: str
    from_versions: list[str]
    to_version: str | None
    clears: list[str]  # dep_ids
    cves: list[str]
    apps: list[str]
    delta_risk: float  # total risk removed across the portfolio
    effort: int  # 1 = one version bump


def plan(run: Run) -> list[Action]:
    """Group risky findings by the single change that clears them, ranked by risk-reduction-per-action."""
    buckets: dict[tuple[str, str, str | None], list[Finding]] = {}
    for f in run.risky():
        if f.status in ("vulnerable", "transitive_vuln"):
            key = ("upgrade", f.library_name, f.fixed_version)
        elif f.status == "license_conflict":
            key = ("replace_license", f.library_name, None)
        else:
            key = ("refresh", f.library_name, None)
        buckets.setdefault(key, []).append(f)

    actions = []
    for (kind, library, to_version), fs in buckets.items():
        apps = sorted({f.app_id for f in fs})
        cves = sorted({f.cve_id for f in fs if f.cve_id})
        versions = sorted({f.version for f in fs})
        if kind == "upgrade":
            text = (
                f"Upgrade {library} {', '.join(versions)} → {to_version}"
                if to_version
                else f"No patch for {library} {', '.join(versions)} — isolate or replace"
            )
        elif kind == "replace_license":
            text = f"Replace or re-license {library} ({fs[0].license}) — copyleft in a proprietary app"
        else:
            text = f"Refresh or replace {library} — unmaintained (>2y)"
        actions.append(
            Action(
                action=text,
                kind=kind,
                library=library,
                from_versions=versions,
                to_version=to_version,
                clears=[f.dep_id for f in fs],
                cves=cves,
                apps=apps,
                delta_risk=round(sum(f.risk_score for f in fs), 1),
                effort=1,
            )
        )
    # risk removed per unit of effort, then breadth (one bump clearing many apps wins)
    actions.sort(key=lambda a: (a.delta_risk / a.effort, len(a.apps)), reverse=True)
    return actions
