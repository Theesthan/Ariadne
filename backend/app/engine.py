"""The deterministic backbone: dataset -> findings -> app risk -> predictions.csv.

Status precedence (real data can trip several signals at once; the fixture never does):
    vulnerable / transitive_vuln  >  license_conflict  >  unmaintained  >  clean
"""
from __future__ import annotations

import csv
import hashlib
from datetime import date
from pathlib import Path as FsPath

import networkx as nx

from . import graph as graph_mod
from . import licensing, maintenance, scoring, signals
from .ingestion import Dataset, load
from .matching import Matcher
from .models import AppRisk, Dependency, Finding, RiskStatus, Severity

TODAY = date(2026, 7, 11)  # fixture "now"; override per run for real data


def severity_of(cvss: float) -> Severity:
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def run_id(ds: Dataset) -> str:
    """A content hash, not a random id: the same portfolio must produce the same run_id in every
    process. The agent's answer cache is keyed by it, so a random id would miss every time the
    server restarted — and would silently invalidate the pre-warmed demo answers."""
    h = hashlib.sha256()
    for d in sorted(ds.deps, key=lambda x: x.dep_id):
        h.update(f"{d.dep_id}|{d.purl}|{d.license}|{d.parent_id}|{d.last_updated}".encode())
    for c in sorted(ds.cves, key=lambda x: x.cve_id):
        h.update(f"{c.cve_id}|{c.library}|{','.join(c.affected_versions)}|{c.cvss}|{c.kev}".encode())
    return h.hexdigest()[:12]


class Run:
    def __init__(self, ds: Dataset, findings: list[Finding], apps: list[AppRisk], g: nx.DiGraph, run_id: str):
        self.run_id = run_id
        self.ds = ds
        self.findings = findings
        self.apps = apps
        self.graph = g
        self.by_app: dict[str, list[Finding]] = {}
        for f in findings:
            self.by_app.setdefault(f.app_id, []).append(f)

    def risky(self) -> list[Finding]:
        return [f for f in self.findings if f.status != "clean"]


def analyze(
    data_dir: str | FsPath = "sample_data",
    *,
    today: date = TODAY,
    vex: dict | None = None,
) -> Run:
    return analyze_dataset(load(data_dir), today=today, vex=vex)


def analyze_dataset(ds: Dataset, *, today: date = TODAY, vex: dict | None = None) -> Run:
    """One scoring path for every source — the fixture, a real CycloneDX upload, whatever comes next."""
    ds.cves = signals.enrich(ds.cves)
    vex_overlay = vex if vex is not None else signals.load_vex()
    matcher = Matcher(ds)
    g = graph_mod.build(ds)

    findings = [_assess(ds, g, matcher, dep, today, vex_overlay) for dep in ds.deps]

    apps: list[AppRisk] = []
    for app in ds.apps:
        app_findings = [f for f in findings if f.app_id == app.app_id]
        risky = [f for f in app_findings if f.status != "clean"]
        risk, prio = scoring.app_risk(risky, app.business_criticality)
        counts: dict[str, int] = {}
        for f in app_findings:
            counts[f.status] = counts.get(f.status, 0) + 1
        top = max(risky, key=scoring.finding_order, default=None)
        apps.append(
            AppRisk(
                app_id=app.app_id,
                name=app.name,
                business_criticality=app.business_criticality,
                owner=app.owner,
                risk_score=round(risk, 1),
                priority=round(prio, 1),
                counts=counts,
                top_finding=f"{top.library_name}@{top.version}" if top else None,
            )
        )
    apps.sort(key=lambda a: a.priority, reverse=True)
    return Run(ds, findings, apps, g, run_id(ds))


def _assess(ds: Dataset, g, matcher: Matcher, dep: Dependency, today: date, vex_overlay: dict) -> Finding:
    app = ds.apps_by_id[dep.app_id]
    cve = matcher.worst(dep)
    vex_status, vex_reason = ("affected", "")
    if cve:
        vex_status, vex_reason = vex_overlay.get((cve.cve_id, dep.purl), ("affected", ""))

    status: RiskStatus = "clean"
    severity: Severity = "none"
    delta = 0.0
    explanation = "No issues detected."
    lic_conflict, lic_sev, lic_rule = licensing.evaluate(ds, app, dep)
    age = maintenance.age_days(dep, today)
    paths = []

    # VEX de-prioritises; it never suppresses. A hostile or sloppy VEX doc must not be able to
    # flip a graded bit — that is how the sacred transitive=100% metric would quietly die.
    if cve:
        status = "transitive_vuln" if dep.dependency_type == "transitive" else "vulnerable"
        severity = cve.severity or severity_of(cve.cvss)
        delta = scoring.vuln_delta(cve)
        paths = graph_mod.paths_to(g, ds, dep.app_id, dep.dep_id)
        chain = " → ".join(paths[0].labels) if paths else f"{dep.library_name}@{dep.version}"
        explanation = (
            f"{dep.library_name}@{dep.version} has {cve.cve_id} (CVSS {cve.cvss}, EPSS {cve.epss}"
            f"{', CISA KEV' if cve.kev else ''}) at depth {dep.depth} via {chain}."
        )
    elif lic_conflict:
        status, severity = "license_conflict", lic_sev
        delta = 0.0 if lic_rule.category == "strong-copyleft" else 2.0
        explanation = (
            f"{dep.library_name} is {dep.license} ({lic_rule.category}) inside a "
            f"{app.distribution} application — {lic_rule.note}"
        )
    elif age is not None and age > maintenance.STALE_DAYS:
        status, severity = "unmaintained", "medium"
        delta = scoring.stale_delta(age)
        explanation = f"{dep.library_name} last updated {age / 365:.1f} years ago (>2y) — maintenance risk."

    if vex_status == "not_affected" and cve:
        explanation += f" VEX: not_affected — {vex_reason or 'vulnerable code not reachable'} (de-prioritised, still reported)."

    risk = scoring.score(severity, delta)
    prio = (
        0.0
        if vex_status == "not_affected"
        else scoring.priority(
            risk,
            kev=bool(cve and cve.kev and status != "clean"),
            epss=cve.epss if cve and status != "clean" else 0.0,
            criticality=app.business_criticality,
            paths=len(paths) or 1,
        )
    )
    return Finding(
        app_id=dep.app_id,
        dep_id=dep.dep_id,
        library_name=dep.library_name,
        version=dep.version,
        purl=dep.purl,
        dependency_type=dep.dependency_type,
        depth=dep.depth,
        status=status,
        severity=severity,
        risk_score=round(risk, 1),
        priority=round(prio, 1),
        cve_id=cve.cve_id if cve else None,
        cvss=cve.cvss if cve else None,
        epss=cve.epss if cve else None,
        kev=bool(cve and cve.kev),
        vex=vex_status,
        patch_available=bool(cve and cve.patch_available),
        fixed_version=cve.fixed_version if cve else None,
        cwe=cve.cwe if cve else None,
        license=dep.license,
        license_category=lic_rule.category,
        staleness_days=age,
        paths=paths,
        explanation=explanation,
    )


def write_predictions(run: Run, out: str | FsPath = "outputs/predictions.csv") -> FsPath:
    path = FsPath(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["dep_id", "is_risky", "predicted_status", "predicted_severity", "risk_score"])
        for f in run.findings:
            w.writerow([f.dep_id, int(f.status != "clean"), f.status, f.severity, f.risk_score])
    return path
