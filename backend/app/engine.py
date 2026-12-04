"""The deterministic backbone: dataset -> findings -> app risk -> predictions.csv.

Status precedence (real data can trip several signals at once; the fixture never does):
    vulnerable / transitive_vuln  >  license_conflict  >  unmaintained  >  clean

Provenance (PRD v2 A04): a run's ID is a SHA-256 over a canonical manifest of every input that
could change its output: SBOM digest, feed snapshot digests, VEX document digests, policy config,
catalog version, analyzer version and seed. Two runs share an ID only if every input agreed, so any
output can be traced back to exactly what produced it.
"""
from __future__ import annotations

import csv
import hashlib
import json
from datetime import date
from pathlib import Path as FsPath

import networkx as nx

from . import graph as graph_mod
from . import licensing, maintenance, policy, scoring, signals
from .ingestion import Dataset, load
from .matching import Matcher
from .models import AppRisk, Dependency, Finding, RiskStatus, Severity
from .policy import Reach, VexDecision, VexPolicy

TODAY = date(2026, 7, 11)  # fixture "now"; override per run for real data

ANALYZER_VERSION = "2.2.0"  # bump whenever analyzer behaviour or emitted text changes: the run ID digests this
SCHEMA_VERSION = "2"
SEED = 20261204  # fixed so approximate graph features and any sampling stay reproducible
SINK_CATALOG = FsPath(__file__).resolve().parent.parent / "data" / "sinks" / "manifest.jsonl"


def severity_of(cvss: float) -> Severity:
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def canonical(obj: object) -> str:
    """One canonical JSON spelling, so a digest depends on content and never on key order."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256(text: str | bytes) -> str:
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()


def sbom_digest(ds: Dataset) -> str:
    rows = [
        [d.dep_id, d.app_id, d.purl, d.version, d.license, d.parent_id, d.depth, str(d.last_updated)]
        for d in sorted(ds.deps, key=lambda x: x.dep_id)
    ]
    apps = [[a.app_id, a.name, a.business_criticality, a.distribution] for a in sorted(ds.apps, key=lambda x: x.app_id)]
    return _sha256(canonical({"applications": apps, "components": rows}))


def catalog_version(path: FsPath = SINK_CATALOG) -> str:
    """The vulnerable-symbol catalog is owned by the reachability layer; we commit to its digest.

    Newlines are normalised before hashing. The run ID is the provenance anchor, and hashing raw
    bytes made it depend on how the repository was checked out: this file arrives CRLF on Windows
    and LF on Linux, so the same commit verified locally and reported `divergent` in CI. A content
    address has to address content. `.gitattributes` pins the working tree as well, so the two
    agree even for a reader who only has the file.
    """
    if not path.exists():
        return "none"
    return _sha256(path.read_bytes().replace(b"\r\n", b"\n"))[:16]


def build_manifest(
    ds: Dataset,
    *,
    today: date,
    vex_documents: tuple[policy.VexDocument, ...],
    vex_policy: VexPolicy,
    reachability_source: str,
) -> dict:
    """Everything a run commits to. Add an input here the moment it can change an output."""
    return {
        "schema_version": SCHEMA_VERSION,
        "analyzer_version": ANALYZER_VERSION,
        "catalog_version": catalog_version(),
        "seed": SEED,
        "config": {
            "today": today.isoformat(),
            "stale_days": maintenance.STALE_DAYS,
            "severity_bands": dict(sorted(scoring.BAND.items())),
            "vex_policy": vex_policy.fingerprint(),
            "reachability_source": reachability_source,
        },
        "sbom": {"digest": sbom_digest(ds), "applications": len(ds.apps), "components": len(ds.deps)},
        "feeds": signals.feed_digests(ds),
        "vex_documents": sorted(
            ({"id": d.document_id, "digest": d.digest, "statements": len(d.statements)} for d in vex_documents),
            key=lambda r: (r["digest"], r["id"]),
        ),
    }


def run_id(manifest: dict, *, length: int = 16) -> str:
    return _sha256(canonical(manifest))[:length]


def manifest_digest(manifest: dict) -> str:
    return _sha256(canonical(manifest))


class Run:
    def __init__(
        self,
        ds: Dataset,
        findings: list[Finding],
        apps: list[AppRisk],
        g: nx.DiGraph,
        run_id: str,
        manifest: dict | None = None,
        decisions: dict[str, VexDecision] | None = None,
    ):
        self.run_id = run_id
        self.manifest = manifest or {}
        self.ds = ds
        self.findings = findings
        self.apps = apps
        self.graph = g
        self.decisions = decisions or {}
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
    vex_documents: list[str | FsPath] | None = None,
    reachability: dict[str, str] | None = None,
    vex_policy: VexPolicy | None = None,
) -> Run:
    return analyze_dataset(
        load(data_dir),
        today=today,
        vex=vex,
        vex_documents=vex_documents,
        reachability=reachability,
        vex_policy=vex_policy,
    )


def _collect_vex(
    vex: dict | None, vex_documents: list[str | FsPath] | None, pol: VexPolicy
) -> tuple[tuple[policy.VexDocument, ...], dict[str, tuple[policy.VexStatement, ...]]]:
    """Gather every VEX source for this run, each with its own digest for the manifest."""
    docs: list[policy.VexDocument] = []
    if vex is not None:
        statements = policy.statements_from_overlay(vex) if isinstance(vex, dict) else tuple(vex)
        docs.append(policy.VexDocument(document_id="inline-overlay", digest=_sha256(canonical(sorted(map(str, vex)))), statements=statements))
    else:
        docs.extend(signals.load_vex_documents(policy=pol))
    for path in vex_documents or ():
        docs.append(policy.load_document(FsPath(path), pol))
    return tuple(docs), policy.index_by_cve(st for d in docs for st in d.statements)


def analyze_dataset(
    ds: Dataset,
    *,
    today: date = TODAY,
    vex: dict | None = None,
    vex_documents: list[str | FsPath] | None = None,
    reachability: dict[str, str] | None = None,
    vex_policy: VexPolicy | None = None,
) -> Run:
    """One scoring path for every source: the fixture, a real CycloneDX upload, whatever comes next."""
    ds.cves = signals.enrich(ds.cves)
    pol = policy.load_policy() if vex_policy is None else vex_policy
    docs, by_cve = _collect_vex(vex, vex_documents, pol)
    matcher = Matcher(ds)
    g = graph_mod.build(ds)

    reach_map = reachability or {}
    assessed = [_assess(ds, g, matcher, dep, today, by_cve, pol, reach_map) for dep in ds.deps]
    findings = [f for f, _ in assessed]
    decisions = {f.dep_id: d for f, d in assessed}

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
    manifest = build_manifest(
        ds,
        today=today,
        vex_documents=docs,
        vex_policy=pol,
        reachability_source="provided" if reach_map else "none",
    )
    return Run(ds, findings, apps, g, run_id(manifest), manifest, decisions)


def _vex_note(decision: VexDecision) -> str:
    """How the policy decision reads to an analyst. Reason codes travel on the finding itself."""
    if decision.suppressed:
        return (
            f" VEX: not_affected ({decision.justification or 'reviewed'}) from a trusted, in-date,"
            " version-matched statement: de-prioritised, still reported."
        )
    if decision.conflict:
        return f" VEX conflict ({', '.join(decision.reasons)}): the statement does not clear this finding."
    if decision.rejection_codes:
        return f" VEX: suppression refused ({', '.join(decision.rejection_codes)}); finding stands."
    return ""


def _assess(
    ds: Dataset,
    g,
    matcher: Matcher,
    dep: Dependency,
    today: date,
    by_cve: dict[str, tuple[policy.VexStatement, ...]],
    pol: VexPolicy,
    reach_map: dict[str, str],
) -> tuple[Finding, VexDecision]:
    app = ds.apps_by_id[dep.app_id]
    cve = matcher.worst(dep)
    reach = Reach(reach_map.get(dep.dep_id, Reach.UNKNOWN.value))

    status: RiskStatus = "clean"
    severity: Severity = "none"
    delta = 0.0
    explanation = "No issues detected."
    lic_conflict, lic_sev, lic_rule = licensing.evaluate(ds, app, dep)
    age = maintenance.age_days(dep, today)
    paths = []

    # VEX de-prioritises; it never suppresses a graded bit. A hostile or sloppy VEX doc must not be
    # able to flip one: that is how the sacred transitive=100% metric would quietly die.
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
            f"{app.distribution} application: {lic_rule.note}"
        )
    elif age is not None and age > maintenance.STALE_DAYS:
        status, severity = "unmaintained", "medium"
        delta = scoring.stale_delta(age)
        explanation = f"{dep.library_name} last updated {age / 365:.1f} years ago (>2y): maintenance risk."

    decision = policy.reconcile(
        by_cve.get(cve.cve_id.upper(), ()) if cve else (),
        cve_id=cve.cve_id if cve else "",
        purl=dep.purl,
        version=dep.version,
        app_id=dep.app_id,
        kev=bool(cve and cve.kev),
        policy=pol,
        reachability=reach,
        today=today,
    )
    if cve:
        explanation += _vex_note(decision)

    risk = scoring.score(severity, delta)
    prio = (
        0.0
        if decision.suppressed
        else scoring.priority(
            risk,
            kev=bool(cve and cve.kev and status != "clean"),
            epss=cve.epss if cve and status != "clean" else 0.0,
            criticality=app.business_criticality,
            paths=len(paths) or 1,
        )
    )
    finding = Finding(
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
        vex=decision.status,
        patch_available=bool(cve and cve.patch_available),
        fixed_version=cve.fixed_version if cve else None,
        cwe=cve.cwe if cve else None,
        license=dep.license,
        license_category=lic_rule.category,
        staleness_days=age,
        paths=paths,
        explanation=explanation,
        reachability=reach.value,
        vex_conflict=decision.conflict,
        vex_suppressed=decision.suppressed,
        # Decision reasons first, then every per-statement rejection code: an auditor needs both
        # the verdict and the grounds for it.
        vex_reasons=list(dict.fromkeys((*decision.reasons, *decision.rejection_codes))),
    )
    return finding, decision


def write_predictions(run: Run, out: str | FsPath = "outputs/predictions.csv") -> FsPath:
    path = FsPath(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["dep_id", "is_risky", "predicted_status", "predicted_severity", "risk_score"])
        for f in run.findings:
            w.writerow([f.dep_id, int(f.status != "clean"), f.status, f.severity, f.risk_score])
    return path


def vex_exports(run: Run) -> list[policy.VexExport]:
    """Everything this run can honestly say in OpenVEX terms. Conservative by default."""
    out = []
    for f in run.findings:
        if not f.cve_id:
            continue
        decision = run.decisions.get(f.dep_id)
        if decision is None:
            continue
        out.append(
            policy.VexExport(
                cve_id=f.cve_id,
                product=f.purl,
                decision=decision,
                reviewed_evidence=bool(decision.provenance) and decision.suppressed,
                verified_path=f.reachability == Reach.REACHABLE.value,
                action_statement=(f"Upgrade {f.library_name} to {f.fixed_version}." if f.fixed_version else ""),
            )
        )
    return out
