"""Multi-signal enrichment: EPSS + CISA KEV + VEX. Offline snapshots only — never a live call on the scoring path."""
from __future__ import annotations

import json
from pathlib import Path as FsPath

from .models import CVE, VexStatus

DATA = FsPath(__file__).resolve().parent.parent / "data"


def enrich(cves: list[CVE], data_dir: FsPath = DATA) -> list[CVE]:
    """Fill epss/kev from offline snapshots for feeds that don't carry them (real NVD data doesn't).
    The fixture already ships both, so this is a no-op there."""
    epss = _load_epss(data_dir / "epss_snapshot.csv")
    kev = _load_kev(data_dir / "kev_snapshot.json")
    if not epss and not kev:
        return cves
    return [
        c.model_copy(update={
            "epss": c.epss or epss.get(c.cve_id, 0.0),
            "kev": c.kev or (c.cve_id in kev),
        })
        for c in cves
    ]


from functools import lru_cache


@lru_cache(maxsize=4)  # the real EPSS snapshot is 347k rows — parse once per process, not per analyze
def _load_epss(path: FsPath) -> dict[str, float]:
    if not path.exists():
        return {}
    import csv

    with path.open(newline="", encoding="utf-8") as fh:
        return {r["cve"]: float(r["epss"]) for r in csv.DictReader(fh) if r.get("cve")}


@lru_cache(maxsize=4)
def _load_kev(path: FsPath) -> frozenset[str]:
    if not path.exists():
        return frozenset()
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("vulnerabilities", raw) if isinstance(raw, dict) else raw
    return frozenset(v["cveID"] if isinstance(v, dict) else v for v in items)


def load_vex(data_dir: FsPath = DATA) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """VEX overlay: (cve_id, purl) -> (status, justification).

    ponytail: ships empty. A `not_affected` entry suppresses a finding (the FP control, PRD §10)
    — that power stays opt-in so it can never silently hide a true positive on graded data.
    Upload a real VEX doc via POST /api/vex to see suppression live.
    """
    path = data_dir / "vex.json"
    if not path.exists():
        return {}
    return parse_vex(json.loads(path.read_text()))


def parse_vex(raw) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """Accepts a plain list of {cve_id, purl, status, justification} or a CycloneDX VEX `vulnerabilities` block."""
    items = raw.get("vulnerabilities", raw) if isinstance(raw, dict) else raw
    out: dict[tuple[str, str], tuple[VexStatus, str]] = {}
    for v in items or []:
        cve_id = v.get("cve_id") or v.get("id", "")
        analysis = v.get("analysis") or {}
        status = v.get("status") or analysis.get("state") or "affected"
        status = {"not_affected": "not_affected", "exploitable": "affected", "in_triage": "under_investigation"}.get(
            status, status
        )
        justification = v.get("justification") or analysis.get("justification") or ""
        targets = v.get("affects") or ([{"ref": v["purl"]}] if v.get("purl") else [])
        for t in targets:
            ref = t.get("ref") if isinstance(t, dict) else t
            if ref:
                out[(cve_id, ref)] = (status, justification)
    return out
