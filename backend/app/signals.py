"""Multi-signal enrichment: EPSS + CISA KEV + VEX. Offline snapshots only, never a live call.

This module owns the *feeds*. Judging what a VEX document is allowed to do lives in `policy.py`:
loading and trusting are deliberately different jobs, done by different code.
"""
from __future__ import annotations

import csv
import hashlib
import json
from functools import lru_cache
from pathlib import Path as FsPath
from typing import cast

from . import policy as policy_mod
from .models import CVE, VexStatus

DATA = FsPath(__file__).resolve().parent.parent / "data"
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()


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


@lru_cache(maxsize=4)  # the real EPSS snapshot is 347k rows — parse once per process, not per analyze
def _load_epss(path: FsPath) -> dict[str, float]:
    if not path.exists():
        return {}
    with path.open(newline="", encoding="utf-8") as fh:
        return {r["cve"]: float(r["epss"]) for r in csv.DictReader(fh) if r.get("cve")}


@lru_cache(maxsize=4)
def _load_kev(path: FsPath) -> frozenset[str]:
    if not path.exists():
        return frozenset()
    raw = json.loads(path.read_text(encoding="utf-8"))
    items = raw.get("vulnerabilities", raw) if isinstance(raw, dict) else raw
    return frozenset(v["cveID"] if isinstance(v, dict) else v for v in items)


# ----------------------------------------------------------------------------- provenance


@lru_cache(maxsize=8)
def _file_digest(path: FsPath) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else EMPTY_DIGEST


def feed_digests(ds, data_dir: FsPath = DATA) -> dict[str, str]:
    """Digest every signal feed this run consumed, so the run ID commits to the data it saw.

    The vulnerability feed is hashed from the loaded rows rather than a file, because an uploaded
    SBOM is scored against the same in-memory catalogue and must still be reproducible.
    """
    rows = [
        [c.cve_id, c.library, ",".join(c.affected_versions), c.cvss, c.severity, c.epss, c.kev, c.fixed_version or ""]
        for c in sorted(ds.cves, key=lambda x: x.cve_id)
    ]
    body = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {
        "vulnerabilities": hashlib.sha256(body.encode()).hexdigest(),
        "epss": _file_digest(data_dir / "epss_snapshot.csv"),
        "kev": _file_digest(data_dir / "kev_snapshot.json"),
    }


# ------------------------------------------------------------------------------- VEX intake


def vex_paths(data_dir: FsPath = DATA) -> tuple[FsPath, ...]:
    """The documents this deployment reads by default: `data/vex.json` only.

    `vex_example_trusted.json` sits beside it on purpose and is *not* loaded: a document in the
    repository must never quietly reduce the numbers a reviewer sees.
    """
    path = data_dir / "vex.json"
    return (path,) if path.exists() else ()


def load_vex_documents(data_dir: FsPath = DATA, *, policy: policy_mod.VexPolicy | None = None) -> tuple[policy_mod.VexDocument, ...]:
    pol = policy_mod.load_policy() if policy is None else policy
    return tuple(policy_mod.load_document(p, pol) for p in vex_paths(data_dir))


def load_vex_statements(data_dir: FsPath = DATA, *, policy: policy_mod.VexPolicy | None = None) -> tuple[policy_mod.VexStatement, ...]:
    return tuple(st for doc in load_vex_documents(data_dir, policy=policy) for st in doc.statements)


_OVERLAY_STATUSES = ("affected", "not_affected", "under_investigation")


def _overlay_status(status: str) -> VexStatus:
    """The v1 overlay only ever spoke three of the four OpenVEX statuses; `fixed` reads as affected."""
    return cast(VexStatus, status) if status in _OVERLAY_STATUSES else "affected"


def load_vex(data_dir: FsPath = DATA) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """Back-compatible overlay view, kept for callers written against v1.

    Deprecated: it throws away issuer, timestamp and digest, which is precisely the information the
    conservative policy needs. Prefer `load_vex_statements`.
    """
    return {
        (st.cve_id, st.product): (_overlay_status(st.status), st.justification)
        for st in load_vex_statements(data_dir)
    }


def parse_vex(raw) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """Back-compatible parse of a plain list or a CycloneDX VEX block. Deprecated: see `load_vex`."""
    doc = policy_mod.parse_document(raw, digest=EMPTY_DIGEST, policy=policy_mod.load_policy())
    return {(st.cve_id, st.product): (_overlay_status(st.status), st.justification) for st in doc.statements}
