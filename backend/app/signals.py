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


def enrich(cves: list[CVE], data_dir: FsPath | None = None) -> list[CVE]:
    """Fill epss/kev from offline snapshots for feeds that don't carry them (real NVD data doesn't).
    The fixture already ships both, so this is a no-op there."""
    data_dir = feed_dir() if data_dir is None else data_dir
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


@lru_cache(maxsize=4)  # the real EPSS snapshot is 347k rows: parse once per process, not per analyze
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


def feed_dir() -> FsPath:
    """The directory feeds are read from, resolved at call time rather than bound at import.

    `DATA` used to be a definition-time default on every reader, which meant reassigning
    `signals.DATA` silently failed to redirect some of them. A test that reassigned it to prove the
    optional snapshots do not matter was therefore passing without exercising anything.
    """
    return DATA


def feed_digests(ds) -> dict[str, str]:
    """Digest the signal data this run scored against, so the run ID commits to what it saw.

    Hashed from the loaded rows rather than from a file: an uploaded SBOM is scored against the
    same in-memory catalogue and must still be reproducible, and the rows carry each CVE's enriched
    EPSS and KEV values, so this digest already moves when a feed changes an input. See
    `feed_sources` for the file-level record.
    """
    # Every field a reader can end up seeing. `ecosystem`, `cwe`, `patch_available` and
    # `description` were missing: each reaches a served Finding (engine.py) or the narrative
    # payload (narrative.py), so editing one in vulnerability_db.json changed the report while
    # leaving the run ID identical. Held by test_run_id_portability.py, one case per field.
    rows = [
        [
            c.cve_id, c.library, c.ecosystem, ",".join(c.affected_versions), c.cvss, c.severity,
            c.cwe, c.patch_available, c.fixed_version or "", c.epss, c.kev, c.description,
        ]
        for c in sorted(ds.cves, key=lambda x: x.cve_id)
    ]
    body = json.dumps(rows, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {"vulnerabilities": hashlib.sha256(body.encode()).hexdigest()}


def feed_sources(data_dir: FsPath | None = None) -> dict[str, str]:
    """Digests of the feed FILES, for the publication record rather than for run identity.

    Deliberately not part of `build_manifest`: a run's identity is the effective inputs it scored
    against, and those are already committed to by the `vulnerabilities` digest above, which
    includes each CVE's enriched EPSS and KEV values. Hashing the source files on top of that added
    nothing an output could depend on, and made the run ID depend on whether an untracked 8 MB
    snapshot happened to sit on the machine: a snapshot published with them verified nowhere else.
    `scripts/publish_snapshot.py` records these so a reviewer can still ask which feed was used.
    """
    base = feed_dir() if data_dir is None else data_dir
    return {
        "epss": _file_digest(base / "epss_snapshot.csv"),
        "kev": _file_digest(base / "kev_snapshot.json"),
    }


# ------------------------------------------------------------------------------- VEX intake


def vex_paths(data_dir: FsPath | None = None) -> tuple[FsPath, ...]:
    """The documents this deployment reads by default: `data/vex.json` only.

    `vex_example_trusted.json` sits beside it on purpose and is *not* loaded: a document in the
    repository must never quietly reduce the numbers a reviewer sees.
    """
    data_dir = feed_dir() if data_dir is None else data_dir
    path = data_dir / "vex.json"
    return (path,) if path.exists() else ()


def load_vex_documents(data_dir: FsPath | None = None, *, policy: policy_mod.VexPolicy | None = None) -> tuple[policy_mod.VexDocument, ...]:
    pol = policy_mod.load_policy() if policy is None else policy
    return tuple(policy_mod.load_document(p, pol) for p in vex_paths(data_dir))


def load_vex_statements(data_dir: FsPath | None = None, *, policy: policy_mod.VexPolicy | None = None) -> tuple[policy_mod.VexStatement, ...]:
    return tuple(st for doc in load_vex_documents(data_dir, policy=policy) for st in doc.statements)


_OVERLAY_STATUSES = ("affected", "not_affected", "under_investigation")


def _overlay_status(status: str) -> VexStatus:
    """The v1 overlay only ever spoke three of the four OpenVEX statuses; `fixed` reads as affected."""
    return cast(VexStatus, status) if status in _OVERLAY_STATUSES else "affected"


def load_vex(data_dir: FsPath | None = None) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """Back-compatible overlay view, kept for callers written against v1.

    Deprecated: it throws away issuer, timestamp and digest, which is precisely the information the
    conservative policy needs. Prefer `load_vex_statements`.
    """
    data_dir = feed_dir() if data_dir is None else data_dir
    return {
        (st.cve_id, st.product): (_overlay_status(st.status), st.justification)
        for st in load_vex_statements(data_dir)
    }


def parse_vex(raw) -> dict[tuple[str, str], tuple[VexStatus, str]]:
    """Back-compatible parse of a plain list or a CycloneDX VEX block. Deprecated: see `load_vex`."""
    doc = policy_mod.parse_document(raw, digest=EMPTY_DIGEST, policy=policy_mod.load_policy())
    return {(st.cve_id, st.product): (_overlay_status(st.status), st.justification) for st in doc.statements}
