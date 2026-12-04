#!/usr/bin/env python3
"""Fetch today's real threat-intelligence snapshots into backend/data/.

- CISA KEV catalog  -> kev_snapshot.json   (the live list of actively-exploited CVEs)
- FIRST EPSS scores -> epss_snapshot.csv   (30-day exploit probability for every CVE)

Run before a demo for live data; the engine works offline from these snapshots afterwards
(PRD forbids live calls on the scoring path). Both files are gitignored: they are ~30 MB
and go stale by design.

    python scripts/fetch_live_data.py
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import sys
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "backend" / "data"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "ariadne-hackathon/0.1"})
    # Two allowlisted public feeds defined above as constants (CISA KEV and FIRST EPSS). The URL
    # is never caller-supplied, and this script is a developer tool, not part of the served API.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main() -> int:
    DATA.mkdir(parents=True, exist_ok=True)

    print("[live] fetching CISA KEV catalog…")
    kev = json.loads(fetch(KEV_URL))
    (DATA / "kev_snapshot.json").write_text(json.dumps(kev), encoding="utf-8")
    n_kev = len(kev.get("vulnerabilities", []))
    print(f"       {n_kev} actively-exploited CVEs · catalog version {kev.get('catalogVersion')}")

    print("[live] fetching FIRST EPSS scores…")
    raw = gzip.decompress(fetch(EPSS_URL)).decode("utf-8")
    # first line is a '#model_version…' comment that breaks DictReader: drop it
    lines = [ln for ln in raw.splitlines() if not ln.startswith("#")]
    rows = list(csv.DictReader(io.StringIO("\n".join(lines))))
    with (DATA / "epss_snapshot.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["cve", "epss"])
        w.writerows((r["cve"], r["epss"]) for r in rows)
    print(f"       {len(rows)} CVEs scored")

    log4j = next((v for v in kev["vulnerabilities"] if v["cveID"] == "CVE-2021-44228"), None)
    if log4j:
        print(f"[live] sanity: CVE-2021-44228 (Log4Shell) is on today's KEV list: added {log4j.get('dateAdded')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
