"""`GET /api/findings`: every application's findings in one read.

The dashboard draws its severity and depth distributions from the real rows. It used to read them
one application at a time (N+1); this route returns the same rows in a single call, so it must
agree exactly with the per-application route and with the summary's counts.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _ids(rows: list[dict]) -> list[str]:
    return sorted(f"{r['app_id']}|{r['dep_id']}" for r in rows)


def test_bulk_findings_equal_the_union_of_per_app_findings() -> None:
    apps = client.get("/api/apps").json()
    per_app = [r for a in apps for r in client.get(f"/api/apps/{a['app_id']}/findings").json()]

    res = client.get("/api/findings")

    assert res.status_code == 200
    assert _ids(res.json()) == _ids(per_app)


def test_bulk_findings_agree_with_the_summary_counts() -> None:
    summary = client.get("/api/summary").json()
    risky = client.get("/api/findings").json()
    everything = client.get("/api/findings", params={"risky_only": False}).json()

    assert len(risky) == summary["findings"]
    assert sum(1 for r in risky if r["kev"]) == summary["kev"]
    assert all(r["status"] != "clean" for r in risky)
    assert len(everything) == summary["dependencies"]


def test_bulk_findings_come_in_triage_order() -> None:
    rows = client.get("/api/findings").json()
    keys = [(r["kev"], r["priority"], r["cvss"] or 0.0, len(r["paths"])) for r in rows]

    assert keys == sorted(keys, reverse=True)
