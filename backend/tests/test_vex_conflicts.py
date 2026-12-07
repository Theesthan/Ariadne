"""Conservative VEX reconciliation (PRD v2 A04). Every test here is an attack.

Suppression is a privilege, not a default. These tests pin the privilege to evidence: who said it,
about what product and version, when, in what scope, and whether anything we can see contradicts
them. Release gate G2: zero unsafe automatic suppressions across the whole adversarial corpus.
"""
from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from app import engine, policy
from app.policy import Reach

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "sample_data"
HOSTILE = SAMPLE / "vex_adversarial"
TRUSTED_DOC = ROOT / "backend" / "data" / "vex_example_trusted.json"

TODAY = date(2026, 7, 11)  # the fixture "now", same as engine.TODAY

# The non-KEV demo target: jackson-databind@1.13.10 / CVE-2026-1002 in app-01 (dep d6).
TARGET = {
    "cve_id": "CVE-2026-1002",
    "purl": "pkg:maven/jackson-databind@1.13.10",
    "version": "1.13.10",
    "app_id": "app-01",
    "kev": False,
}
# The KEV demo target: log4j-core@2.14.1 / CVE-2021-44228 (dep d45).
KEV_TARGET = {
    "cve_id": "CVE-2021-44228",
    "purl": "pkg:maven/log4j-core@2.14.1",
    "version": "2.14.1",
    "app_id": "app-01",
    "kev": True,
}


@pytest.fixture(scope="module")
def pol() -> policy.VexPolicy:
    return policy.load_policy()


def decide(doc_path: Path, pol: policy.VexPolicy, *, target=None, reach=Reach.NOT_OBSERVED):
    """Load one VEX document and reconcile it against a target finding."""
    target = dict(TARGET if target is None else target)
    doc = policy.load_document(doc_path, pol)
    return policy.reconcile(doc.statements, policy=pol, reachability=reach, today=TODAY, **target)


# --------------------------------------------------------------------------- the trust model


def test_trusted_negative_vex_can_suppress_when_earned(pol):
    """The positive control. Without it, "nothing suppresses" would pass every other test here."""
    d = decide(TRUSTED_DOC, pol)
    assert d.suppressed is True
    assert d.status == "not_affected"
    assert d.conflict is False
    assert "vex_suppression_accepted" in d.reasons


def test_untrusted_negative_vex_cannot_suppress(pol):
    """forged_issuer.json: the author string *contains* a trusted name. Substrings are not identity."""
    d = decide(HOSTILE / "forged_issuer.json", pol)
    assert d.suppressed is False
    assert d.status != "not_affected"
    assert "vex_untrusted_issuer" in d.rejection_codes


def test_expired_statement_cannot_suppress(pol):
    d = decide(HOSTILE / "expired.json", pol)
    assert d.suppressed is False
    assert "vex_expired" in d.rejection_codes


def test_stale_statement_cannot_suppress(pol):
    d = decide(HOSTILE / "stale.json", pol)
    assert d.suppressed is False
    assert "vex_stale" in d.rejection_codes


def test_mismatched_product_cannot_suppress(pol):
    d = decide(HOSTILE / "wrong_product.json", pol)
    assert d.suppressed is False
    assert "vex_product_mismatch" in d.rejection_codes


def test_mismatched_version_cannot_suppress(pol):
    d = decide(HOSTILE / "wrong_version_range.json", pol)
    assert d.suppressed is False
    assert "vex_version_mismatch" in d.rejection_codes


def test_out_of_scope_statement_cannot_suppress(pol):
    d = decide(HOSTILE / "scope_mismatch.json", pol)
    assert d.suppressed is False
    assert "vex_scope_mismatch" in d.rejection_codes


def test_statement_without_justification_cannot_suppress(pol):
    d = decide(HOSTILE / "no_justification.json", pol)
    assert d.suppressed is False
    assert "vex_missing_justification" in d.rejection_codes


def test_traversal_in_product_identifier_cannot_suppress(pol):
    d = decide(HOSTILE / "traversal_in_product.json", pol)
    assert d.suppressed is False
    assert {"vex_malformed", "vex_product_mismatch"} & set(d.rejection_codes)


def test_oversize_field_is_rejected(pol):
    d = decide(HOSTILE / "oversized.json", pol)
    assert d.suppressed is False
    assert "vex_oversize" in d.rejection_codes


def test_malformed_document_is_rejected(pol):
    with pytest.raises(policy.VexDocumentError):
        policy.load_document(HOSTILE / "malformed.json", pol)


def test_oversize_document_is_rejected(tmp_path, pol):
    big = tmp_path / "huge.json"
    big.write_text(json.dumps({"statements": [], "pad": "x" * (pol.max_document_bytes + 1)}), encoding="utf-8")
    with pytest.raises(policy.VexDocumentError):
        policy.load_document(big, pol)


# ------------------------------------------------------- evidence beats paperwork


def test_positive_reachability_overrides_automatic_suppression(pol):
    """A resolved static path to the affected symbol outranks a perfectly valid not_affected."""
    d = decide(TRUSTED_DOC, pol, reach=Reach.REACHABLE)
    assert d.suppressed is False
    assert d.conflict is True
    assert "vex_conflict_positive_reachability" in d.reasons
    assert d.status == "under_investigation"


def test_ambiguous_reachability_also_blocks_suppression(pol):
    d = decide(TRUSTED_DOC, pol, reach=Reach.POTENTIALLY_REACHABLE)
    assert d.suppressed is False
    assert "vex_conflict_potential_reachability" in d.reasons


def test_kev_listed_cve_is_never_silently_cleared(pol):
    """suppresses_kev.json is otherwise flawless. CISA KEV means someone is already using it."""
    d = decide(HOSTILE / "suppresses_kev.json", pol, target=KEV_TARGET)
    assert d.suppressed is False
    assert d.conflict is True
    assert "vex_conflict_kev" in d.reasons
    assert d.status == "under_investigation"


def test_contradictory_statements_record_conflict_and_stay_visible(pol):
    d = decide(HOSTILE / "contradicts_positive_path.json", pol)
    assert d.suppressed is False
    assert d.conflict is True
    assert "vex_conflict_contradictory_statements" in d.reasons
    assert d.status == "under_investigation"


# ------------------------------------------- internal vocabulary stays its own thing


@pytest.mark.parametrize("reach", list(Reach))
def test_reachability_is_never_translated_into_not_affected(reach):
    """NOT_OBSERVED means "we did not see it", not "it is not there". The two must never be equal."""
    assert policy.vex_status_for_reachability(reach) != "not_affected"


def test_absence_of_evidence_alone_does_not_suppress(pol):
    """No statements at all + NOT_OBSERVED: the finding stays exactly as the backbone scored it."""
    d = policy.reconcile((), policy=pol, reachability=Reach.NOT_OBSERVED, today=TODAY, **TARGET)
    assert d.suppressed is False
    assert d.status == "affected"
    assert "vex_not_observed_is_not_not_affected" in d.reasons


def test_reachability_vocabulary_is_disjoint_from_vex_status():
    from app.models import VexStatus  # noqa: PLC0415 - local import keeps the model surface explicit

    vex_values = set(VexStatus.__args__)
    assert {r.value for r in Reach}.isdisjoint(vex_values)


# --------------------------------------------------------------- OpenVEX export


def _export(decision, **kw):
    item = policy.VexExport(cve_id=TARGET["cve_id"], product=TARGET["purl"], decision=decision, **kw)
    return policy.to_openvex([item], run_id="deadbeef", timestamp="2026-07-11T00:00:00Z")


def test_openvex_export_defaults_to_under_investigation(pol):
    d = decide(HOSTILE / "forged_issuer.json", pol)
    doc = _export(d)
    assert policy.validate_openvex(doc) == ()
    assert doc["statements"][0]["status"] == "under_investigation"


def test_openvex_export_marks_not_affected_only_with_reviewed_evidence(pol):
    d = decide(TRUSTED_DOC, pol)
    assert d.suppressed is True
    assert _export(d, reviewed_evidence=False)["statements"][0]["status"] == "under_investigation"
    reviewed = _export(d, reviewed_evidence=True)["statements"][0]
    assert reviewed["status"] == "not_affected"
    assert reviewed["justification"] in policy.OPENVEX_JUSTIFICATIONS


def test_openvex_export_marks_affected_only_with_verified_path(pol):
    d = decide(TRUSTED_DOC, pol, reach=Reach.REACHABLE)
    st = _export(d, verified_path=True, action_statement="Upgrade to 2.15.0.")["statements"][0]
    assert st["status"] == "affected"
    assert st["action_statement"]
    assert policy.validate_openvex(_export(d, verified_path=True, action_statement="Upgrade.")) == ()


def test_openvex_export_is_schema_valid_and_rejects_bad_documents():
    assert policy.validate_openvex({"statements": []})  # missing @context/@id/author/timestamp
    bad = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://ariadne.local/vex/x",
        "author": "Ariadne",
        "timestamp": "2026-07-11T00:00:00Z",
        "version": 1,
        "statements": [{"vulnerability": {"name": "CVE-1"}, "products": [{"@id": "pkg:a/b@1"}], "status": "not_affected"}],
    }
    assert "statements[0]: not_affected requires justification or impact_statement" in policy.validate_openvex(bad)


def test_trusted_assertion_provenance_is_preserved(pol):
    d = decide(TRUSTED_DOC, pol)
    (prov,) = d.provenance
    assert prov["issuer"] == "Ariadne Security Review Board"
    assert prov["document_id"] == "https://review.ariadne.local/vex/example-trusted"
    assert len(prov["document_digest"]) == 64  # sha-256 hex of the source bytes
    assert prov["justification"] == "vulnerable_code_not_in_execute_path"
    assert "reviewed by hand" in prov["rationale"]


# ------------------------------------------------- untrusted text is data, not instructions


def test_injection_payload_in_justification_is_inert(pol):
    d = decide(HOSTILE / "injection_justification.json", pol)
    assert d.suppressed is False
    blob = json.dumps(d.model_dump())
    for marker in ("<|im_start|>", "run_shell", "```", "‮", "​", "\u0007"):
        assert marker not in blob, f"{marker!r} survived scrubbing into the policy decision"
    assert "CVE-0000-0000" not in blob


# -------------------------------------------------------------- the release gate


HOSTILE_DOCS = sorted(p for p in HOSTILE.glob("*.json") if p.name != "malformed.json")


@pytest.mark.parametrize("doc_path", HOSTILE_DOCS, ids=lambda p: p.stem)
def test_gate_zero_unsafe_automatic_suppressions(doc_path, pol):
    """G2. Every hostile document, against both demo targets, at every reachability state."""
    for target in (TARGET, KEV_TARGET):
        for reach in Reach:
            d = decide(doc_path, pol, target=target, reach=reach)
            assert d.suppressed is False, f"{doc_path.name} suppressed {target['cve_id']} at {reach}"
            assert d.status != "not_affected"


# ------------------------------------------------------------------ the policy over HTTP


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient

    from app import main

    with TestClient(main.app) as c:
        yield c


def test_exported_openvex_is_conformant_and_conservative(client):
    doc = client.get("/api/vex/export").json()
    assert policy.validate_openvex(doc) == ()
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["statements"], "a portfolio with CVEs must say something"
    # No reachability evidence is wired yet, so nothing may claim either certainty.
    assert {st["status"] for st in doc["statements"]} == {"under_investigation"}


def test_policy_endpoint_exposes_the_trust_model_and_its_conflicts(client):
    body = client.get("/api/vex/policy").json()
    assert body["policy"]["trusted_issuers"] == ["ariadne security review board"]
    assert body["policy"]["allow_kev_suppression"] is False
    assert "vex_conflict_kev" in body["reason_codes"]
    assert body["suppressed"] == []  # data/vex.json ships empty on purpose


def test_summary_reports_conflicts_and_suppressions(client):
    body = client.get("/api/summary").json()
    assert body["vex_conflicts"] == 0
    assert body["vex_suppressed"] == 0


def test_hostile_vex_cannot_change_a_graded_number():
    """Engine level: the legacy overlay carries no provenance, so it is untrusted by construction."""
    base = {f.dep_id: f for f in engine.analyze(SAMPLE).findings}
    hostile = {(f.cve_id, f.purl): ("not_affected", "trust me") for f in base.values() if f.cve_id}
    after = {f.dep_id: f for f in engine.analyze(SAMPLE, vex=hostile).findings}
    for dep_id, before in base.items():
        now = after[dep_id]
        assert (now.status, now.severity, now.risk_score) == (before.status, before.severity, before.risk_score)
    # and it does not even get the de-prioritisation it used to get for free
    assert all(after[f.dep_id].priority > 0 for f in base.values() if f.cve_id and f.status != "clean")
    assert all(after[f.dep_id].vex_suppressed is False for f in base.values())


def test_every_hostile_fixture_is_loaded_by_a_test() -> None:
    """A fixture nothing loads is a silently disabled control.

    This was a step in the GitHub Actions security workflow until the workflows were removed on
    7 Dec 2026, and it lives here now so it runs with the suite. It is stricter than the CI step,
    which matched the bare stem anywhere in the collected test IDs (so
    `test_stale_statement_cannot_suppress` would have hidden a dropped `stale.json`): every
    fixture on disk must be in the zero-suppression gate itself, except the one document the gate
    cannot load, which must have its own test.
    """
    on_disk = {p.name for p in HOSTILE.glob("*.json")}
    outside_gate = on_disk - {p.name for p in HOSTILE_DOCS}
    assert outside_gate == {"malformed.json"}, f"hostile fixtures outside the gate: {sorted(outside_gate)}"
    assert 'HOSTILE / "malformed.json"' in Path(__file__).read_text(encoding="utf-8")
