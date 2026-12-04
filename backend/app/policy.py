"""Conservative VEX reconciliation (PRD v2 A04). Suppression is a privilege that must be earned.

Three rules hold this module together:

1. **Nothing a document says about itself is permission.** Issuer trust comes from local config, so a
   forged author string cannot buy suppression by containing a trusted name.
2. **Evidence beats paperwork.** A resolved static path, a contradicting statement, or a CISA KEV
   listing outranks a perfectly formatted `not_affected`, and the finding stays visible with a
   machine-readable reason code.
3. **The internal reachability vocabulary is its own thing.** `NOT_OBSERVED` means "we did not see
   it", which is never the same claim as `not_affected`. The two alphabets never touch.

Nothing here can move a graded number: the only lever this module has over the engine is `priority`
(the ranking signal) plus advisory fields. See docs/adr/0002-conservative-vex-policy.md.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import date, datetime
from enum import StrEnum
from pathlib import Path as FsPath
from typing import Any, Final

from pydantic import BaseModel

from . import security
from .matching import version_matches
from .models import VexStatus

DATA: Final = FsPath(__file__).resolve().parent.parent / "data"
POLICY_FILE: Final = DATA / "vex_issuers.json"

# OpenVEX v0.2.0 justification enum. Anything else is prose, not a justification.
OPENVEX_JUSTIFICATIONS: Final = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
OPENVEX_STATUSES: Final = frozenset({"not_affected", "affected", "under_investigation", "fixed"})
NEGATIVE_STATUSES: Final = frozenset({"not_affected", "fixed"})


class Reach(StrEnum):
    """Internal reachability vocabulary. Deliberately disjoint from every VEX status string."""

    REACHABLE = "REACHABLE"
    POTENTIALLY_REACHABLE = "POTENTIALLY_REACHABLE"
    NOT_OBSERVED = "NOT_OBSERVED"
    UNKNOWN = "UNKNOWN"


def vex_status_for_reachability(reach: Reach | str) -> VexStatus:
    """Our own analysis can raise suspicion; it can never clear a component on its own."""
    return "affected" if Reach(reach) is Reach.REACHABLE else "under_investigation"


class R:
    """Machine-readable reason codes. Stable strings: the UI and the report both key off them."""

    MALFORMED = "vex_malformed"
    OVERSIZE = "vex_oversize"
    UNTRUSTED_ISSUER = "vex_untrusted_issuer"
    UNSIGNED = "vex_unsigned"
    EXPIRED = "vex_expired"
    STALE = "vex_stale"
    PRODUCT_MISMATCH = "vex_product_mismatch"
    VERSION_MISMATCH = "vex_version_mismatch"
    SCOPE_MISMATCH = "vex_scope_mismatch"
    MISSING_JUSTIFICATION = "vex_missing_justification"
    CONFLICT_KEV = "vex_conflict_kev"
    CONFLICT_REACHABLE = "vex_conflict_positive_reachability"
    CONFLICT_POTENTIAL = "vex_conflict_potential_reachability"
    CONFLICT_CONTRADICTORY = "vex_conflict_contradictory_statements"
    SUPPRESSION_ACCEPTED = "vex_suppression_accepted"
    SUPPRESSION_DENIED = "vex_suppression_denied"
    NOT_OBSERVED_IS_NOT_CLEAR = "vex_not_observed_is_not_not_affected"


class VexDocumentError(ValueError):
    """The document is not a VEX document we are willing to read at all."""


# ----------------------------------------------------------------------------- trust model


class VexPolicy(BaseModel, frozen=True):
    policy_version: str = "1.0.0"
    trusted_issuers: tuple[str, ...] = ()
    max_statement_age_days: int = 365
    require_justification: bool = True
    require_signature: bool = False
    allow_kev_suppression: bool = False
    max_document_bytes: int = 1024 * 1024
    max_statements: int = 2000
    max_field_chars: int = 8192

    def trusts(self, issuer_key: str) -> bool:
        return bool(issuer_key) and issuer_key in self.trusted_issuers

    def fingerprint(self) -> dict[str, Any]:
        """Plain-type view for the run manifest: config is part of what a run ID commits to."""
        return {
            "policy_version": self.policy_version,
            "trusted_issuers": sorted(self.trusted_issuers),
            "max_statement_age_days": self.max_statement_age_days,
            "require_justification": self.require_justification,
            "require_signature": self.require_signature,
            "allow_kev_suppression": self.allow_kev_suppression,
            "max_statements": self.max_statements,
        }


def issuer_key(issuer: str) -> str:
    return " ".join(str(issuer or "").split()).casefold()


def load_policy(path: FsPath = POLICY_FILE) -> VexPolicy:
    """Trust lives in local config, never in the documents being judged."""
    if not path.exists():
        return VexPolicy()
    raw = json.loads(path.read_text(encoding="utf-8"))
    fields = {k: v for k, v in raw.items() if k in VexPolicy.model_fields}
    issuers = tuple(issuer_key(i) for i in fields.pop("trusted_issuers", ()) or ())
    return VexPolicy(trusted_issuers=issuers, **fields)


# -------------------------------------------------------------------------- the statements


def purl_base(purl: str) -> str:
    body = str(purl or "").split("#")[0].split("?")[0].strip()
    return (body.rsplit("@", 1)[0] if "@" in body else body).casefold()


def purl_version(purl: str) -> str:
    body = str(purl or "").split("#")[0].split("?")[0].strip()
    return body.rsplit("@", 1)[1] if "@" in body else ""


class VexStatement(BaseModel, frozen=True):
    cve_id: str = ""
    product: str = ""
    status: str = "affected"
    justification: str = ""
    rationale: str = ""
    issuer: str = ""
    document_id: str = ""
    document_digest: str = ""
    timestamp: date | None = None
    valid_until: date | None = None
    scope: str = ""
    signed: bool = False
    reviewed_evidence: bool = False
    affected_versions: tuple[str, ...] = ()
    defects: tuple[str, ...] = ()  # structural problems spotted while parsing

    @property
    def issuer_key(self) -> str:
        return issuer_key(self.issuer)

    @property
    def is_negative(self) -> bool:
        return self.status in NEGATIVE_STATUSES

    @property
    def is_positive(self) -> bool:
        return self.status == "affected"


class VexDocument(BaseModel, frozen=True):
    document_id: str = ""
    issuer: str = ""
    digest: str = ""
    statements: tuple[VexStatement, ...] = ()


_STATUS_ALIASES: Final = {
    "not_affected": "not_affected",
    "notaffected": "not_affected",
    "exploitable": "affected",
    "affected": "affected",
    "in_triage": "under_investigation",
    "under_investigation": "under_investigation",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "fixed": "fixed",
}


def _as_date(value: Any) -> date | None:
    text = str(value or "")[:10]
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return None


def _statement_defects(product: str, policy: VexPolicy, fields: Iterable[str]) -> tuple[str, ...]:
    defects: list[str] = []
    if not product.startswith("pkg:") or ".." in product:
        defects.append(R.MALFORMED)  # a product identifier is a purl, never a file path or a URL
    if any(len(f) > policy.max_field_chars for f in fields):
        defects.append(R.OVERSIZE)
    return tuple(dict.fromkeys(defects))


def _openvex_statements(doc: dict, *, digest: str, policy: VexPolicy) -> tuple[VexStatement, ...]:
    raw = doc.get("statements")
    if not isinstance(raw, list):
        raise VexDocumentError("OpenVEX 'statements' must be a list")
    doc_author = str(doc.get("author") or "")
    doc_id = str(doc.get("@id") or doc.get("id") or "")
    doc_time = _as_date(doc.get("timestamp"))
    out: list[VexStatement] = []
    for item in raw:
        if not isinstance(item, dict):
            raise VexDocumentError("OpenVEX statement must be an object")
        vuln = item.get("vulnerability")
        cve = str((vuln or {}).get("name") or (vuln or {}).get("@id") or "") if isinstance(vuln, dict) else str(vuln or "")
        products = item.get("products") or []
        refs = [str(p.get("@id") or p.get("identifiers", {}).get("purl") or "") if isinstance(p, dict) else str(p) for p in products]
        status = _STATUS_ALIASES.get(str(item.get("status") or "").strip().lower(), "affected")
        justification = str(item.get("justification") or "").strip().lower()
        rationale = str(item.get("impact_statement") or item.get("action_statement") or "")
        versions = tuple(str(v) for v in (item.get("ariadne:affected_versions") or ()) if str(v))
        for ref in refs or [""]:
            out.append(
                VexStatement(
                    cve_id=cve,
                    product=ref,
                    status=status,
                    justification=justification,
                    rationale=rationale,
                    issuer=str(item.get("supplier") or doc_author),
                    document_id=doc_id,
                    document_digest=digest,
                    timestamp=_as_date(item.get("timestamp")) or doc_time,
                    valid_until=_as_date(item.get("ariadne:valid_until") or doc.get("ariadne:valid_until")),
                    scope=str(item.get("ariadne:scope") or doc.get("ariadne:scope") or ""),
                    signed=bool(item.get("ariadne:signed") or doc.get("ariadne:signed")),
                    reviewed_evidence=bool(item.get("ariadne:reviewed_evidence")),
                    affected_versions=versions,
                    defects=_statement_defects(ref, policy, (justification, rationale, cve, ref)),
                )
            )
    return tuple(out)


def _cyclonedx_statements(doc: dict, *, digest: str, policy: VexPolicy) -> tuple[VexStatement, ...]:
    raw = doc.get("vulnerabilities")
    if not isinstance(raw, list):
        raise VexDocumentError("CycloneDX 'vulnerabilities' must be a list")
    out: list[VexStatement] = []
    for item in raw:
        if not isinstance(item, dict):
            raise VexDocumentError("CycloneDX vulnerability must be an object")
        analysis = item.get("analysis") or {}
        status = _STATUS_ALIASES.get(str(analysis.get("state") or item.get("status") or "").strip().lower(), "affected")
        justification = str(analysis.get("justification") or "").strip().lower()
        cve = str(item.get("id") or item.get("cve_id") or "")
        targets = item.get("affects") or ([{"ref": item["purl"]}] if item.get("purl") else [])
        for t in targets or [{}]:
            ref = str((t.get("ref") if isinstance(t, dict) else t) or "")
            out.append(
                VexStatement(
                    cve_id=cve,
                    product=ref,
                    status=status,
                    justification=justification,
                    rationale=str(analysis.get("detail") or ""),
                    issuer=str(item.get("supplier") or doc.get("author") or ""),
                    document_id=str(doc.get("serialNumber") or doc.get("@id") or ""),
                    document_digest=digest,
                    timestamp=_as_date(analysis.get("firstIssued") or doc.get("timestamp")),
                    valid_until=_as_date(item.get("ariadne:valid_until")),
                    scope=str(item.get("ariadne:scope") or ""),
                    affected_versions=tuple(str(v) for v in (item.get("ariadne:affected_versions") or ()) if str(v)),
                    defects=_statement_defects(ref, policy, (justification, cve, ref)),
                )
            )
    return tuple(out)


def _flat_statements(items: list, *, digest: str, policy: VexPolicy) -> tuple[VexStatement, ...]:
    out: list[VexStatement] = []
    for item in items:
        if not isinstance(item, dict):
            raise VexDocumentError("flat VEX entry must be an object")
        ref = str(item.get("purl") or "")
        justification = str(item.get("justification") or "").strip().lower()
        out.append(
            VexStatement(
                cve_id=str(item.get("cve_id") or item.get("id") or ""),
                product=ref,
                status=_STATUS_ALIASES.get(str(item.get("status") or "").strip().lower(), "affected"),
                justification=justification,
                issuer=str(item.get("issuer") or ""),
                document_digest=digest,
                timestamp=_as_date(item.get("timestamp")),
                affected_versions=tuple(str(v) for v in (item.get("affected_versions") or ()) if str(v)),
                defects=_statement_defects(ref, policy, (justification, ref)),
            )
        )
    return tuple(out)


def parse_document(raw: Any, *, digest: str, policy: VexPolicy) -> VexDocument:
    """Accepts OpenVEX, CycloneDX VEX, or the legacy flat list. Structural errors are fatal."""
    if isinstance(raw, list):
        statements = _flat_statements(raw, digest=digest, policy=policy)
        doc_id, issuer = "", ""
    elif isinstance(raw, dict):
        if "statements" in raw:
            statements = _openvex_statements(raw, digest=digest, policy=policy)
        elif "vulnerabilities" in raw:
            statements = _cyclonedx_statements(raw, digest=digest, policy=policy)
        else:
            raise VexDocumentError("not a VEX document: expected 'statements' or 'vulnerabilities'")
        doc_id = str(raw.get("@id") or raw.get("serialNumber") or "")
        issuer = str(raw.get("author") or "")
    else:
        raise VexDocumentError("VEX document must be a JSON object or list")
    if len(statements) > policy.max_statements:
        raise VexDocumentError(f"VEX document declares {len(statements)} statements: limit is {policy.max_statements}")
    return VexDocument(document_id=doc_id, issuer=issuer, digest=digest, statements=statements)


def load_document(path: FsPath, policy: VexPolicy | None = None) -> VexDocument:
    pol = load_policy() if policy is None else policy
    raw = FsPath(path).read_bytes()
    if len(raw) > pol.max_document_bytes:
        raise VexDocumentError(f"VEX document too large: limit is {pol.max_document_bytes} bytes")
    digest = hashlib.sha256(raw).hexdigest()
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise VexDocumentError(f"VEX document is not valid JSON: {e}") from e
    return parse_document(parsed, digest=digest, policy=pol)


def statements_from_overlay(overlay: dict[tuple[str, str], tuple[str, str]]) -> tuple[VexStatement, ...]:
    """The legacy `{(cve, purl): (status, justification)}` overlay.

    It carries no issuer, no timestamp and no document digest, so it is untrusted by construction:
    exactly the right answer for a mapping a caller can synthesise out of thin air.
    """
    return tuple(
        VexStatement(
            cve_id=str(cve),
            product=str(purl),
            status=_STATUS_ALIASES.get(str(status or "").strip().lower(), "affected"),
            justification=str(justification or "").strip().lower(),
            document_id="inline-overlay",
            defects=(),
        )
        for (cve, purl), (status, justification) in overlay.items()
    )


def index_by_cve(statements: Iterable[VexStatement]) -> dict[str, tuple[VexStatement, ...]]:
    out: dict[str, list[VexStatement]] = {}
    for st in statements:
        out.setdefault(st.cve_id.upper(), []).append(st)
    return {k: tuple(v) for k, v in out.items()}


# ----------------------------------------------------------------------------- the decision


class VexDecision(BaseModel, frozen=True):
    status: VexStatus = "affected"
    suppressed: bool = False
    conflict: bool = False
    reachability: str = Reach.UNKNOWN.value
    justification: str = ""
    reasons: tuple[str, ...] = ()
    rejection_codes: tuple[str, ...] = ()
    accepted: tuple[str, ...] = ()
    rejected: tuple[dict[str, Any], ...] = ()
    provenance: tuple[dict[str, Any], ...] = ()

    def summary(self) -> str:
        if self.suppressed:
            return f"not_affected ({self.justification or 'reviewed'}): de-prioritised, still reported"
        if self.conflict:
            return "conflict: " + ", ".join(self.reasons)
        if self.rejection_codes:
            return "suppression refused: " + ", ".join(self.rejection_codes)
        return ""


def validate_statement(
    st: VexStatement,
    *,
    purl: str,
    version: str,
    app_id: str,
    policy: VexPolicy,
    today: date,
) -> tuple[str, ...]:
    """Every reason this statement may not be acted on. Empty tuple means it qualifies."""
    codes: list[str] = list(st.defects)
    if not st.cve_id or not st.product:
        codes.append(R.MALFORMED)
    if purl_base(st.product) != purl_base(purl):
        codes.append(R.PRODUCT_MISMATCH)

    pinned = purl_version(st.product)
    specs = st.affected_versions or ((pinned,) if pinned else ())
    if not specs:
        codes.append(R.VERSION_MISMATCH)  # a statement with no version scope is about no build in particular
    elif not any(version_matches(version, spec) for spec in specs):
        codes.append(R.VERSION_MISMATCH)

    if st.scope and st.scope not in (app_id, "portfolio", "*"):
        codes.append(R.SCOPE_MISMATCH)
    if st.valid_until and st.valid_until < today:
        codes.append(R.EXPIRED)
    if st.timestamp is None or (today - st.timestamp).days > policy.max_statement_age_days:
        codes.append(R.STALE)
    if not policy.trusts(st.issuer_key):
        codes.append(R.UNTRUSTED_ISSUER)
    if policy.require_signature and not st.signed:
        codes.append(R.UNSIGNED)
    if st.is_negative and policy.require_justification and st.justification not in OPENVEX_JUSTIFICATIONS:
        codes.append(R.MISSING_JUSTIFICATION)
    return tuple(dict.fromkeys(codes))


def _provenance(st: VexStatement) -> dict[str, Any]:
    """Preserve the source and the rationale of a trusted assertion, exactly as given."""
    return {
        "issuer": security.scrub_untrusted(st.issuer, max_chars=256),
        "document_id": security.scrub_untrusted(st.document_id, max_chars=256),
        "document_digest": st.document_digest,
        "status": st.status,
        "justification": st.justification if st.justification in OPENVEX_JUSTIFICATIONS else "",
        "rationale": security.scrub_untrusted(st.rationale, max_chars=512),
        "timestamp": st.timestamp.isoformat() if st.timestamp else None,
    }


def reconcile(
    statements: Iterable[VexStatement],
    *,
    cve_id: str,
    purl: str,
    version: str,
    app_id: str,
    kev: bool,
    policy: VexPolicy,
    reachability: Reach | str = Reach.UNKNOWN,
    today: date,
) -> VexDecision:
    """Reconcile every statement about one (CVE, component) pair into one auditable decision."""
    reach = Reach(reachability)
    applicable = [st for st in statements if st.cve_id.upper() == str(cve_id).upper()]
    judged = [(st, validate_statement(st, purl=purl, version=version, app_id=app_id, policy=policy, today=today)) for st in applicable]
    qualified = [st for st, codes in judged if not codes]
    rejected = [
        # Only safe, structured facts leave this function: never the text of a rejected statement.
        {"document_id": security.scrub_untrusted(st.document_id, max_chars=256), "status": st.status, "codes": list(codes)}
        for st, codes in judged
        if codes
    ]
    rejection_codes = tuple(dict.fromkeys(c for _, codes in judged for c in codes))

    negative = [st for st in qualified if st.is_negative]
    positive = [st for st in qualified if st.is_positive]

    reasons: list[str] = []
    if negative and positive:
        reasons.append(R.CONFLICT_CONTRADICTORY)
    if negative and kev and not policy.allow_kev_suppression:
        reasons.append(R.CONFLICT_KEV)
    if negative and reach is Reach.REACHABLE:
        reasons.append(R.CONFLICT_REACHABLE)
    if negative and reach is Reach.POTENTIALLY_REACHABLE:
        reasons.append(R.CONFLICT_POTENTIAL)
    conflict = bool(reasons)

    suppressed = bool(negative) and not conflict
    if suppressed:
        status: VexStatus = "not_affected"
        reasons.append(R.SUPPRESSION_ACCEPTED)
    elif conflict:
        status = "under_investigation"
    else:
        status = "affected"
        if rejected:
            reasons.append(R.SUPPRESSION_DENIED)
        elif not applicable and reach in (Reach.NOT_OBSERVED, Reach.UNKNOWN):
            reasons.append(R.NOT_OBSERVED_IS_NOT_CLEAR)

    chosen = next((st for st in negative), None)
    return VexDecision(
        status=status,
        suppressed=suppressed,
        conflict=conflict,
        reachability=reach.value,
        justification=(chosen.justification if chosen and chosen.justification in OPENVEX_JUSTIFICATIONS else ""),
        reasons=tuple(dict.fromkeys(reasons)),
        rejection_codes=rejection_codes,
        accepted=tuple(dict.fromkeys(security.scrub_untrusted(st.document_id, max_chars=256) for st in qualified)),
        rejected=tuple(rejected),
        provenance=tuple(_provenance(st) for st in qualified),
    )


# -------------------------------------------------------------------------- OpenVEX export


class VexExport(BaseModel, frozen=True):
    cve_id: str
    product: str
    decision: VexDecision
    reviewed_evidence: bool = False  # a human signed off on the absence; automation alone never does
    verified_path: bool = False  # a resolved static path to the affected symbol
    action_statement: str = ""


def export_status(item: VexExport) -> VexStatus:
    """`affected` needs a verified path plus an action; `not_affected` needs a reviewed absence."""
    if item.verified_path and item.action_statement:
        return "affected"
    if item.decision.suppressed and item.reviewed_evidence and item.decision.justification in OPENVEX_JUSTIFICATIONS:
        return "not_affected"
    return "under_investigation"


def to_openvex(
    items: Iterable[VexExport],
    *,
    run_id: str,
    author: str = "Ariadne deterministic engine",
    timestamp: str | None = None,
) -> dict[str, Any]:
    stamp = timestamp or datetime.now().replace(microsecond=0).isoformat() + "Z"
    statements: list[dict[str, Any]] = []
    for item in items:
        status = export_status(item)
        st: dict[str, Any] = {
            "vulnerability": {"name": item.cve_id},
            "products": [{"@id": item.product}],
            "status": status,
            "timestamp": stamp,
        }
        if status == "not_affected":
            st["justification"] = item.decision.justification
            if item.decision.provenance:
                st["impact_statement"] = item.decision.provenance[0].get("rationale") or "Reviewed absence of reachable path."
        elif status == "affected":
            st["action_statement"] = security.scrub_untrusted(item.action_statement, max_chars=512)
        else:
            st["ariadne:reasons"] = list(item.decision.reasons or item.decision.rejection_codes)
        statements.append(st)
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://ariadne.local/vex/{run_id}",
        "author": author,
        "role": "document_creator",
        "timestamp": stamp,
        "version": 1,
        "ariadne:run_id": run_id,
        "statements": statements,
    }


def validate_openvex(doc: Any) -> tuple[str, ...]:
    """Structural validation against OpenVEX v0.2.0. Empty tuple means valid."""
    errors: list[str] = []
    if not isinstance(doc, dict):
        return ("document must be a JSON object",)
    for field in ("@context", "@id", "author", "timestamp", "version"):
        if not doc.get(field):
            errors.append(f"missing required field {field!r}")
    statements = doc.get("statements")
    if not isinstance(statements, list):
        return (*errors, "'statements' must be a list")
    for i, st in enumerate(statements):
        at = f"statements[{i}]"
        if not isinstance(st, dict):
            errors.append(f"{at}: must be an object")
            continue
        vuln = st.get("vulnerability")
        if not isinstance(vuln, dict) or not vuln.get("name"):
            errors.append(f"{at}: vulnerability.name is required")
        products = st.get("products")
        if not isinstance(products, list) or not products or not all(isinstance(p, dict) and p.get("@id") for p in products):
            errors.append(f"{at}: products must be a non-empty list of objects with @id")
        status = st.get("status")
        if status not in OPENVEX_STATUSES:
            errors.append(f"{at}: status must be one of {sorted(OPENVEX_STATUSES)}")
        unjustified = st.get("justification") not in OPENVEX_JUSTIFICATIONS and not st.get("impact_statement")
        if status == "not_affected" and unjustified:
            errors.append(f"{at}: not_affected requires justification or impact_statement")
        if status == "affected" and not st.get("action_statement"):
            errors.append(f"{at}: affected requires action_statement")
    return tuple(errors)
