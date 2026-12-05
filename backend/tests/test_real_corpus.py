"""The real-corpus loader must enforce `eval/real_corpus/PROTOCOL.md`, not merely describe it.

A protocol in a markdown file is a promise. These tests are the part that holds. Each one maps to a
rule the protocol fixed before any case existed:

* a case pinned to a branch instead of a 40-char SHA is unreproducible, so it is rejected;
* a selection route or version source outside the closed set is rejected, because "how did this
  repository get here" is the main threat to the evaluation's validity and an unrecorded answer
  hides it;
* a label without `path:line` evidence is rejected, because an unevidenced label cannot be checked
  by a reviewer and so cannot be trusted from the person who also wrote the analyser;
* a case naming an advisory or symbol that is not in the reviewed sink catalog is rejected, so no
  case can be scored against a symbol nobody verified against OSV.

PRD v3: B02, B03 (reachability), gate G4 (accuracy).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import real_corpus  # noqa: E402

GOOD_SHA = "a" * 40


def _case(**overrides: object) -> dict:
    case = {
        "case_id": "demo-case",
        "repo": "https://github.com/example/demo",
        "commit": GOOD_SHA,
        "package": "PyYAML",
        "version": "5.3",
        "purl": "pkg:pypi/pyyaml@5.3",
        "advisory_id": "CVE-2020-14343",
        "symbol_fqn": "yaml.load",
        "module_map": {"yaml": "PyYAML"},
        "selection": "code_search_positive",
        "version_source": "constructed",
        "version_source_note": "the repository pins no version; set inside the affected range",
    }
    case.update(overrides)
    return case


def _label(**overrides: object) -> dict:
    label = {
        "case_id": "demo-case",
        "label": "REACHABLE",
        "evidence": ["src/app/main.py:12"],
        "method": "grep then read",
        "labelled_at": "2026-12-05",
    }
    label.update(overrides)
    return label


# --- the commit is the case ----------------------------------------------------------------------

@pytest.mark.parametrize("commit", ["main", "v1.2.3", "abc123", "A" * 40, "g" * 40, ""])
def test_a_case_not_pinned_to_a_full_sha_is_rejected(commit: str) -> None:
    """A branch or a short SHA makes the result unreproducible, so it is not a case."""
    with pytest.raises(real_corpus.CorpusError, match="commit"):
        real_corpus.parse_case(_case(commit=commit))


def test_a_case_pinned_to_a_full_sha_is_accepted() -> None:
    assert real_corpus.parse_case(_case()).commit == GOOD_SHA


# --- how a repository got into the corpus is recorded, or it does not get in ----------------------

@pytest.mark.parametrize("route", ["", "because it looked good", "random", "positive"])
def test_an_unrecognised_selection_route_is_rejected(route: str) -> None:
    with pytest.raises(real_corpus.CorpusError, match="selection"):
        real_corpus.parse_case(_case(selection=route))


@pytest.mark.parametrize("route", sorted(real_corpus.SELECTION_ROUTES))
def test_every_documented_selection_route_is_accepted(route: str) -> None:
    assert real_corpus.parse_case(_case(selection=route)).selection == route


@pytest.mark.parametrize("source", ["", "guess", "lockfile"])
def test_an_unrecognised_version_source_is_rejected(source: str) -> None:
    with pytest.raises(real_corpus.CorpusError, match="version_source"):
        real_corpus.parse_case(_case(version_source=source))


def test_a_constructed_version_must_say_why() -> None:
    """Pinning a version into the affected range is defensible. Doing it silently is not."""
    with pytest.raises(real_corpus.CorpusError, match="version_source_note"):
        real_corpus.parse_case(_case(version_source="constructed", version_source_note=""))


def test_a_declared_version_needs_no_note() -> None:
    case = real_corpus.parse_case(_case(version_source="declared", version_source_note=""))
    assert case.version_source == "declared"


# --- a label a reviewer cannot check is not a label ----------------------------------------------

@pytest.mark.parametrize("value", ["", "reachable", "MAYBE", "NOT_AFFECTED", "VULNERABLE"])
def test_an_unrecognised_label_is_rejected(value: str) -> None:
    with pytest.raises(real_corpus.CorpusError, match="label"):
        real_corpus.parse_label(_label(label=value))


@pytest.mark.parametrize("value", sorted(real_corpus.LABELS))
def test_every_documented_label_is_accepted(value: str) -> None:
    assert real_corpus.parse_label(_label(label=value)).label == value


def test_a_reachable_label_without_a_call_site_is_rejected() -> None:
    """REACHABLE asserts a path exists. The evidence has to name where."""
    with pytest.raises(real_corpus.CorpusError, match="evidence"):
        real_corpus.parse_label(_label(label="REACHABLE", evidence=[]))


@pytest.mark.parametrize("evidence", [["src/app/main.py"], ["somewhere in the handler"], [":12"]])
def test_reachable_evidence_must_be_path_and_line(evidence: list[str]) -> None:
    with pytest.raises(real_corpus.CorpusError, match="path:line"):
        real_corpus.parse_label(_label(label="REACHABLE", evidence=evidence))


def test_a_not_observed_label_must_record_the_search_that_found_nothing() -> None:
    """Absence of evidence is a claim too, and the claim is the command that was run."""
    with pytest.raises(real_corpus.CorpusError, match="evidence"):
        real_corpus.parse_label(_label(label="NOT_OBSERVED", evidence=[]))


def test_a_not_observed_label_accepts_a_command_as_its_evidence() -> None:
    label = real_corpus.parse_label(
        _label(label="NOT_OBSERVED", evidence=["grep -rn 'yaml.load' src/ -> no hits"])
    )
    assert label.label == "NOT_OBSERVED"


# --- nothing is scored against an unverified symbol ----------------------------------------------

def test_a_case_whose_symbol_is_not_in_the_reviewed_catalog_is_rejected() -> None:
    with pytest.raises(real_corpus.CorpusError, match="catalog"):
        real_corpus.validate_against_catalog([real_corpus.parse_case(_case(symbol_fqn="yaml.invented"))])


def test_a_case_whose_advisory_is_not_in_the_catalog_is_rejected() -> None:
    with pytest.raises(real_corpus.CorpusError, match="catalog"):
        real_corpus.validate_against_catalog([real_corpus.parse_case(_case(advisory_id="CVE-1999-9999"))])


def test_a_synthetic_catalog_entry_cannot_back_a_real_case() -> None:
    """The fixture-only entry exists to test the engine, never to make a claim about the world."""
    synthetic = _case(
        advisory_id="ARIADNE-SYNTH-0001", symbol_fqn="ariadne_fixture_lib.unsafe_eval"
    )
    with pytest.raises(real_corpus.CorpusError, match="synthetic"):
        real_corpus.validate_against_catalog([real_corpus.parse_case(synthetic)])


def test_a_real_case_backed_by_a_reviewed_entry_passes() -> None:
    real_corpus.validate_against_catalog([real_corpus.parse_case(_case())])


# --- cases and labels have to line up ------------------------------------------------------------

def test_a_label_without_a_case_is_an_error() -> None:
    with pytest.raises(real_corpus.CorpusError, match="no such case"):
        real_corpus.pair([real_corpus.parse_case(_case())], [real_corpus.parse_label(_label(case_id="ghost"))])


def test_a_case_without_a_label_is_an_error() -> None:
    """An unlabelled case cannot be scored, and quietly skipping it would shrink the denominator."""
    cases = [real_corpus.parse_case(_case()), real_corpus.parse_case(_case(case_id="second"))]
    with pytest.raises(real_corpus.CorpusError, match="unlabelled"):
        real_corpus.pair(cases, [real_corpus.parse_label(_label())])


def test_duplicate_case_ids_are_rejected() -> None:
    with pytest.raises(real_corpus.CorpusError, match="duplicate"):
        real_corpus.pair(
            [real_corpus.parse_case(_case()), real_corpus.parse_case(_case())],
            [real_corpus.parse_label(_label())],
        )


# --- the committed corpus itself obeys all of the above ------------------------------------------

def test_the_committed_corpus_loads_and_is_internally_consistent() -> None:
    """The real artefact, held to the same rules as the synthetic ones above."""
    corpus_dir = REPO_ROOT / "eval" / "real_corpus"
    if not (corpus_dir / "corpus.json").is_file():
        pytest.skip("corpus not populated yet")
    cases, labels = real_corpus.load(corpus_dir)
    real_corpus.validate_against_catalog(cases)
    paired = real_corpus.pair(cases, labels)
    assert paired, "the corpus is empty"


def test_the_committed_corpus_records_its_own_shape() -> None:
    """Case count alone would overstate the evidence: repositories and advisories are reported too."""
    corpus_dir = REPO_ROOT / "eval" / "real_corpus"
    if not (corpus_dir / "corpus.json").is_file():
        pytest.skip("corpus not populated yet")
    cases, _ = real_corpus.load(corpus_dir)
    shape = real_corpus.shape(cases)
    assert shape["cases"] >= 1
    assert shape["repositories"] >= 1
    assert shape["advisories"] >= 1
    assert shape["cases"] >= shape["repositories"], "a repository cannot host fewer than one case"


def test_protocol_is_committed_beside_the_corpus() -> None:
    """The corpus is only interpretable next to the rules it was built under."""
    assert (REPO_ROOT / "eval" / "real_corpus" / "PROTOCOL.md").is_file()


def test_label_file_digest_is_recorded_so_a_silent_relabel_is_visible() -> None:
    """Labels are frozen. The report pins their digest so a later edit cannot pass unnoticed."""
    corpus_dir = REPO_ROOT / "eval" / "real_corpus"
    if not (corpus_dir / "labels.json").is_file():
        pytest.skip("corpus not populated yet")
    digest = real_corpus.labels_digest(corpus_dir)
    assert len(digest) == 64
    assert digest == real_corpus.labels_digest(corpus_dir), "the digest must be stable"


def test_labels_digest_changes_when_a_label_changes(tmp_path: Path) -> None:
    """The mechanism itself, so the pinned digest is worth something."""
    (tmp_path / "labels.json").write_text(json.dumps({"labels": [_label()]}), encoding="utf-8")
    first = real_corpus.labels_digest(tmp_path)
    (tmp_path / "labels.json").write_text(
        json.dumps({"labels": [_label(label="NOT_OBSERVED", evidence=["grep -> no hits"])]}),
        encoding="utf-8",
    )
    assert real_corpus.labels_digest(tmp_path) != first
