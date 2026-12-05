"""The dev/held-out split has to be enforced, not promised.

`eval/SPLIT_PROTOCOL.md` says the development corpus and the held-out corpus share no repository,
and that one corpus's report can never be written over the other's or carry the other's narrative.
Both of those are the kind of rule that holds for exactly as long as somebody remembers it, so they
are tests.

What each one is guarding against:

* a repository in both corpora leaks the test set into development, and the leak is silent: the
  numbers still look fine, they just stop meaning anything;
* a URL that differs only by case, by a `.git` suffix or by a trailing slash is the same repository,
  so a naive string compare would wave the leak through;
* a shared report path would let a dev run overwrite the published held-out measurement;
* the held-out report's Corrections section is that run's history. Printed in a dev report it would
  be a false statement about a corpus it never described.

PRD v3: B02, B03, gate G4.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import evaluate_real_reachability as ev  # noqa: E402
import real_corpus  # noqa: E402

HELD_OUT = REPO_ROOT / "eval" / "real_corpus"
DEV = REPO_ROOT / "eval" / "dev_corpus"


def _case(repo: str, case_id: str = "c1") -> real_corpus.Case:
    return real_corpus.parse_case(
        {
            "case_id": case_id,
            "repo": repo,
            "commit": "a" * 40,
            "package": "PyYAML",
            "version": "5.3",
            "purl": "pkg:pypi/pyyaml@5.3",
            "advisory_id": "CVE-2020-14343",
            "symbol_fqn": "yaml.load",
            "module_map": {"yaml": "PyYAML"},
            "selection": "named_project",
            "version_source": "constructed",
            "version_source_note": "test fixture",
        }
    )


# --- repository disjointness ---------------------------------------------------------------------

def test_a_shared_repository_is_refused() -> None:
    held = [_case("https://github.com/example/shared")]
    dev = [_case("https://github.com/example/shared", case_id="c2")]

    with pytest.raises(real_corpus.CorpusError, match="example/shared"):
        real_corpus.assert_disjoint(held, dev)


def test_disjoint_corpora_are_accepted() -> None:
    real_corpus.assert_disjoint(
        [_case("https://github.com/example/one")],
        [_case("https://github.com/example/two", case_id="c2")],
    )


@pytest.mark.parametrize(
    "other",
    [
        "https://github.com/Example/Shared",
        "https://github.com/example/shared.git",
        "https://github.com/example/shared/",
        "http://github.com/example/shared",
        "git@github.com:example/shared.git",
        "github.com/example/shared",
    ],
)
def test_the_same_repository_spelled_differently_is_still_a_leak(other: str) -> None:
    """A leak that hides behind a `.git` suffix or a capital letter is still a leak."""
    held = [_case("https://github.com/example/shared")]
    dev = [_case(other, case_id="c2")]

    with pytest.raises(real_corpus.CorpusError, match="example/shared"):
        real_corpus.assert_disjoint(held, dev)


def test_the_error_names_every_overlapping_repository() -> None:
    held = [_case("https://github.com/a/one"), _case("https://github.com/a/two", case_id="c2")]
    dev = [_case("https://github.com/a/one", case_id="c3"), _case("https://github.com/a/two", case_id="c4")]

    with pytest.raises(real_corpus.CorpusError) as excinfo:
        real_corpus.assert_disjoint(held, dev)
    assert "a/one" in str(excinfo.value) and "a/two" in str(excinfo.value)


def test_shared_advisories_are_not_a_leak() -> None:
    """The sink catalog is shared and few advisories carry a citable symbol, so this must pass."""
    held = [_case("https://github.com/example/one")]
    dev = [_case("https://github.com/example/two", case_id="c2")]
    assert held[0].advisory_id == dev[0].advisory_id
    real_corpus.assert_disjoint(held, dev)


def test_the_committed_corpora_are_disjoint() -> None:
    """The real artefacts, held to the rule."""
    if not (DEV / "corpus.json").is_file():
        pytest.skip("dev corpus not populated yet")
    held_cases, _ = real_corpus.load(HELD_OUT)
    dev_cases, _ = real_corpus.load(DEV)
    real_corpus.assert_disjoint(held_cases, dev_cases)


# --- one report per corpus -----------------------------------------------------------------------

def test_each_corpus_writes_its_own_report() -> None:
    assert ev.report_path(HELD_OUT).name == "reachability_real.md"
    assert ev.report_path(DEV).name == "reachability_dev.md"


def test_a_dev_run_cannot_overwrite_the_held_out_report() -> None:
    """The published measurement is not a scratch file."""
    assert ev.report_path(DEV) != ev.report_path(HELD_OUT)


def test_an_unknown_corpus_directory_still_gets_its_own_report(tmp_path: Path) -> None:
    other = tmp_path / "experiment_corpus"
    other.mkdir()
    assert ev.report_path(other).name == "reachability_experiment.md"
    assert ev.report_path(other) != ev.report_path(HELD_OUT)


# --- narrative belongs to its own corpus ---------------------------------------------------------

def _rows() -> list[dict]:
    return [
        {
            "case_id": "demo", "repo": "https://github.com/example/demo", "commit": "b" * 40,
            "package": "PyYAML", "version": "5.3", "version_source": "constructed",
            "advisory_id": "CVE-2020-14343", "symbol_fqn": "yaml.load",
            "selection": "named_project", "expected": "REACHABLE", "evidence": ["app.py:1"],
            "negative_kind": "", "actual": "REACHABLE", "error": "", "paths": 1,
            "sink": "yaml.load", "at": "app.py:1", "entrypoints": 2,
            "entrypoint_kinds": "main_guard", "entrypoint_coverage": 0.5, "files": 1,
        }
    ]


def _corpus_dir(tmp_path: Path, name: str, notes: str | None = None) -> Path:
    directory = tmp_path / name
    directory.mkdir()
    (directory / "corpus.json").write_text(json.dumps({"cases": [], "exclusions": []}), encoding="utf-8")
    (directory / "labels.json").write_text(json.dumps({"labels": []}), encoding="utf-8")
    if notes is not None:
        (directory / "REPORT_NOTES.md").write_text(notes, encoding="utf-8")
    return directory


def test_a_corpus_without_notes_gets_no_other_corpus_narrative(tmp_path: Path, monkeypatch) -> None:
    """Nothing about the held-out run's corrections may appear in another corpus's report."""
    directory = _corpus_dir(tmp_path, "blank_corpus")
    monkeypatch.setattr(ev, "REPORTS_DIR", tmp_path / "reports")

    ev.write_report(_rows(), ev.score(_rows()), directory, {"cases": 1, "repositories": 1, "advisories": 1, "packages": 1})
    text = ev.report_path(directory).read_text(encoding="utf-8")

    assert "djangosnippets" not in text
    assert "status_for_symbol" not in text
    assert "## Corrections" not in text


def test_a_corpus_with_notes_has_them_appended_verbatim(tmp_path: Path, monkeypatch) -> None:
    notes = "## My own section\n\nA sentence that belongs to this corpus and no other.\n"
    directory = _corpus_dir(tmp_path, "noted_corpus", notes=notes)
    monkeypatch.setattr(ev, "REPORTS_DIR", tmp_path / "reports")

    ev.write_report(_rows(), ev.score(_rows()), directory, {"cases": 1, "repositories": 1, "advisories": 1, "packages": 1})
    text = ev.report_path(directory).read_text(encoding="utf-8")

    assert "## My own section" in text
    assert "A sentence that belongs to this corpus and no other." in text


def test_the_held_out_corpus_keeps_its_corrections() -> None:
    """The corrections were published and must not be lost by moving them into a notes file."""
    notes = HELD_OUT / "REPORT_NOTES.md"
    assert notes.is_file(), "the held-out corpus must keep its own narrative"
    text = notes.read_text(encoding="utf-8")
    assert "## Corrections" in text
    assert "status_for_symbol" in text, "the harness correction must still be published"
    assert "djangosnippets" in text, "the engine correction must still be published"


def test_the_generated_held_out_report_still_carries_them() -> None:
    report = REPO_ROOT / "reports" / "reachability_real.md"
    if not report.is_file():
        pytest.skip("report not generated in this checkout")
    text = report.read_text(encoding="utf-8")
    assert "## Corrections" in text
    assert "status_for_symbol" in text


def test_the_dev_report_says_its_numbers_are_not_an_accuracy_estimate() -> None:
    """The dev corpus is enriched for known failures, so quoting it as accuracy would mislead."""
    report = REPO_ROOT / "reports" / "reachability_dev.md"
    if not report.is_file():
        pytest.skip("dev report not generated yet")
    text = report.read_text(encoding="utf-8").lower()
    assert "not an accuracy estimate" in text or "not an estimate of real-world accuracy" in text
