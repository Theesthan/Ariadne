"""A run ID must identify content, not a checkout.

The run ID is the provenance anchor: `reports/run_manifest.json`, every citation, and the
`/api/health` provenance check all rest on it. If it changes with the platform, two engineers with
identical content get different IDs and the anchor means nothing.

It did. `catalog_version()` hashed the vulnerable-symbol catalog's raw bytes, and that file is
checked out CRLF on Windows and LF on Linux, so the published run verified locally and reported
`divergent` in CI on the same commit. Found by the provenance check added in the same sprint, which
is the entire reason for having it.

PRD v3: B04 (provenance), gate G5 (determinism and citability).
"""
from __future__ import annotations

import contextlib
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from app import engine

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Files whose raw bytes reach a digest. Each one is a chance for a checkout to change an ID.
BYTE_HASHED = (REPO_ROOT / "backend" / "data" / "sinks" / "manifest.jsonl",)


@pytest.mark.parametrize("source", BYTE_HASHED, ids=lambda p: p.name)
def test_catalog_version_ignores_line_endings(tmp_path: Path, source: Path) -> None:
    """The same catalog, checked out two ways, is the same catalog."""
    assert source.is_file(), f"missing byte-hashed input: {source}"
    body = source.read_bytes().replace(b"\r\n", b"\n")

    lf = tmp_path / "lf.jsonl"
    lf.write_bytes(body)
    crlf = tmp_path / "crlf.jsonl"
    crlf.write_bytes(body.replace(b"\n", b"\r\n"))

    assert engine.catalog_version(lf) == engine.catalog_version(crlf), (
        "the catalog digest changes with the checkout's line endings, so the run ID is not portable"
    )


def test_catalog_version_still_changes_when_the_catalog_changes(tmp_path: Path) -> None:
    """Normalising newlines must not make the digest blind to real edits."""
    a = tmp_path / "a.jsonl"
    a.write_bytes(b'{"symbol": "yaml.load"}\n')
    b = tmp_path / "b.jsonl"
    b.write_bytes(b'{"symbol": "yaml.full_load"}\n')

    assert engine.catalog_version(a) != engine.catalog_version(b)


def test_byte_hashed_inputs_are_pinned_to_lf_in_git() -> None:
    """Belt and braces: git should hand every checkout the same bytes in the first place.

    Normalising in code makes the digest portable even from a tarball. `.gitattributes` makes the
    working tree itself consistent, which also keeps diffs and the published snapshot stable.
    """
    attributes = REPO_ROOT / ".gitattributes"
    assert attributes.is_file(), "no .gitattributes: checkouts will differ by platform"
    rules = attributes.read_text(encoding="utf-8")
    for source in BYTE_HASHED:
        pattern = source.name
        assert any(
            pattern in line and "text eol=lf" in line for line in rules.splitlines()
        ), f"{pattern} is byte-hashed but not pinned to LF in .gitattributes"


# --- the published run must be reproducible from a clean clone ----------------------------------

#: Present on a developer machine, absent from git, absent from the deployed bundle. A clean clone
#: has every other file in `backend/data`, so simulating one means omitting exactly these.
UNTRACKED_FEEDS = ("epss_snapshot.csv", "kev_snapshot.json", "agent_cache.json", "narrative_cache.json")


@contextlib.contextmanager
def clean_clone_feeds(tmp_path: Path) -> Iterator[None]:
    """Point the signal layer at a copy of `backend/data` with the untracked files left out."""
    from app import signals

    view = tmp_path / "data"
    shutil.copytree(
        REPO_ROOT / "backend" / "data",
        view,
        ignore=lambda _dir, names: [n for n in names if n in UNTRACKED_FEEDS],
    )
    original = signals.DATA
    signals.DATA = view
    signals._load_epss.cache_clear()
    signals._load_kev.cache_clear()
    try:
        yield
    finally:
        signals.DATA = original
        signals._load_epss.cache_clear()
        signals._load_kev.cache_clear()


def test_run_id_does_not_depend_on_untracked_feed_files(tmp_path: Path) -> None:
    """A clean clone has to reproduce the published run, or nobody but the publisher can check it.

    `backend/data/epss_snapshot.csv` (8 MB) and `kev_snapshot.json` are deliberately untracked and
    deliberately absent from the deployed bundle. The run ID therefore must not commit to their
    file digests, only to the signal values the run actually scored against, which the
    `vulnerabilities` digest already covers. Otherwise a snapshot published on a machine that has
    them verifies nowhere: not in CI, not on the deployed function, not in a fresh clone.
    """
    dataset = str(REPO_ROOT / "sample_data")
    with clean_clone_feeds(tmp_path):
        clean = engine.analyze(dataset).manifest

    assert clean == engine.analyze(dataset).manifest, (
        "the run manifest changes with the presence of an untracked feed file, so the published "
        "snapshot can only ever verify on the machine that published it"
    )


def test_run_id_still_commits_to_the_signal_values_it_scored_against() -> None:
    """Dropping the file digests must not make identity blind to a signal that moved."""
    ds = engine.load(str(REPO_ROOT / "sample_data"))
    before = engine.signals.feed_digests(ds)["vulnerabilities"]

    target = next(c for c in ds.cves if c.epss is not None)
    object.__setattr__(target, "epss", (target.epss or 0.0) + 0.25) if hasattr(
        target, "__dataclass_fields__"
    ) else setattr(target, "epss", (target.epss or 0.0) + 0.25)

    assert engine.signals.feed_digests(ds)["vulnerabilities"] != before, (
        "a changed EPSS value left the digest untouched: run identity no longer tracks its inputs"
    )


def test_published_run_reproduces_from_the_repository() -> None:
    """The anchor itself: what the engine computes here is what the committed snapshot pins."""
    from app import published

    record = published.load_latest()
    assert record is not None, "this repo ships a published snapshot"
    assert engine.analyze(str(REPO_ROOT / "sample_data")).run_id == record.manifest["engine_content_hash"]


# --- the v1 VEX overlay path is reachable but was unexercised ------------------------------------

def test_overlay_status_mapping_is_exercised() -> None:
    """`_overlay_status` is live code that no test reached.

    `backend/data/vex.json` ships empty and the conservative policy filters every untrusted
    statement before the overlay comprehension runs, so this mapping never executed in the suite.
    A typo introduced into it during this change passed 396 tests and was caught by the linter
    instead. Tested directly rather than through `load_vex`, because reaching it that way needs a
    trusted, timestamped, in-scope document, and that path is already covered by the VEX suite.

    The rule is the conservative one: the v1 overlay spoke three of the four OpenVEX statuses, and
    anything else, `fixed` included, reads as affected rather than as a suppression.
    """
    from app.signals import _overlay_status

    assert _overlay_status("not_affected") == "not_affected"
    assert _overlay_status("affected") == "affected"
    assert _overlay_status("under_investigation") == "under_investigation"
    assert _overlay_status("fixed") == "affected", "`fixed` must not read as a suppression"
    assert _overlay_status("nonsense") == "affected", "an unknown status must not suppress"
    assert _overlay_status("") == "affected"


# --- identity must cover every CVE field that reaches an output ----------------------------------

#: Fields of `CVE` that flow into a served `Finding` (engine.py) or a narrative (narrative.py).
#: Each one must move the run ID, or the manifest does not cover the inputs it claims to.
OUTPUT_BEARING_CVE_FIELDS = (
    "cve_id", "library", "affected_versions", "cvss", "severity", "epss", "kev",
    "fixed_version", "ecosystem", "cwe", "patch_available", "description",
)


def _different(current):
    """A value of the same shape that cannot equal `current`, whatever the fixture holds today."""
    if isinstance(current, bool):
        return not current
    if isinstance(current, (int, float)):
        return float(current) + 1.5
    if isinstance(current, list):
        return [*current, "<0.0.0-sentinel"]
    if current in (None, ""):
        return "sentinel"
    return f"{current}-sentinel"


@pytest.mark.parametrize("field", OUTPUT_BEARING_CVE_FIELDS)
def test_run_identity_commits_to_every_output_bearing_cve_field(field: str) -> None:
    """Change a CVE field a reader can see, and the run ID must change with it.

    `ecosystem`, `cwe`, `patch_available` and `description` used to fail this: they reach
    `Finding` (engine.py) and the narrative payload (narrative.py) while sitting outside the hashed
    row, so editing one of them in `vulnerability_db.json` produced a different report under an
    identical run ID. The immutability guard in `snapshot.archive` catches that on republish, which
    is a safety net rather than a fix.

    The replacement is derived from whatever the fixture holds, so this cannot pass by accidentally
    setting a field to the value it already had.
    """
    from app import signals

    ds = engine.load(str(REPO_ROOT / "sample_data"))
    before = signals.feed_digests(ds)["vulnerabilities"]

    target = ds.cves[0]
    replacement = _different(getattr(target, field))
    assert replacement != getattr(target, field), "the test must actually change something"
    ds.cves[0] = target.model_copy(update={field: replacement})

    assert signals.feed_digests(ds)["vulnerabilities"] != before, (
        f"changing CVE.{field} left the run ID untouched, but a reader can see it: the manifest "
        "does not cover every input that can change an output"
    )
