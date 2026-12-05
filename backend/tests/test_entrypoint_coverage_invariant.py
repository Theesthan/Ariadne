"""`NOT_OBSERVED` may not stand where `UNKNOWN` is correct, and entrypoint coverage decides which.

Found by the real-repository evaluation, not by the fixtures. On
`django/djangosnippets.org` at 5c0723dd the engine detected exactly one entrypoint, a
`__main__` guard, across 92 files, found no path from it to `bleach.clean`, and answered
`NOT_OBSERVED` with reason `no_resolved_path_from_entrypoint`. The call is really there, at
`cab/utils.py:164`.

Why that is a correctness bug and not a recall shortfall. The product's doctrine is that
`NOT_OBSERVED` means "we looked inside a declared scope and found nothing". When the entrypoint set
covers a few per cent of an application, the analysis did not look, so the sentence is false and
the honest answer is to abstain.

Not an unsafe suppression, and this file said otherwise at first: `NOT_OBSERVED` suppresses nothing
here, because `policy.py` only appends `vex_not_observed_is_not_not_affected` and leaves the finding
`affected`. The harm is to a reader, who de-prioritises on a verdict that overstates what was
searched. That is reason enough to fix it and not reason to claim a suppression that cannot happen.

The fix can only move a verdict from `NOT_OBSERVED` to `UNKNOWN`. It therefore cannot raise
precision or recall on the real corpus: abstentions already count as misses there, and a lost true
negative lowers coverage. That is the proof it is a correctness fix and not a way to chase the
number that failed.

PRD v3: B03, gate G2 (safety invariant: zero unsafe automatic suppressions).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.ast_reachability import analyze_reachability  # noqa: E402

ADVISORY = "ARIADNE-SYNTH-0001"
SYMBOL = "ariadne_fixture_lib.unsafe_eval"

OCCURRENCE = {
    "occurrence_id": "occ-1",
    "app_id": "cov",
    "purl": "pkg:pypi/ariadne-fixture-lib@1.0.0",
    "library_name": "ariadne-fixture-lib",
    "version": "1.0.0",
    "dependency_type": "direct",
    "depth": 1,
}
MODULE_MAP = {"ariadne_fixture_lib": "ariadne-fixture-lib"}


def analyse(root: Path):
    report = analyze_reachability(
        str(root), [OCCURRENCE], [{"advisory_id": ADVISORY}], app_id="cov", module_map=MODULE_MAP
    )
    return report.trace_for(ADVISORY, "occ-1")


def _write(root: Path, name: str, body: str) -> None:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(body, encoding="utf-8")


def _wide_app(root: Path, *, calls_sink: bool) -> None:
    """Twenty application functions, only one of them reachable from the single entrypoint."""
    sink_line = "    return unsafe_eval(value)" if calls_sink else "    return value"
    _write(root, "app/handlers.py", "from ariadne_fixture_lib import unsafe_eval\n\n\n"
           f"def render(value):\n{sink_line}\n")
    for n in range(18):
        _write(root, f"app/mod{n}.py", f"def helper{n}(value):\n    return value\n")
    _write(root, "app/entry.py",
           "def trivial():\n    return 1\n\n\nif __name__ == \"__main__\":\n    trivial()\n")


def test_a_thin_entrypoint_set_abstains_instead_of_claiming_a_negative(tmp_path: Path) -> None:
    """One `__main__` guard over twenty functions does not support "we looked and found nothing"."""
    _wide_app(tmp_path, calls_sink=True)

    trace = analyse(tmp_path)

    assert trace is not None
    assert trace.status == "UNKNOWN", (
        f"got {trace.status} with reasons {list(trace.unresolved_reasons)}: a negative claim from a "
        "single __main__ guard across twenty functions is the djangosnippets defect"
    )
    assert any("entrypoint" in reason for reason in trace.unresolved_reasons), (
        f"the abstention must say why: {list(trace.unresolved_reasons)}"
    )


def test_the_abstention_is_about_coverage_not_about_the_symbol(tmp_path: Path) -> None:
    """Same thin entrypoint set, and the symbol genuinely absent: still an abstention.

    The engine cannot tell the two apart from that vantage point, and pretending otherwise is the
    bug. Both must abstain.
    """
    _wide_app(tmp_path, calls_sink=False)

    trace = analyse(tmp_path)

    assert trace is not None
    assert trace.status == "UNKNOWN"


def test_good_entrypoint_coverage_still_supports_a_negative(tmp_path: Path) -> None:
    """The fix must not destroy the ability to say NOT_OBSERVED, or the product loses its point.

    Here the entrypoint reaches the whole application and the symbol is not called anywhere, which
    is exactly the case `NOT_OBSERVED` exists for.
    """
    _write(tmp_path, "app/api.py",
           "from app import work\n\n\n"
           "def handler(value):\n    return work.step(value)\n\n\n"
           "if __name__ == \"__main__\":\n    handler(1)\n")
    _write(tmp_path, "app/work.py", "def step(value):\n    return value + 1\n")

    trace = analyse(tmp_path)

    assert trace is not None
    assert trace.status == "NOT_OBSERVED", (
        f"got {trace.status} with reasons {list(trace.unresolved_reasons)}: an entrypoint that "
        "reaches the whole application does support a negative"
    )


def test_a_reachable_call_is_still_reachable_under_thin_coverage(tmp_path: Path) -> None:
    """Abstaining on negatives must not suppress a positive the engine can actually prove."""
    _write(tmp_path, "app/api.py",
           "from ariadne_fixture_lib import unsafe_eval\n\n\n"
           "def handler(value):\n    return unsafe_eval(value)\n\n\n"
           "if __name__ == \"__main__\":\n    handler(1)\n")
    for n in range(18):
        _write(tmp_path, f"app/mod{n}.py", f"def helper{n}(value):\n    return value\n")

    trace = analyse(tmp_path)

    assert trace is not None
    assert trace.status == "REACHABLE", f"got {trace.status}: a provable path must still be reported"


@pytest.mark.parametrize("family,expected", [("unreachable_known_call", "NOT_OBSERVED")])
def test_the_fixture_families_keep_their_verdicts(family: str, expected: str) -> None:
    """The authored families have real entrypoints, so none of their verdicts may move."""
    import json

    root = REPO_ROOT / "sample_data" / "repos" / family
    spec = json.loads((root / "fixture.json").read_text(encoding="utf-8"))
    report = analyze_reachability(
        str(root / spec.get("source_root", "src")),
        spec.get("sbom_occurrences") or [],
        spec.get("advisories") or [],
        app_id=spec["app_id"],
        module_map=spec.get("module_map") or {},
        declared_entrypoints=tuple(spec.get("entrypoints") or ()),
    )
    case = (spec.get("cases") or [])[0]
    trace = report.trace_for(case["cve_id"], case["occurrence_id"])
    assert trace is not None
    assert trace.status == expected
