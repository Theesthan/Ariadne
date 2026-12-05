"""Clone the real-repository corpus at its pinned commits, into a cache this repo does not track.

Third-party source is not committed here: it belongs to its authors, under its own licences, and
the reproducible artefact is the commit SHA plus this script. Run it before
`scripts/evaluate_real_reachability.py`.

Safety, because this is the one step of the evaluation that reaches outside:

* Cloned code is **parsed, never executed.** No `setup.py`, no `pip install`, no build step, no
  submodules. A corpus fetcher that ran a dependency's build script would be a worse hole than
  anything the analyser measures.
* Repository hooks are disabled by pointing `core.hooksPath` at an empty directory, so a repository
  cannot run anything merely by being cloned.
* The checked-out commit is verified against the case afterwards rather than trusted. A tree at a
  different commit would make every number in the report meaningless, quietly.

Usage:
    python scripts/fetch_real_corpus.py                  # fetch everything in the corpus
    python scripts/fetch_real_corpus.py --case <id> ...  # fetch named cases only
    python scripts/fetch_real_corpus.py --list           # show what is cached and what is missing
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import real_corpus  # noqa: E402

CORPUS_DIR = REPO_ROOT / "eval" / "real_corpus"
#: Gitignored. Third-party trees live here and are never committed.
DEFAULT_CACHE = REPO_ROOT / "eval" / "real_corpus" / ".cache"

CLONE_TIMEOUT_SECONDS = 300


class FetchError(RuntimeError):
    """The tree on disk is not the tree the case names, so nothing may be scored from it."""


def _run(args: list[str], *, cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Run git with hooks disabled and no shell. Fixed argv, values from the validated corpus."""
    hooks_off = str(DEFAULT_CACHE / "_no_hooks")
    (DEFAULT_CACHE / "_no_hooks").mkdir(parents=True, exist_ok=True)
    full = ["git", "-c", f"core.hooksPath={hooks_off}", "-c", "advice.detachedHead=false", *args]
    # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
    return subprocess.run(  # noqa: S603 - fixed argv, no shell, inputs validated by real_corpus
        full, cwd=cwd, capture_output=True, text=True, check=check, timeout=CLONE_TIMEOUT_SECONDS
    )


def _resolve_target(case: real_corpus.Case) -> str:
    """The commit a case names. Separate function so a test can make it disagree with the tree."""
    return case.commit


def _head(tree: Path) -> str | None:
    try:
        return _run(["rev-parse", "HEAD"], cwd=tree).stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return None


def fetch(case: real_corpus.Case, *, cache: Path | None = None) -> Path:
    """Ensure the case's commit is checked out in the cache, and return its path.

    A cache hit is verified rather than assumed: a tree left on another commit by an interrupted
    run, or moved by hand, is re-fetched instead of scored.
    """
    target = _resolve_target(case)
    root = Path(cache) if cache is not None else DEFAULT_CACHE
    root.mkdir(parents=True, exist_ok=True)
    tree = root / case.slug

    if _head(tree) == target:
        return tree

    if not (tree / ".git").is_dir():
        tree.mkdir(parents=True, exist_ok=True)
        _run(["init", "--quiet"], cwd=tree)
        _run(["remote", "add", "origin", case.repo], cwd=tree, check=False)

    # Fetch exactly the one commit. Depth 1 keeps tens of repositories to a sane size, and asking
    # for the SHA rather than a branch means a force-push cannot change what this case measures.
    fetched = _run(["fetch", "--quiet", "--depth", "1", "origin", target], cwd=tree, check=False)
    if fetched.returncode != 0:
        # Some servers refuse a bare SHA. Fall back to a shallow history deep enough to reach it.
        deeper = _run(["fetch", "--quiet", "--depth", "250", "origin"], cwd=tree, check=False)
        if deeper.returncode != 0:
            raise FetchError(
                f"case {case.case_id}: could not fetch {target[:12]} from {case.repo}: "
                f"{(fetched.stderr or deeper.stderr or '').strip()[-400:]}"
            )

    checked_out = _run(["checkout", "--quiet", "--force", target], cwd=tree, check=False)
    if checked_out.returncode != 0:
        raise FetchError(
            f"case {case.case_id}: {target[:12]} not present after fetch from {case.repo}: "
            f"{checked_out.stderr.strip()[-400:]}"
        )

    actual = _head(tree)
    if actual != target:
        raise FetchError(
            f"case {case.case_id}: expected commit {target}, tree is at {actual}. "
            "Refusing to score a tree that is not the one the case names."
        )
    return tree


def scope(case: real_corpus.Case, tree: Path) -> Path:
    """The directory the analyser is pointed at: the clone, or a subdirectory of it.

    `source_root` is text from the corpus file, so it is resolved and then checked to still be
    inside the clone. The corpus is ours, but a path input that is never checked is a habit, and
    this is the same rule `routes_evidence.py` applies to a caller-supplied path.
    """
    root = tree.resolve()
    if not case.source_root:
        return root
    candidate = Path(case.source_root)
    if candidate.is_absolute() or candidate.drive:
        raise FetchError(f"case {case.case_id}: source_root must be relative to the clone")
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise FetchError(f"case {case.case_id}: source_root {case.source_root!r} escapes the clone")
    if not resolved.is_dir():
        raise FetchError(f"case {case.case_id}: source_root {case.source_root!r} is not a directory")
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch the real reachability corpus")
    parser.add_argument("--corpus", default=str(CORPUS_DIR), help="corpus directory")
    parser.add_argument("--cache", default=str(DEFAULT_CACHE), help="clone cache directory")
    parser.add_argument("--case", action="append", default=[], help="fetch only these case ids")
    parser.add_argument("--list", action="store_true", help="report cache state without fetching")
    args = parser.parse_args(argv)

    cases, _labels = real_corpus.load(args.corpus)
    if args.case:
        wanted = set(args.case)
        cases = [c for c in cases if c.case_id in wanted]
        missing = wanted - {c.case_id for c in cases}
        if missing:
            print(f"FAIL: no such case(s): {sorted(missing)}")
            return 2

    cache = Path(args.cache)
    if args.list:
        for case in cases:
            state = "cached" if _head(cache / case.slug) == case.commit else "missing"
            print(f"  {state:8} {case.case_id:34} {case.slug}")
        return 0

    failures: list[str] = []
    # One clone per distinct repository and commit, even when several cases share it.
    seen: dict[str, Path] = {}
    for case in cases:
        if case.slug in seen:
            print(f"  reused   {case.case_id:34} {case.slug}")
            continue
        try:
            tree = fetch(case, cache=cache)
        except (FetchError, subprocess.SubprocessError, OSError) as exc:
            print(f"  FAILED   {case.case_id:34} {exc}")
            failures.append(case.case_id)
            continue
        seen[case.slug] = tree
        files = sum(1 for _ in tree.rglob("*.py"))
        print(f"  ok       {case.case_id:34} {case.slug}  ({files} .py files)")

    print(f"\n{len(seen)} clone(s) ready, {len(failures)} failed")
    if failures:
        print("Failed cases are recorded as exclusions in the report, never silently dropped.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
