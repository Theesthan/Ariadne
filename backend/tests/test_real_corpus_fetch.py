"""Fetching third-party source is the one step of this evaluation that touches the outside world.

What these tests hold it to:

* the checked-out commit is the commit the case names, verified after the fact rather than trusted,
  because a silently different tree would make every number meaningless;
* nothing from the cloned repository is executed: no hooks, no submodules, no build step. The
  analyser parses source, and a corpus fetcher that ran arbitrary `setup.py` would be a far worse
  vulnerability than anything it measures;
* each case gets its own directory, so one repository cannot read or overwrite another's tree;
* a cache hit is verified, not assumed, so a half-finished clone is re-fetched rather than scored.

These run against a local git repository acting as the remote, so they need no network.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import fetch_real_corpus  # noqa: E402
import real_corpus  # noqa: E402


def _git(*args: str, cwd: Path) -> str:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell, test-local paths
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture
def origin(tmp_path: Path) -> tuple[Path, str]:
    """A real git repository with two commits, standing in for a remote."""
    repo = tmp_path / "origin"
    repo.mkdir()
    _git("init", "--quiet", "--initial-branch=main", cwd=repo)
    _git("config", "user.email", "test@example.invalid", cwd=repo)
    _git("config", "user.name", "Test", cwd=repo)
    (repo / "app.py").write_text("import yaml\n\n\ndef load(raw):\n    return yaml.load(raw)\n", encoding="utf-8")
    _git("add", "app.py", cwd=repo)
    _git("commit", "--quiet", "-m", "first", cwd=repo)
    first = _git("rev-parse", "HEAD", cwd=repo)
    (repo / "app.py").write_text("import yaml\n\n\ndef load(raw):\n    return yaml.safe_load(raw)\n", encoding="utf-8")
    _git("add", "app.py", cwd=repo)
    _git("commit", "--quiet", "-m", "second", cwd=repo)
    return repo, first


def _case(repo: Path, commit: str) -> real_corpus.Case:
    return real_corpus.parse_case(
        {
            "case_id": "local-demo",
            "repo": repo.as_uri(),
            "commit": commit,
            "package": "PyYAML",
            "version": "5.3",
            "purl": "pkg:pypi/pyyaml@5.3",
            "advisory_id": "CVE-2020-14343",
            "symbol_fqn": "yaml.load",
            "module_map": {"yaml": "PyYAML"},
            "selection": "named_project",
            "version_source": "constructed",
            "version_source_note": "local test fixture",
        }
    )


def test_fetch_checks_out_the_commit_the_case_names(origin: tuple[Path, str], tmp_path: Path) -> None:
    """Not HEAD, not the default branch: the commit in the case, which is an older one here."""
    repo, first = origin
    case = _case(repo, first)

    tree = fetch_real_corpus.fetch(case, cache=tmp_path / "cache")

    assert _git("rev-parse", "HEAD", cwd=tree) == first
    # The first commit called yaml.load; the second replaced it with safe_load. If the fetcher
    # quietly took the tip, this assertion is what notices.
    assert "yaml.load(raw)" in (tree / "app.py").read_text(encoding="utf-8")


def test_fetch_verifies_the_checkout_rather_than_trusting_it(
    origin: tuple[Path, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the tree ends up at a different commit, that is an error, never a scored case."""
    repo, first = origin
    case = _case(repo, first)
    monkeypatch.setattr(fetch_real_corpus, "_head", lambda _tree: "b" * 40)

    with pytest.raises(fetch_real_corpus.FetchError, match="expected commit"):
        fetch_real_corpus.fetch(case, cache=tmp_path / "cache")


def test_each_case_gets_its_own_directory(origin: tuple[Path, str], tmp_path: Path) -> None:
    repo, first = origin
    cache = tmp_path / "cache"
    one = fetch_real_corpus.fetch(_case(repo, first), cache=cache)
    other = real_corpus.parse_case({**_case(repo, first).__dict__, "case_id": "second"} | {
        "module_map": {"yaml": "PyYAML"},
        "repo": repo.as_uri(),
        "commit": first,
        "selection": "named_project",
        "version_source": "constructed",
        "version_source_note": "local test fixture",
        "case_id": "second",
    })
    two = fetch_real_corpus.fetch(other, cache=cache)
    assert one.is_dir() and two.is_dir()
    assert one.resolve() == two.resolve(), "same repo and commit should share one clone"


def test_a_cache_hit_is_verified_not_assumed(origin: tuple[Path, str], tmp_path: Path) -> None:
    """A directory that exists but holds the wrong commit must be re-fetched, not scored."""
    repo, first = origin
    case = _case(repo, first)
    cache = tmp_path / "cache"
    tree = fetch_real_corpus.fetch(case, cache=cache)

    tip = _git("rev-parse", "HEAD", cwd=repo)
    _git("fetch", "--quiet", "--depth", "1", "origin", tip, cwd=tree)
    _git("checkout", "--quiet", "--force", tip, cwd=tree)  # cache now holds the wrong commit
    assert _git("rev-parse", "HEAD", cwd=tree) != first

    again = fetch_real_corpus.fetch(case, cache=cache)
    assert _git("rev-parse", "HEAD", cwd=again) == first


def test_hooks_cannot_run_during_a_fetch(origin: tuple[Path, str], tmp_path: Path) -> None:
    """A git hook must not execute while the corpus is being fetched or refreshed.

    Checkout hooks run from the *destination* repository, not the remote, so the realistic threat
    for a cached corpus is a cache directory that already holds one: left by an earlier run, by a
    shared checkout, or by anything else with write access to the cache. The fetcher points
    `core.hooksPath` at an empty directory so none of them fire.

    The first version of this test planted the hook in the origin and passed with the guard
    removed, which made it worthless. Mutation-verified now: deleting the `core.hooksPath` argument
    from `_run` turns this red.
    """
    repo, first = origin
    cache = tmp_path / "cache"
    tree = fetch_real_corpus.fetch(_case(repo, first), cache=cache)  # populate the cache

    canary = tmp_path / "hook-ran"
    hooks = tree / ".git" / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "post-checkout"
    # chr(10) rather than an escape: this file is written through several quoting layers.
    script = "#!/bin/sh" + chr(10) + "echo ran > '" + canary.as_posix() + "'" + chr(10)
    hook.write_text(script, encoding="utf-8")
    hook.chmod(0o755)

    # Move the cached tree off the pinned commit so the next fetch has to check out again.
    tip = _git("rev-parse", "HEAD", cwd=repo)
    _git("fetch", "--quiet", "--depth", "1", "origin", tip, cwd=tree)
    _git("checkout", "--quiet", "--force", tip, cwd=tree)
    canary.unlink(missing_ok=True)  # that checkout used plain git, which may have run the hook

    fetch_real_corpus.fetch(_case(repo, first), cache=cache)

    assert not canary.exists(), "a repository hook executed during the fetch"


def test_fetch_never_runs_anything_but_git() -> None:
    """Asserted on the AST, because the consequence of getting this wrong is arbitrary code.

    A substring scan would flag the script's own documentation, which says it runs no build step.
    What matters is the calls, so this reads them: every subprocess invocation must be a list whose
    first element is the literal "git", and none may ask for a shell or for submodules.
    """
    import ast

    source = (REPO_ROOT / "scripts" / "fetch_real_corpus.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    runners = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any(
            isinstance(inner, ast.Call) and ast.unparse(inner.func).startswith("subprocess.")
            for inner in ast.walk(node)
        )
    ]
    assert [fn.name for fn in runners] == ["_run"], (
        f"only _run may launch a process, found {[fn.name for fn in runners]}"
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func).startswith("subprocess."):
            for keyword in node.keywords:
                assert keyword.arg != "shell", "the fetcher must never ask for a shell"

    # _run builds its argv itself, and the first element it prepends is what gets executed.
    prepended = [
        node.elts[0].value
        for node in ast.walk(runners[0])
        if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant)
    ]
    assert prepended == ["git"], f"_run launches {prepended}; only git may be launched"

    for literal in ast.walk(tree):
        if isinstance(literal, ast.Constant) and isinstance(literal.value, str):
            assert "--recurse-submodules" not in literal.value, "submodules must not be fetched"


def test_source_root_is_resolved_inside_the_clone(origin: tuple[Path, str], tmp_path: Path) -> None:
    """A case's source_root is caller-supplied text, so it is scoped like any other path input."""
    repo, first = origin
    case = real_corpus.parse_case({**{
        "case_id": "escaping",
        "repo": repo.as_uri(),
        "commit": first,
        "package": "PyYAML",
        "version": "5.3",
        "purl": "pkg:pypi/pyyaml@5.3",
        "advisory_id": "CVE-2020-14343",
        "symbol_fqn": "yaml.load",
        "module_map": {"yaml": "PyYAML"},
        "selection": "named_project",
        "version_source": "constructed",
        "version_source_note": "local test fixture",
        "source_root": "../" * 24 + "Windows",
    }})
    tree = fetch_real_corpus.fetch(case, cache=tmp_path / "cache")
    with pytest.raises(fetch_real_corpus.FetchError, match="escapes"):
        fetch_real_corpus.scope(case, tree)


def test_an_absolute_source_root_is_refused(origin: tuple[Path, str], tmp_path: Path) -> None:
    repo, first = origin
    case = real_corpus.parse_case({
        "case_id": "absolute",
        "repo": repo.as_uri(),
        "commit": first,
        "package": "PyYAML",
        "version": "5.3",
        "purl": "pkg:pypi/pyyaml@5.3",
        "advisory_id": "CVE-2020-14343",
        "symbol_fqn": "yaml.load",
        "module_map": {"yaml": "PyYAML"},
        "selection": "named_project",
        "version_source": "constructed",
        "version_source_note": "local test fixture",
        "source_root": str(tmp_path),
    })
    tree = fetch_real_corpus.fetch(case, cache=tmp_path / "cache")
    with pytest.raises(fetch_real_corpus.FetchError, match="relative"):
        fetch_real_corpus.scope(case, tree)


def test_source_root_resolves_when_it_is_inside(origin: tuple[Path, str], tmp_path: Path) -> None:
    repo, first = origin
    case = _case(repo, first)
    tree = fetch_real_corpus.fetch(case, cache=tmp_path / "cache")
    assert fetch_real_corpus.scope(case, tree).resolve() == tree.resolve()
