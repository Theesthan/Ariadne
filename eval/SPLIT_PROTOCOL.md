# Two corpora, one split: development and held-out

Written **before any development case existed**, and committed on its own ahead of them, so the
order is checkable in git history. It governs both corpora and does not alter
`eval/real_corpus/PROTOCOL.md`, which is frozen and stays as it was written.

## Why a second corpus exists

`reports/reachability_real.md` published the first real-repository measurement: precision 100% PASS,
recall 23.8% **FAIL** against an 85% target, over 45 cases and 21 repositories. It diagnosed two
causes:

1. **The entry surface is not recognised.** `backend/app/languages/python.py` emits entrypoint hints
   only for framework route decorators and `__main__` guards. A Django URLconf, a Celery task, a
   console script, a multiprocessing worker and a library package's public API are all invisible, so
   there is no root to search from.
2. **The receiver is unresolved.** A call inside a method reached through `self`, or inside a class
   `__init__` reached by instantiating the class, is never promoted to a resolved edge, and the
   engine then returned `NOT_OBSERVED` rather than abstaining.

Neither was fixed, on purpose. Fixing them against the corpus that measured them would be tuning on
the test set, which is the error this repository refuses elsewhere (see `reports/limitations.md`
on G7 and G8). This document creates the development set that makes the fix honest.

## The split

| | `eval/real_corpus/` | `eval/dev_corpus/` |
|---|---|---|
| Role | **Held out.** The measurement. | **Development.** The workbench. |
| Sampling | Route-sampled: search positives, dependent negatives, named projects | **Deliberately enriched** for the two failure modes above |
| May be read while fixing the engine | **No** | Yes, freely |
| May be run while fixing the engine | **No** | Yes, as often as wanted |
| Report | `reports/reachability_real.md` | `reports/reachability_dev.md` |

### The rules this split lives or dies by

1. **Repository-level disjointness is mandatory and enforced in code**, not merely promised here.
   No repository may appear in both corpora. `scripts/real_corpus.py` refuses an overlap and
   `backend/tests/` fails on one. Advisory and symbol overlap is expected and fine: the sink catalog
   is shared, and there are only so many advisories with a citable symbol.

2. **The held-out set is run once after the fix**, and whatever it then says is published, including
   a recall that is still below target, or one that got worse. If it is run more than once against
   successive attempts at the same fix, it stops being held out and the honest thing is to say so in
   the report rather than to quietly keep the best number.

3. **The development corpus is biased, and the bias is the point.** It over-samples the patterns the
   engine is known to miss, so its numbers are *not* an estimate of real-world accuracy and must
   never be quoted as one. A fix that scores well here has shown it addresses the diagnosed causes;
   it has shown nothing about the population. Only the held-out run speaks to that.

4. **Labels are frozen before the first run of either corpus**, with `path:line` evidence, by the
   method in `PROTOCOL.md` section 2. A label changed after a run is published as a correction with
   its old value and the reason.

5. **A dev case is a case by the same definition**, with the same required fields and the same
   loader. There is no second schema and no second notion of validity.

## What the development corpus must cover

Enriched means chosen to contain, not chosen to flatter. Each of these must be present with real
repositories, and a case is only included where reading the code settles the label:

- A Django project whose views are wired by a URLconf rather than by decorators.
- A Celery or similar task-queue project whose tasks are the entry surface.
- A project whose entry surface is a console script declared in `setup.py`, `setup.cfg` or
  `pyproject.toml`.
- A library package with no application entry surface at all, where the public API is the boundary.
- A call reached through `self` from another method.
- A call inside a class `__init__`, reached by instantiating the class.
- **Negatives for each shape**, because a change that recognises more entry surfaces widens what the
  engine is willing to assert, and the only guard against that becoming false positives is negatives
  that share the shape of the positives.

## Publication

`reports/reachability_dev.md` carries the same tables as the held-out report and states, at the top,
that its numbers are not an accuracy estimate. Corpus-specific narrative lives in each corpus's own
`REPORT_NOTES.md` and is appended verbatim, so one corpus's history can never be printed as if it
described the other.
