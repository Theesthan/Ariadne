# Data card: A07 retrieval corpus and A08 label data

## A07 retrieval corpus and questions

* Corpus: Python source of this repository at pinned revision `68fdcff` (`backend/app/*.py`, `backend/mcp_server.py`,
  four scripts) plus one small synthetic hostile fixture (`fixtures/hostile_notes.py`, app `fixture-hostile`) that
  carries prompt-injection text. Read via `git show` so later edits cannot silently change the evaluation.
* Scopes (authorized apps): `ariadne-backend`, `ariadne-scripts`, `fixture-hostile`.
* Chunking: one chunk per function or method (`Class.method`), one per class header, one `<module>` remainder;
  functions over 180 tokens are split into line-bounded parts. Each chunk records app, path, qualified name,
  line range, source revision, token count. Evidence ID = `EV-` + first 12 hex of sha1(app|path|qualname|part),
  stable across line shifts and revisions.
* Questions: `reports/retrieval_questions.json`, 59 items. Gold is a list of `path::qualname` symbols resolved to
  evidence IDs at run time. Types: lookup 15, describe 21, multi_hop 7, unanswerable 8, unanswerable_hard 2,
  injection 6. Labeled by an AI agent that read the code; not independently reviewed by a human; the author knew
  the code, so lexical overlap in the `lookup` type is optimistic. Dev/test split by sha1 of the question id
  (20/39). No near-duplicate question was deliberately held across the split.
* Limits: one repository, one language, small n. Results do not transfer to other codebases without relabeling.

## A08 label data

* `sample_data/dependency_labels.csv`: 500 rows (225 clean, 90 vulnerable, 50 transitive_vuln, 75 unmaintained,
  60 license_conflict). It is a **synthetic fixture** whose labels are the reference verdicts of the deterministic
  engine (see `docs/DATA_NOTES.md`). Offline training and evaluation only; it is never read on a live scoring path.
* Derived experimental label `backbone_known_vulnerable`: 140 positives of 500 (prevalence 0.28), 10 groups
  (applications), 0 unknown labels. Not independent of the signals it would be asked to predict.
* Signals (EPSS, KEV) come from the fixture's `vulnerability_db.json`, as they stood in the fixture; they are
  present only where a CVE matched, which is why they leak this label.
* Real SBOMs under `test_data/` carry no labels and are not used for training.
* Manifest: `reports/exploitability_report.json` (`manifest`: seed 7, dataset sha256, partition sizes and
  positives, features per model, purge count, library versions, model version).
* Verdict: no trained-model claim (see MODEL_CARD.md). The harness enforces this: a supported verdict needs an
  independent label source, at least 300 labeled, at least 50 positives, at least 10 repositories.
