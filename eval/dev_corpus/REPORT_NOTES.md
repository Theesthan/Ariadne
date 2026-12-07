## What this corpus is for

It exists to make the fix for the two failure modes in `reports/reachability_real.md` honest. The
held-out corpus measured them; this one is where the work happens. `eval/SPLIT_PROTOCOL.md` has the
rules, and the one that matters most: **the numbers here are not an accuracy estimate.** Every case
was chosen because it carries a shape the engine is known to miss, so the recall here starts low by
construction and a rise in it proves only that the diagnosed causes were addressed.

## Conventions this corpus had to settle

Four questions came up while reading real code that the held-out protocol did not have to answer.
Each is decided here, in the open, because the alternative is a label whose basis nobody can check.

**A callback the framework invokes counts as reached.** `horilla/horilla-hr` calls `bleach.clean`
inside a Django template filter registered with `@register.filter`; `CloudWise-OpenSource/OMP` calls
`yaml.load` inside a class the Celery tasks in the same module construct. In neither case is there a
Python call edge from application code to the function, because the caller is Django's template
engine or Celery's worker. The code runs in production every time the page renders or the task fires.
Calling that unreachable would be the tool telling a reader the opposite of the truth, so these are
labelled REACHABLE and the note on each says the caller is a framework, not Python. Closing that gap
is the engine's problem to solve; it is not a reason to call live code dead.

**Instantiating a subclass reaches the parent.** `zytedata/clear-html` does
`class BodyCleaner(Cleaner)` and never calls `lxml.html.clean.Cleaner` directly, then instantiates
`BodyCleaner` in two places. lxml's `Cleaner.__init__` and its cleaning code run. Labelled
REACHABLE, with the path recorded as inheritance rather than a call expression. Class hierarchy
analysis is ordinary static analysis, so this is a fair case and a hard one.

**A factory default counts, and it is close to the hardest case here.**
`griptape-ai/griptape` constructs `SandboxedEnvironment` inside a lambda passed to an `attrs`
`Factory`, which attrs invokes when a `J2` is built. It genuinely runs. Resolving it needs a model
of a third-party decorator's construction protocol, which is a long way past a call graph, and the
case is kept at full difficulty rather than dropped so the ceiling is visible.

**A packaging or docs script is still code in the repository, and it is marked.** `setup.py` in
`Juniper/jsnapy` and `scripts/bioconda/sync.py` in `JLSteenwyk/ClipKIT` call `yaml.load`, and they
run at build time rather than in the shipped application. Where a case rests on one of those the
note says so, so nobody reads it as an application call path.

## Process disclosure: four bugs in the survey tool, before any label was written

The reconnaissance script that found these call sites had three defects, all found by reading its
output against the code and all fixed before labelling. They are recorded because they decided which
cases exist, and a corpus is only as trustworthy as the process that chose its contents.

- It matched bare leaf names, so a local function called `clean` or `eval` was reported as
  `bleach.clean` or `PIL.ImageMath.eval` in repositories that declare neither package.
  `zytedata/clear-html` and `gorschal/wanish` both arrived as bleach call sites and are not.
- It did not resolve import aliases, so `from lxml.html.clean import Cleaner as LxmlCleaner`
  followed by `LxmlCleaner(...)` was invisible. That made `cndreisbach/django-html-cleaner` look
  like it never touched lxml, when the call is at `cleaner.py:44` inside `__init__`: the exact shape
  this corpus was built to cover. Matching is now by resolved alias, not by leaf.
- It reported `Juniper/jsnapy` `check.py:478` as a Pillow call site. It is Python's builtin `eval`.
- It reported `JLSteenwyk/ClipKIT` `scripts/bioconda/sync.py:179` as a PyYAML call site. A local
  variable named `yaml` shadows the module with a `ruamel.yaml` `YAML()` object, so
  `yaml.load(body)` is that object's method. ClipKIT is now an exclusion with this reason, and
  it was the only candidate for the console-script shape that this removed.

Had any of those survived into the labels, the corpus would have scored the engine against calls
that do not exist and omitted the one case most worth having.

## Corrections

**The corpus has no clean regression control, and I thought it did.**
`simple-login/app` was included as one, on the reasoning that 100 Flask route decorators plus calls
in plain functions is the shape the engine already handles. The baseline returned UNKNOWN for it, so
I read the call chain: `send_newsletter_to_user` is reached from `app/admin/newsletter.py:53`, a
Flask-Admin action method on a view class, invoked by Flask-Admin's own machinery. The 100 route
decorators are elsewhere in the application and do not reach it. It is a third unrecognised entry
surface with a method receiver on top, not a control. The label REACHABLE stands and is correct;
the shape and the note were wrong and are corrected in `corpus.json`.

**No case was added after the baseline.** Adding a case I expected to pass, having just seen a 5.9%
recall, would have raised the number by selection rather than by engineering. The gap is recorded
instead: `dev-omp-load` is currently the only passing case and so the only regression signal this
corpus carries. Whoever works the fix should add a proper route-decorator control **before** they
start, which is the point at which adding one costs nothing in integrity.

**This corpus's own baseline exposed a reporting bug in both reports.** The first dev run printed
"Precision 100.0% PASS" against a 90% target on TP 1 / FP 0, on a page whose negative-difficulty
table showed the engine had correctly identified none of the 14 negatives. A point estimate of 100%
on a single observation says nothing about a 90% target. Verdicts are now decided by the confidence
interval: PASS only when the whole interval clears the target, FAIL only when it all falls below,
INCONCLUSIVE otherwise. That makes this corpus's precision INCONCLUSIVE, and it also downgraded the
held-out report's precision from PASS to INCONCLUSIVE without any number moving there, which is
recorded in `eval/real_corpus/REPORT_NOTES.md`. Precision cannot be measured here at all until the
engine starts answering on negatives: TN is 0 of 14.

**One silent negative in the dev set.** `dev-lsb-steganography-eval` returned NOT_OBSERVED rather
than abstaining: a single-file tool whose `__main__` guard gives enough entrypoint coverage to clear
`MIN_ENTRYPOINT_COVERAGE`, where the calls are methods on `LSBEncode` and `LSBDecode` and the
receiver is not resolved. That is failure mode 2 reproduced in nine lines of context, which makes it
the cheapest case here to debug against.

## Analyser 1.1.0: what changed, and what it was checked against

Developed against this corpus only. The held-out corpus was not run until the work was finished,
and was then run once. Every rule below has a unit test in `backend/tests/test_entry_surfaces.py`
with a negative partner that must stay negative, because a corpus whose negatives are all "the
symbol is never called" cannot catch an entry surface that is too broad. That is a real gap in
this corpus, and those tests are the only guard against it.

- **Constructing a class runs its `__init__`**, and a class with no `__init__` runs its base's,
  including a library base (`class BodyCleaner(Cleaner)`). This is what fixed
  `dev-lsb-steganography-eval`, the silent negative recorded above.
- **Framework entry surfaces**: a view a Django URLconf (`path`, `re_path`, `url`) or a DRF router
  serves, with a class-based view's public methods; Celery tasks; Django template filters and tags
  registered on a `template.Library()`; Django signal receivers.
- **A library's entry surface is what its top-level package re-exports.** Re-exporting a library
  symbol is never counted as calling it, and sub-package and test-package exports are ignored.
- **Importing a module runs its top level.** Found because the previous rule made the engine
  confident enough to answer on `gorschal/wanish`, and it answered NOT_OBSERVED for a `Cleaner(...)`
  at module scope. A silent negative introduced by a fix, caught on this corpus before it shipped.
- **A call inside a lambda body is never claimed certain**, since nothing tracks whether the lambda
  is called. Required by the previous rule, which made module-level lambdas reachable.
- **`from . import views; views.f()` resolves.** Django's own idiom was unresolvable before.

**The control case recommended above was not added.** It was meant to be added before the work
started, and it was not; adding one now, after seeing the results, is exactly what that note
warned against. Regression coverage for route decorators comes from the fixture suite in
`backend/tests/test_reachability.py`, which still passes unchanged.

**Console scripts are not read.** No case here needs them (`Juniper/jsnapy` is reached through the
`__main__` guard that calls `main()`), so the rule was not built.

**Known remaining misses**, all of them abstentions rather than wrong answers: a dynamic import or
reflection the entrypoints reach (`dynamic_frontier_reachable`, mostly Django projects), and
entry surfaces still unmodelled (a Flask-Admin action, Django model field hooks).

## Analyser 1.2.0: answering the held-out silent negatives

The single held-out run of 1.1.0 found five silent negatives where this corpus had shown none:
REACHABLE-labelled cases the engine answered NOT_OBSERVED. 1.2.0 is the response, and the held-out
corpus was then run a second time, which is disclosed in `eval/real_corpus/REPORT_NOTES.md`. The
held-out cases were not read to design it: the rule was derived from the product's own definition
of NOT_OBSERVED and the fixture that defines it.

- **A vulnerable call the engine lost track of abstains.** Before answering NOT_OBSERVED, the
  engine walks back from every function that calls the vulnerable symbol. If one of those
  functions, or one that leads to it, is mentioned somewhere the engine did not connect (a callback
  handed to a worker pool, a method on an object of unknown type), the answer is UNKNOWN with
  reason `unconnected_sink_caller`. Code nothing mentions at all is still dead, and still
  NOT_OBSERVED: that is what the verdict exists for (`sample_data/repos/unreachable_known_call`).
  The approved wording was broader ("any unconnected call site abstains") and was narrowed
  because the broad version would have made NOT_OBSERVED mean "never called".
- **A local assigned once from a constructor has that class's type**: `md = ArticleMarkdown(a)`
  then `md.convert(t)` resolves when the class defines `convert` itself. A name bound any second
  way (another assignment, a loop target, a walrus) stays untyped.
- **An import inside a function runs the imported module's top level when the function runs.**
- **Reads of an alias count as reads of the name it imports**, so `from .work import worker as
  job; pool.map(job, xs)` is a mention of `worker`.

The last two and the walrus rule were found by the staff review before the second held-out run;
each one was a way for a lost thread to still answer NOT_OBSERVED.

On this corpus 1.2.0 changed no verdict, so the numbers are identical to 1.1.0. Two abstentions
on `cndreisbach/django-html-cleaner` now give `unconnected_sink_caller` rather than
`entrypoint_coverage_insufficient`, and `Juniper/jsnapy`'s coverage rose from 0.03 to 0.06 once
function-scope imports became edges. That is expected, since this corpus has no silent negatives left to answer, and it means
this corpus says nothing about whether 1.2.0 works. Only the held-out run does.
