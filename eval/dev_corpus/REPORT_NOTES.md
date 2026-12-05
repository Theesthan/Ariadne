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

## Process disclosure: three bugs in the survey tool, before any label was written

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

Had any of those survived into the labels, the corpus would have scored the engine against calls
that do not exist and omitted the one case most worth having.
