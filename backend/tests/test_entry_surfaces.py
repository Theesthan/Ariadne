"""The two failure modes the real-repository evaluation diagnosed, pinned as small source trees.

`reports/reachability_real.md` and `reports/reachability_dev.md` found that recall fails for two
reasons: entry surfaces the detector does not recognise, and calls whose receiver is a class the
resolver never follows into. Each test here reproduces one shape from a real repository in the
development corpus, in a few lines, so the fix is pinned without reading the corpus at test time.

Every positive test has a negative partner. Making more code reachable is only a fix if it does not
also make dead code look live, so each new rule is held to "reaches what runs, and nothing else".
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.ast_graph import build_source_graph  # noqa: E402
from app.ast_reachability import analyze_reachability  # noqa: E402

ADVISORY = "ARIADNE-SYNTH-0001"
SINK = "ariadne_fixture_lib.unsafe_eval"
OCCURRENCE = {
    "occurrence_id": "occ-1",
    "app_id": "surf",
    "purl": "pkg:pypi/ariadne-fixture-lib@1.0.0",
    "library_name": "ariadne-fixture-lib",
    "version": "1.0.0",
    "dependency_type": "direct",
    "depth": 1,
}
MODULE_MAP = {"ariadne_fixture_lib": "ariadne-fixture-lib"}


def write(root: Path, files: dict[str, str]) -> Path:
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body, encoding="utf-8")
    return root


def verdict(root: Path):
    report = analyze_reachability(
        str(root), [OCCURRENCE], [{"advisory_id": ADVISORY}], app_id="surf", module_map=MODULE_MAP
    )
    return report.trace_for(ADVISORY, "occ-1")


def path_labels(trace) -> list[str]:
    return [node.label for node in trace.paths[0].nodes]


# --------------------------------------------------------------------------
# constructing a class runs its __init__
# --------------------------------------------------------------------------

def test_constructing_a_class_reaches_what_its_init_calls(tmp_path: Path) -> None:
    """Aqcurate/lsb-steganography: `main()` builds `LSBEncode(...)`, whose `__init__` calls a
    method that calls the sink. The engine stopped at the class and answered NOT_OBSERVED."""
    write(tmp_path, {"steg.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Encoder:\n"
        "    def __init__(self, data):\n"
        "        self.data = data\n"
        "        self._encode()\n\n"
        "    def _encode(self):\n"
        "        return unsafe_eval(self.data)\n\n"
        "def main():\n"
        "    Encoder('x')\n\n"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert path_labels(trace) == [
        "__main__", "main", "Encoder", "Encoder.__init__", "Encoder._encode", SINK,
    ]


def test_constructing_a_subclass_without_init_reaches_the_inherited_init(tmp_path: Path) -> None:
    """A subclass with no `__init__` of its own runs its base's on construction."""
    write(tmp_path, {"steg.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Base:\n"
        "    def __init__(self, data):\n"
        "        unsafe_eval(data)\n\n"
        "class Child(Base):\n"
        "    pass\n\n"
        "if __name__ == '__main__':\n"
        "    Child('x')\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert path_labels(trace) == ["__main__", "Child", "Base", "Base.__init__", SINK]


def test_subclassing_an_external_class_and_constructing_it_reaches_the_external_class(
    tmp_path: Path,
) -> None:
    """zytedata/clear-html: `class BodyCleaner(Cleaner)` is built, and lxml's `Cleaner.__init__`
    runs, although no expression ever calls `Cleaner` directly."""
    write(tmp_path, {"clean.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Cleaner(unsafe_eval):\n"
        "    pass\n\n"
        "if __name__ == '__main__':\n"
        "    Cleaner()\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert path_labels(trace) == ["__main__", "Cleaner", SINK]


def test_constructing_a_class_does_not_make_its_other_methods_reachable(tmp_path: Path) -> None:
    """Negative partner. Construction runs `__init__`, not every method on the class."""
    write(tmp_path, {"steg.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Encoder:\n"
        "    def __init__(self, data):\n"
        "        self.data = data\n\n"
        "    def dangerous(self):\n"
        "        return unsafe_eval(self.data)\n\n"
        "if __name__ == '__main__':\n"
        "    Encoder('x')\n"
    )})

    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_a_subclass_with_its_own_init_does_not_claim_the_base_init(tmp_path: Path) -> None:
    """Negative partner. Its own `__init__` replaces the base's; without a resolvable `super()`
    call there is no evidence the base's runs, so none is claimed."""
    write(tmp_path, {"steg.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Base:\n"
        "    def __init__(self, data):\n"
        "        unsafe_eval(data)\n\n"
        "class Child(Base):\n"
        "    def __init__(self, data):\n"
        "        self.data = data\n\n"
        "if __name__ == '__main__':\n"
        "    Child('x')\n"
    )})

    assert verdict(tmp_path).status != "REACHABLE"


def test_construction_edges_are_labelled_as_construction(tmp_path: Path) -> None:
    """A reader of the evidence must be able to tell a construction from a call expression."""
    write(tmp_path, {"m.py": (
        "class Encoder:\n"
        "    def __init__(self):\n"
        "        pass\n"
    )})

    graph = build_source_graph(tmp_path)

    rules = {
        (e.caller_symbol_id, e.callee_symbol_id): e.resolver_rule for e in graph.call_edges
    }
    assert rules.get(("m:Encoder", "m:Encoder.__init__")) == "class_construction"


# --------------------------------------------------------------------------
# entry surfaces a framework invokes: Django URLconf, DRF routers, registrations
# --------------------------------------------------------------------------

def entry_kinds(root: Path) -> dict[str, str]:
    return {e.symbol_id: e.kind for e in build_source_graph(root).entrypoints}


DJANGO_VIEWS = (
    "from ariadne_fixture_lib import unsafe_eval\n\n"
    "def routed(request):\n"
    "    return unsafe_eval(request)\n\n"
    "def orphan(request):\n"
    "    return unsafe_eval(request)\n\n"
    "class ArticleView:\n"
    "    def get(self, request):\n"
    "        return self._render(request)\n\n"
    "    def _render(self, request):\n"
    "        return unsafe_eval(request)\n"
)


def test_a_view_routed_by_a_django_urlconf_is_an_entrypoint(tmp_path: Path) -> None:
    """internetstandards/Internet.nl, City-of-Helsinki/linkedevents: hundreds of `path()` calls,
    zero route decorators, so the engine saw no entry surface at all."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/views.py": DJANGO_VIEWS,
        "app/urls.py": (
            "from django.urls import path, re_path\n"
            "from . import views\n\n"
            "urlpatterns = [path('a/', views.routed)]\n"
        ),
    })

    assert entry_kinds(tmp_path).get("app.views:routed") == "django_urlconf"
    trace = verdict(tmp_path)
    assert trace.status == "REACHABLE"
    assert trace.paths[0].entrypoint == "app.views:routed"


def test_a_class_based_view_dispatches_to_its_public_methods(tmp_path: Path) -> None:
    """`View.as_view()` hands a request to the method named after the HTTP verb, by name, so no
    call expression ever names `get`. Its private helpers are reached through `self` as usual."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/views.py": DJANGO_VIEWS,
        "app/urls.py": (
            "from django.urls import re_path\n"
            "from .views import ArticleView\n\n"
            "urlpatterns = [re_path(r'^a/$', ArticleView.as_view(), name='a')]\n"
        ),
    })

    kinds = entry_kinds(tmp_path)
    assert kinds.get("app.views:ArticleView.get") == "django_urlconf"
    assert "app.views:ArticleView._render" not in kinds
    trace = verdict(tmp_path)
    assert trace.status == "REACHABLE"
    assert [n.label for n in trace.paths[0].nodes][:2] == ["ArticleView.get", "ArticleView._render"]


def test_a_viewset_registered_on_a_drf_router_is_an_entrypoint(tmp_path: Path) -> None:
    """fofapro/vulfocus: Django REST framework routes through `router.register`, not `path()`."""
    write(tmp_path, {
        "api/__init__.py": "",
        "api/views.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "class LayoutViewSet:\n"
            "    def create(self, request):\n"
            "        return unsafe_eval(request)\n"
        ),
        "api/urls.py": (
            "from rest_framework.routers import DefaultRouter\n"
            "from .views import LayoutViewSet\n\n"
            "router = DefaultRouter()\n"
            "router.register(r'layout', LayoutViewSet, basename='layout')\n"
        ),
    })

    assert entry_kinds(tmp_path).get("api.views:LayoutViewSet.create") == "django_urlconf"
    assert verdict(tmp_path).status == "REACHABLE"


def test_a_view_no_urlconf_routes_is_not_an_entrypoint(tmp_path: Path) -> None:
    """Negative partner. Being in views.py is not being routed."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/views.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "def routed(request):\n"
            "    return request\n\n"
            "def orphan(request):\n"
            "    return unsafe_eval(request)\n"
        ),
        "app/urls.py": (
            "from django.urls import path\n"
            "from . import views\n\n"
            "urlpatterns = [path('a/', views.routed)]\n"
        ),
    })

    assert "app.views:orphan" not in entry_kinds(tmp_path)
    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_a_local_function_named_path_is_not_a_django_urlconf(tmp_path: Path) -> None:
    """Negative partner. The rule is about Django's `path`, not about the word."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/views.py": DJANGO_VIEWS,
        "app/urls.py": (
            "from . import views\n\n"
            "def path(route, view):\n"
            "    return (route, view)\n\n"
            "urlpatterns = [path('a/', views.routed)]\n"
        ),
    })

    assert "django_urlconf" not in entry_kinds(tmp_path).values()


def test_framework_registration_decorators_are_entrypoints(tmp_path: Path) -> None:
    """horilla/horilla-hr (template filter), CloudWise-OpenSource/OMP and Internet.nl (Celery):
    the decorator is the registration, and the framework is the caller."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/templatetags.py": (
            "from django import template\n\n"
            "register = template.Library()\n\n"
            "@register.filter\n"
            "def as_html(value):\n"
            "    return value\n\n"
            "@register.simple_tag(takes_context=True)\n"
            "def banner(context):\n"
            "    return context\n"
        ),
        "app/tasks.py": (
            "from celery import Celery, shared_task\n\n"
            "app = Celery('proj')\n\n"
            "@shared_task\n"
            "def nightly():\n"
            "    return 1\n\n"
            "@app.task(bind=True)\n"
            "def refresh(self):\n"
            "    return 2\n"
        ),
        "app/signals.py": (
            "from django.dispatch import receiver\n\n"
            "@receiver('post_save')\n"
            "def on_save(sender, **kwargs):\n"
            "    return sender\n"
        ),
    })

    kinds = entry_kinds(tmp_path)
    assert kinds.get("app.templatetags:as_html") == "django_template_tag"
    assert kinds.get("app.templatetags:banner") == "django_template_tag"
    assert kinds.get("app.tasks:nightly") == "celery_task"
    assert kinds.get("app.tasks:refresh") == "celery_task"
    assert kinds.get("app.signals:on_save") == "django_signal"


def test_lookalike_decorators_register_nothing(tmp_path: Path) -> None:
    """Negative partner. `.filter` on something that is not a template Library, and a local
    function called `receiver`, are ordinary decorators."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/misc.py": (
            "import functools\n\n"
            "class Registry:\n"
            "    def filter(self, fn):\n"
            "        return fn\n\n"
            "registry = Registry()\n\n"
            "def receiver(signal):\n"
            "    return lambda fn: fn\n\n"
            "@registry.filter\n"
            "def a(v):\n"
            "    return v\n\n"
            "@receiver('x')\n"
            "def b(v):\n"
            "    return v\n\n"
            "@functools.lru_cache\n"
            "def c(v):\n"
            "    return v\n"
        ),
    })

    assert entry_kinds(tmp_path) == {}


def test_a_call_through_an_imported_submodule_resolves(tmp_path: Path) -> None:
    """`from . import views` then `views.render()` is Django's own idiom. The resolver looked for
    `render` as an attribute of the package and gave up, though the submodule defines it."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/helpers.py": "def render(value):\n    return value\n",
        "app/main.py": (
            "from . import helpers\n"
            "import app.helpers\n\n"
            "def first(v):\n"
            "    return helpers.render(v)\n\n"
            "def second(v):\n"
            "    return app.helpers.render(v)\n"
        ),
    })

    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in build_source_graph(tmp_path).call_edges}
    assert ("app.main:first", "app.helpers:render") in edges
    assert ("app.main:second", "app.helpers:render") in edges


# --------------------------------------------------------------------------
# a library's entry surface is what its top-level package exports
# --------------------------------------------------------------------------

def test_names_a_top_level_package_re_exports_are_entrypoints(tmp_path: Path) -> None:
    """pwwang/liquidpy, homm/pillow-lut-tools: a library has no `main` and no routes. Its entry
    surface is the API its author declared by re-exporting names from the package `__init__`."""
    write(tmp_path, {
        "lut/__init__.py": "from .loaders import load_cube\nfrom .engine import Engine\n",
        "lut/loaders.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "def load_cube(path):\n"
            "    return unsafe_eval(path)\n"
        ),
        "lut/engine.py": (
            "class Engine:\n"
            "    def __init__(self):\n"
            "        self.ready = True\n\n"
            "    def render(self, text):\n"
            "        return text\n\n"
            "    def _cache(self):\n"
            "        return None\n"
        ),
    })

    kinds = entry_kinds(tmp_path)
    assert kinds.get("lut.loaders:load_cube") == "package_export"
    assert kinds.get("lut.engine:Engine") == "package_export"
    assert kinds.get("lut.engine:Engine.render") == "package_export"
    assert "lut.engine:Engine._cache" not in kinds
    trace = verdict(tmp_path)
    assert trace.status == "REACHABLE"
    assert trace.paths[0].entrypoint == "lut.loaders:load_cube"


def test_a_module_the_package_does_not_export_is_not_an_entrypoint(tmp_path: Path) -> None:
    """Negative partner. Living inside the package is not being exported by it."""
    write(tmp_path, {
        "lut/__init__.py": "from .api import public\n",
        "lut/api.py": "def public():\n    return 1\n",
        "lut/internal.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "def hidden():\n"
            "    return unsafe_eval(1)\n"
        ),
    })

    assert "lut.internal:hidden" not in entry_kinds(tmp_path)
    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_re_exporting_a_library_symbol_is_not_calling_it(tmp_path: Path) -> None:
    """Negative partner. `from yaml import load` in an `__init__` hands the name on; nothing in
    this repository calls it, so it must not be reported reachable."""
    write(tmp_path, {
        "lut/__init__.py": (
            "from ariadne_fixture_lib import unsafe_eval\n"
            "from .core import run\n"
        ),
        "lut/core.py": "def run():\n    return 1\n",
    })

    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_subpackage_and_test_package_exports_are_not_entry_surfaces(tmp_path: Path) -> None:
    """Negative partner. Only the distribution's top-level package declares its API, and a test
    package's helpers are not something a user of the library calls."""
    write(tmp_path, {
        "lut/__init__.py": "",
        "lut/sub/__init__.py": "from .x import inner\n",
        "lut/sub/x.py": "def inner():\n    return 1\n",
        "tests/__init__.py": "from .helpers import fixture\n",
        "tests/helpers.py": "def fixture():\n    return 1\n",
    })

    assert "package_export" not in entry_kinds(tmp_path).values()


# --------------------------------------------------------------------------
# importing a module runs its top level
# --------------------------------------------------------------------------

def test_top_level_code_runs_when_the_module_holding_an_entrypoint_is_imported(
    tmp_path: Path,
) -> None:
    """gorschal/wanish: `html_cleaner = Cleaner(...)` sits at module scope in cleaner.py, which the
    package exports from. Once exports gave the engine enough coverage to answer, it answered
    NOT_OBSERVED, because nothing modelled that a module's top level runs on import."""
    write(tmp_path, {
        "pkg/__init__.py": "from .cleaner import clean\n",
        "pkg/cleaner.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "html_cleaner = unsafe_eval('rules')\n\n"
            "def clean(text):\n"
            "    return text\n"
        ),
    })

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert [n.node_id for n in trace.paths[0].nodes] == ["pkg.cleaner:<module>", SINK]


def test_a_module_level_import_runs_the_imported_modules_top_level(tmp_path: Path) -> None:
    write(tmp_path, {
        "app/__init__.py": "",
        "app/config.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "SETTINGS = unsafe_eval('settings.yaml')\n"
        ),
        "app/cli.py": (
            "from . import config\n\n"
            "def run():\n"
            "    return 1\n\n"
            "if __name__ == '__main__':\n"
            "    run()\n"
        ),
    })

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert [n.node_id for n in trace.paths[0].nodes] == [
        "app.cli:<module>", "app.config:<module>", SINK,
    ]
    edges = {(e.caller_symbol_id, e.callee_symbol_id): e.resolver_rule
             for e in build_source_graph(tmp_path).call_edges}
    assert edges[("app.cli:<module>", "app.config:<module>")] == "module_import"


def test_top_level_code_in_a_module_nothing_imports_does_not_run(tmp_path: Path) -> None:
    """Negative partner. A one-off script nobody imports is not executed by the application."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/cli.py": (
            "def run():\n"
            "    return 1\n\n"
            "if __name__ == '__main__':\n"
            "    run()\n"
        ),
        "scripts/oneoff.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "unsafe_eval('migrate')\n"
        ),
    })

    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_a_call_inside_a_lambda_is_never_claimed_certain(tmp_path: Path) -> None:
    """A lambda's body runs when the lambda is called, which the engine does not track. Once
    module top levels became reachable, `HANDLER = lambda v: load(v)` at module scope would read
    as a certain call at import time. It may run; it is not shown to run."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/config.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "HANDLER = lambda value: unsafe_eval(value)\n"
        ),
        "app/cli.py": (
            "from . import config\n\n"
            "if __name__ == '__main__':\n"
            "    print(1)\n"
        ),
    })

    trace = verdict(tmp_path)

    assert trace.status == "POTENTIALLY_REACHABLE"
    assert trace.paths[0].edges[-1].certainty == "ambiguous"


# --------------------------------------------------------------------------
# found by the staff review, before the held-out run
# --------------------------------------------------------------------------

def test_a_type_checking_import_does_not_run_the_imported_module(tmp_path: Path) -> None:
    """`if TYPE_CHECKING:` is False at run time, so the import inside it never executes."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/heavy.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "TABLE = unsafe_eval('x')\n"
        ),
        "app/cli.py": (
            "from typing import TYPE_CHECKING\n\n"
            "if TYPE_CHECKING:\n"
            "    from . import heavy\n\n"
            "if __name__ == '__main__':\n"
            "    print(1)\n"
        ),
    })

    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in build_source_graph(tmp_path).call_edges}
    assert ("app.cli:<module>", "app.heavy:<module>") not in edges
    assert verdict(tmp_path).status != "REACHABLE"


def test_a_declared_entrypoint_also_runs_its_modules_top_level(tmp_path: Path) -> None:
    write(tmp_path, {
        "job.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "RULES = unsafe_eval('x')\n\n"
            "def run():\n"
            "    return 1\n"
        ),
    })

    report = analyze_reachability(
        str(tmp_path), [OCCURRENCE], [{"advisory_id": ADVISORY}], app_id="surf",
        module_map=MODULE_MAP, declared_entrypoints=("job:run",),
    )

    assert report.trace_for(ADVISORY, "occ-1").status == "REACHABLE"


def test_a_literal_all_narrows_what_a_package_exports(tmp_path: Path) -> None:
    write(tmp_path, {
        "lib/__init__.py": "from .a import public, helper\n__all__ = ['public']\n",
        "lib/a.py": "def public():\n    return 1\n\ndef helper():\n    return 2\n",
    })

    kinds = entry_kinds(tmp_path)
    assert kinds.get("lib.a:public") == "package_export"
    assert "lib.a:helper" not in kinds


def test_a_task_decorator_from_a_non_celery_module_is_not_a_celery_task(tmp_path: Path) -> None:
    """`import invoke; @invoke.task` is a module function. Only an object (an app imported from
    elsewhere) can be an unverifiable Celery app."""
    write(tmp_path, {
        "tasks.py": (
            "import invoke\n"
            "from proj.celery import app\n\n"
            "@invoke.task\n"
            "def build(c):\n"
            "    return c\n\n"
            "@app.task\n"
            "def nightly():\n"
            "    return 1\n"
        ),
    })

    kinds = entry_kinds(tmp_path)
    assert "tasks:build" not in kinds
    assert kinds.get("tasks:nightly") == "celery_task_unverified"


# --------------------------------------------------------------------------
# a vulnerable call the engine lost track of is not dead code
# --------------------------------------------------------------------------

def test_a_sink_in_a_callback_handed_to_a_worker_pool_abstains(tmp_path: Path) -> None:
    """`pool.map(worker, items)` never calls `worker` as an expression, so no edge reaches it. The
    function is mentioned, though, so the engine cannot claim it found nothing."""
    write(tmp_path, {"job.py": (
        "from multiprocessing import Pool\n"
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "def worker(item):\n"
        "    return unsafe_eval(item)\n\n"
        "def main():\n"
        "    with Pool() as pool:\n"
        "        pool.map(worker, [1])\n\n"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "UNKNOWN"
    assert "unconnected_sink_caller:job:worker" in trace.unresolved_reasons


def test_a_sink_in_a_method_called_on_an_unknown_receiver_abstains(tmp_path: Path) -> None:
    write(tmp_path, {"app.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "class Renderer:\n"
        "    def render(self, text):\n"
        "        return unsafe_eval(text)\n\n"
        "def handle(renderer, text):\n"
        "    return renderer.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    handle(None, 'x')\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "UNKNOWN"
    assert "unconnected_sink_caller:app:Renderer.render" in trace.unresolved_reasons


def test_the_lost_link_may_be_several_calls_above_the_sink(tmp_path: Path) -> None:
    """`_apply` is reached only from `on_change`, by a resolved call. `on_change` is handed to
    `register`, which the engine cannot follow. The thread is lost one level up."""
    write(tmp_path, {"hooks.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "def _apply(value):\n"
        "    return unsafe_eval(value)\n\n"
        "def on_change(value):\n"
        "    return _apply(value)\n\n"
        "def register(fn):\n"
        "    return fn\n\n"
        "if __name__ == '__main__':\n"
        "    register(on_change)\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "UNKNOWN"
    assert "unconnected_sink_caller:hooks:on_change" in trace.unresolved_reasons


def test_a_sink_in_code_nothing_mentions_is_still_not_observed(tmp_path: Path) -> None:
    """Negative partner, and the reason NOT_OBSERVED exists: a vulnerable call in dead code. Every
    mention of `_legacy` and `_older` is a call the engine resolved, all from dead code, so
    nothing can reach them. Recursion included."""
    write(tmp_path, {"app.py": (
        "from ariadne_fixture_lib import unsafe_eval\n\n"
        "def _legacy(raw, depth=0):\n"
        "    if depth:\n"
        "        return _legacy(raw, depth - 1)\n"
        "    return unsafe_eval(raw)\n\n"
        "def _older(raw):\n"
        "    return _legacy(raw)\n\n"
        "def ping():\n"
        "    return 1\n\n"
        "if __name__ == '__main__':\n"
        "    ping()\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "NOT_OBSERVED"
    assert "no_resolved_path_from_entrypoint" in trace.unresolved_reasons


# --------------------------------------------------------------------------
# a local name assigned once from a constructor has that class's type
# --------------------------------------------------------------------------

RENDERER = (
    "from ariadne_fixture_lib import unsafe_eval\n\n"
    "class Renderer:\n"
    "    def render(self, text):\n"
    "        return unsafe_eval(text)\n\n"
    "class Plain:\n"
    "    def render(self, text):\n"
    "        return text\n\n"
)


def test_a_method_on_a_freshly_constructed_local_resolves(tmp_path: Path) -> None:
    """django-wiki/django-wiki: `md = ArticleMarkdown(article)` then `md.convert(text)`, and the
    vulnerable call is in `convert`. The receiver's class is on the line above."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text):\n"
        "    md = Renderer()\n"
        "    return md.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x')\n"
    )})

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert path_labels(trace) == ["__main__", "article_markdown", "Renderer.render", SINK]
    assert trace.paths[0].edges[1].resolver_rule == "local_constructor_type"


def test_a_name_assigned_twice_has_no_single_type(tmp_path: Path) -> None:
    """Negative partner. After `md = Plain()` and a conditional `md = Renderer()` the call could
    be either, so a certain path through `Renderer.render` would overstate it. Ordered so that a
    resolver keeping the last assignment would make exactly that claim."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text, plain):\n"
        "    md = Plain()\n"
        "    if not plain:\n"
        "        md = Renderer()\n"
        "    return md.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x', True)\n"
    )})

    assert verdict(tmp_path).status != "REACHABLE"


def test_a_conditional_constructor_has_no_single_type(tmp_path: Path) -> None:
    """Negative partner. `Renderer() if x else Plain()` is not a call to one class."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text, plain):\n"
        "    md = Plain() if plain else Renderer()\n"
        "    return md.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x', True)\n"
    )})

    assert verdict(tmp_path).status != "REACHABLE"


def test_a_name_also_bound_another_way_has_no_single_type(tmp_path: Path) -> None:
    """Negative partner. A loop target with the same name rebinds it."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text, items):\n"
        "    md = Renderer()\n"
        "    for md in items:\n"
        "        pass\n"
        "    return md.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x', [])\n"
    )})

    assert verdict(tmp_path).status != "REACHABLE"


def test_a_method_the_class_does_not_define_stays_unresolved(tmp_path: Path) -> None:
    """Negative partner. Only a method defined on the constructed class itself is claimed; an
    inherited or dynamic one is not guessed at."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text):\n"
        "    md = Plain()\n"
        "    return md.missing(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x')\n"
    )})

    edges = {(e.caller_symbol_id, e.callee_symbol_id) for e in build_source_graph(tmp_path).call_edges}
    assert not any(callee.endswith("missing") for _, callee in edges)


# --------------------------------------------------------------------------
# found by the second staff review, before the second held-out run
# --------------------------------------------------------------------------

def test_a_callback_imported_under_an_alias_still_counts_as_mentioned(tmp_path: Path) -> None:
    """`from .work import worker as job; pool.map(job, xs)` reads `job`, never `worker`."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/work.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "def worker(item):\n"
            "    return unsafe_eval(item)\n"
        ),
        "app/main.py": (
            "from multiprocessing import Pool\n"
            "from .work import worker as job\n\n"
            "def main():\n"
            "    Pool().map(job, [1])\n\n"
            "if __name__ == '__main__':\n"
            "    main()\n"
        ),
    })

    trace = verdict(tmp_path)

    assert trace.status == "UNKNOWN"
    assert "unconnected_sink_caller:app.work:worker" in trace.unresolved_reasons


def test_an_aliased_call_that_resolves_is_not_a_lost_thread(tmp_path: Path) -> None:
    """Negative partner. Crediting an alias's reads to the original name must not leave a resolved
    aliased call looking unaccounted for: dead code reached only that way stays NOT_OBSERVED."""
    write(tmp_path, {
        "app/__init__.py": "",
        "app/work.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "def worker(item):\n"
            "    return unsafe_eval(item)\n"
        ),
        "app/old.py": (
            "from .work import worker as job\n\n"
            "def _unused():\n"
            "    return job(1)\n"
        ),
        "app/main.py": (
            "def main():\n"
            "    return 1\n\n"
            "if __name__ == '__main__':\n"
            "    main()\n"
        ),
    })

    assert verdict(tmp_path).status == "NOT_OBSERVED"


def test_an_import_inside_a_function_runs_the_module_when_the_function_runs(
    tmp_path: Path,
) -> None:
    write(tmp_path, {
        "app/__init__.py": "",
        "app/cfg.py": (
            "from ariadne_fixture_lib import unsafe_eval\n\n"
            "RULES = unsafe_eval('x')\n"
        ),
        "app/main.py": (
            "def main():\n"
            "    from . import cfg\n"
            "    return cfg\n\n"
            "if __name__ == '__main__':\n"
            "    main()\n"
        ),
    })

    trace = verdict(tmp_path)

    assert trace.status == "REACHABLE"
    assert [n.node_id for n in trace.paths[0].nodes] == [
        "app.main:__main__", "app.main:main", "app.cfg:<module>", SINK,
    ]


def test_a_walrus_rebinding_leaves_a_local_untyped(tmp_path: Path) -> None:
    """`md = Renderer()` then `(md := Plain())`: md is Plain when the call runs, so a certain path
    through `Renderer.render` would be invented."""
    write(tmp_path, {"app.py": RENDERER + (
        "def article_markdown(text):\n"
        "    md = Renderer()\n"
        "    if (md := Plain()):\n"
        "        pass\n"
        "    return md.render(text)\n\n"
        "if __name__ == '__main__':\n"
        "    article_markdown('x')\n"
    )})

    assert verdict(tmp_path).status != "REACHABLE"
