"""Scope-shadowing fixture. Parsed by Ariadne's AST analyzer, never executed.

Two different shadowing shapes, neither of which may be mistaken for a call into
PyYAML:

* module scope binds `full_load` twice, once from the `yaml` import and once from
  a local `def`. The local definition wins, so the route reaches no library code.
* `_render` takes a parameter named `full_load`, so the call in its body binds to
  the parameter, not to the module-level import.
"""
from fastapi import FastAPI
from yaml import full_load

app = FastAPI()


def full_load(raw: str) -> dict:
    """Local definition that shadows the imported name in this module's scope."""
    return {"config": raw}


def _render(full_load, raw: str) -> dict:
    """`full_load` is a parameter here, so this call site is not a library call."""
    return full_load(raw)


@app.get("/render")
def render(raw: str) -> dict:
    return full_load(raw)
