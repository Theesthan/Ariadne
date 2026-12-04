"""Relative-import fixture, sink module. Parsed, never executed.

Instantiating the sandboxed environment is the call that reaches the advisory
symbol, so the resolver has to treat a class instantiation as a call edge.
"""
from jinja2.sandbox import SandboxedEnvironment


def render_template(raw: str) -> str:
    env = SandboxedEnvironment()
    return env.from_string(raw).render()
