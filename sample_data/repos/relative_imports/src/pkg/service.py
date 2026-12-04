"""Relative-import fixture, middle module. Parsed, never executed."""
from .renderers import render_template


def handle(raw: str) -> str:
    return render_template(raw)
