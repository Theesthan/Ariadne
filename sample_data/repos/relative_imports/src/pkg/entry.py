"""Relative-import fixture, entry module. Parsed, never executed.

The sink (`jinja2.sandbox.SandboxedEnvironment`) sits three modules away and is
only reachable by following two relative imports.
"""
from fastapi import FastAPI

from .service import handle

app = FastAPI()


@app.get("/doc")
def read_doc(raw: str) -> str:
    return handle(raw)
