"""Dynamic-dispatch fixture. Parsed, never executed.

The route resolves both the module and the attribute at runtime, so static
analysis cannot name the callee. It may well be `yaml.full_load`. The honest
answer is UNKNOWN, never NOT_OBSERVED.
"""
import importlib

from fastapi import FastAPI

app = FastAPI()


@app.post("/run")
def run(name: str, attr: str, payload: str):
    module = importlib.import_module(name)
    return getattr(module, attr)(payload)
