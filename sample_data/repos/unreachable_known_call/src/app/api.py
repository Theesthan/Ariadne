"""Genuinely unreachable known call. Parsed, never executed.

`_legacy_import` really does call the vulnerable PyYAML symbol, but nothing in
the module calls `_legacy_import` and it is not an entrypoint. The honest answer
is NOT_OBSERVED: the package is present and the call exists, yet no entrypoint
reaches it.
"""
import yaml
from fastapi import FastAPI

app = FastAPI()


@app.get("/ping")
def ping() -> dict:
    return {"pong": True}


def _legacy_import(raw: str) -> dict:
    return yaml.full_load(raw)
