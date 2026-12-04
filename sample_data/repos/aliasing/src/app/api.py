"""Aliasing fixture. Parsed by Ariadne's AST analyzer, never executed.

`from yaml import full_load as _yload` binds the vulnerable PyYAML symbol under a
local alias. A FastAPI route calls the alias directly, so the resolver has to
follow the alias back to `yaml.full_load` to find the sink.
"""
from fastapi import FastAPI
from yaml import full_load as _yload

app = FastAPI()


@app.post("/config")
def upload_config(raw: str) -> dict:
    return _yload(raw)
