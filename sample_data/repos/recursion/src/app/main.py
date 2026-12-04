"""Recursion fixture. Parsed, never executed.

`_descend` calls itself, so the call graph contains a cycle. Traversal must
terminate and still find the sink behind the recursive helper.
"""
import yaml
from fastapi import FastAPI

app = FastAPI()


@app.get("/walk")
def walk(node: str) -> dict:
    return _descend(node, 0)


def _descend(node: str, depth: int) -> dict:
    if depth > 3:
        return _finish(node)
    return _descend(node, depth + 1)


def _finish(node: str) -> dict:
    return yaml.full_load(node)
