"""Two-installed-versions fixture. Parsed, never executed.

One source tree, one call site, two PyYAML occurrences in the SBOM. Only the
occurrence whose version falls inside the advisory range may come back
REACHABLE.
"""
import yaml
from fastapi import FastAPI

app = FastAPI()


@app.post("/parse")
def parse(raw: str) -> dict:
    return yaml.full_load(raw)
