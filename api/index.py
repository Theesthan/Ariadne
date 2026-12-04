"""Vercel Python serverless entrypoint.

Exports the existing FastAPI ASGI application so the deployed contract is byte-identical to the
local one: no second implementation of the API, no TypeScript shadow of the Python engine.

Two environment facts are forced here rather than left to chance, because a public deployment has
a different threat model than a laptop (PRD v3 B05, B10):

* ``ARIADNE_READONLY=1`` disables SBOM upload and re-analysis. Accepting arbitrary archives into a
  public function is the OWASP A08 risk the threat model catalogues, so the route answers with an
  explicit 503 instead of failing somewhere deeper.
* ``ARIADNE_AI_MODE=paused`` because the copilot runs on the local Claude Code CLI over the
  read-only MCP surface, which cannot exist in a serverless function. Paused is a designed state
  with its own UI, not an error path. Graded numbers are identical in every AI mode, since no mode
  has the authority to produce one.

The engine itself runs at cold start: a deterministic, content-hashed analysis of the committed
fixture dataset that takes roughly 0.6 s, with no network and no credentials. Vercel keeps the
container warm afterwards, so requests read an in-memory run.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND = REPO_ROOT / "backend"

if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

os.environ.setdefault("ARIADNE_DATA", str(REPO_ROOT / "sample_data"))
os.environ.setdefault("ARIADNE_READONLY", "1")
os.environ.setdefault("ARIADNE_AI_MODE", "paused")
os.environ.setdefault("ARIADNE_DEPLOYMENT", "vercel")

from app.main import app  # noqa: E402  (path setup has to happen first)

__all__ = ["app"]
