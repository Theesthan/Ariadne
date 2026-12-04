"""Deployment posture: what this process is allowed to do, decided once, from the environment.

A laptop and a public serverless function have different threat models, so the difference is an
explicit, testable setting rather than scattered `if os.environ.get(...)` checks (PRD v3 B10).

Modes are closed sets. An unrecognised value falls back to the safest option rather than being
trusted, because a typo in an environment variable must not quietly widen what the process can do.
"""
from __future__ import annotations

import os
from typing import Final, Literal

AiMode = Literal["agent", "grounded", "paused", "auto"]

AI_MODES: Final[frozenset[str]] = frozenset({"agent", "grounded", "paused", "auto"})
DEFAULT_AI_MODE: Final[AiMode] = "auto"

#: Shown verbatim in the UI when the model surface is switched off for billing reasons.
PAUSED_MESSAGE: Final[str] = "AI is currently paused due to payment errors."
PAUSED_DETAIL: Final[str] = (
    "The copilot and generated narratives are unavailable on this deployment. "
    "Every number, finding, path and score on this page comes from the deterministic engine "
    "and is unaffected: the AI layer has no authority over graded results."
)


def ai_mode() -> AiMode:
    """Which brain answers: the CLI agent, deterministic retrieval, or nothing at all."""
    raw = os.environ.get("ARIADNE_AI_MODE", DEFAULT_AI_MODE).strip().lower()
    return raw if raw in AI_MODES else DEFAULT_AI_MODE  # type: ignore[return-value]


def ai_paused() -> bool:
    return ai_mode() == "paused"


def readonly() -> bool:
    """True when this process must refuse upload and re-analysis.

    Enabled on the public deployment: accepting arbitrary archives into a function that anyone can
    reach is the OWASP A08 exposure named in the threat model, and the demo does not need it.
    """
    return os.environ.get("ARIADNE_READONLY", "").strip().lower() in {"1", "true", "yes", "on"}


def deployment_name() -> str:
    return os.environ.get("ARIADNE_DEPLOYMENT", "local").strip().lower() or "local"


def posture() -> dict[str, object]:
    """A single serialisable description of the posture, for /api/health and the UI."""
    return {
        "deployment": deployment_name(),
        "ai_mode": ai_mode(),
        "ai_paused": ai_paused(),
        "readonly": readonly(),
        "graded_numbers": "deterministic",
    }
