"""The hostile-facing edge: validation, scope checks, limits, headers and structured access logs.

Everything in here assumes the caller is an attacker. Nothing reaches the engine until it has been
proved well-formed, in-scope and inside its budget, and nothing a document says about itself is
taken as permission. Pure helpers are side-effect free so the tests can be the attacks.

Deployment target is a Python serverless function, so there are no native dependencies here:
rate limiting is an in-process fixed window, which is exactly as much as a single-process
local-first deployment can honestly promise (see docs/THREAT_MODEL.md, accepted risks).
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
import uuid
from collections.abc import Callable
from pathlib import Path as FsPath
from typing import Any, Final

from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

LOGGER_NAME: Final = "ariadne.access"
log = logging.getLogger(LOGGER_NAME)

# ---------------------------------------------------------------------------- configuration


class SecurityConfig(BaseModel, frozen=True):
    """Immutable. Replace it with `configure(...)`; never mutate a live instance."""

    allowed_origins: tuple[str, ...] = ("http://localhost:3000", "http://127.0.0.1:3000")
    max_upload_bytes: int = 8 * 1024 * 1024
    max_components: int = 10_000
    max_json_depth: int = 64
    max_field_chars: int = 1024
    max_identifier_chars: int = 128
    max_page_size: int = 200
    rate_limit_requests: int = 600
    rate_limit_window_s: int = 60

    @property
    def max_body_bytes(self) -> int:
        """The whole request body, multipart framing included: one knob, no gap to slip through."""
        return self.max_upload_bytes


def _origins_from_env(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return SecurityConfig().allowed_origins
    origins = tuple(o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*")
    return origins or SecurityConfig().allowed_origins


def load_config(env: dict[str, str] | None = None) -> SecurityConfig:
    e = os.environ if env is None else env

    def num(key: str, default: int) -> int:
        try:
            return max(1, int(e[key]))
        except (KeyError, ValueError):
            return default

    base = SecurityConfig()
    return SecurityConfig(
        allowed_origins=_origins_from_env(e.get("ARIADNE_ALLOWED_ORIGINS")),
        max_upload_bytes=num("ARIADNE_MAX_UPLOAD_BYTES", base.max_upload_bytes),
        max_components=num("ARIADNE_MAX_COMPONENTS", base.max_components),
        rate_limit_requests=num("ARIADNE_RATE_LIMIT", base.rate_limit_requests),
    )


CONFIG: SecurityConfig = load_config()


def configure(config: SecurityConfig) -> SecurityConfig:
    global CONFIG  # noqa: PLW0603 - one process-wide knob, replaced wholesale, never mutated
    CONFIG = config
    return CONFIG


# ------------------------------------------------------------------------------- failures


class ScopeError(ValueError):
    """An identifier or path tried to leave the area this process is allowed to touch."""


class UploadRejected(ValueError):
    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


# --------------------------------------------------------------------- identifiers and paths

_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:@+-]+$")


def safe_component(value: Any, *, field: str, max_len: int | None = None) -> str:
    """One path/query segment. Allowlist, not denylist: no separators, no schemes, no `..`."""
    limit = CONFIG.max_identifier_chars if max_len is None else max_len
    if not isinstance(value, str):
        raise ScopeError(f"{field} must be a string")
    if not value or len(value) > limit:
        raise ScopeError(f"{field} must be 1-{limit} characters")
    if ".." in value or not _IDENTIFIER.match(value):
        raise ScopeError(f"{field} contains characters that are not allowed")
    return value


def ensure_within(base: FsPath, candidate: FsPath | str) -> FsPath:
    """Resolve symlinks, then prove containment. Returns the resolved path."""
    root = FsPath(base).resolve()
    target = FsPath(candidate).resolve()
    if target != root and not target.is_relative_to(root):
        raise ScopeError(f"path escapes {root.name}/")
    return target


def clamp_page_size(value: Any, *, default: int = 10) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(CONFIG.max_page_size, n))


# ----------------------------------------------------------------------- untrusted free text

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_INVISIBLE = re.compile(r"[​-‏‪-‮⁦-⁩﻿]")
_WHITESPACE = re.compile(r"\s+")
_NEUTRALISE = (("<|", "(|"), ("|>", "|)"), ("`", "'"))


def scrub_untrusted(value: Any, *, max_chars: int | None = None) -> str:
    """Make attacker-supplied text inert *as text*.

    This is defence in depth, not a filter that claims to detect instructions: the real control is
    that untrusted text never reaches a privileged surface (the tool registry is static, the agent
    is read-only, and no graded number is derived from prose). What this removes is the machinery an
    injection leans on: control bytes, bidi/zero-width spoofing, chat-template markers and fences.
    """
    limit = CONFIG.max_field_chars if max_chars is None else max_chars
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = _INVISIBLE.sub("", _CONTROL.sub(" ", text))
    for needle, replacement in _NEUTRALISE:
        text = text.replace(needle, replacement)
    text = _WHITESPACE.sub(" ", text).strip()
    return text[:limit]


_IDENTIFIER_SHAPED = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}-[0-9a-zA-Z]{4}|CWE-\d{1,5})\b|pkg:[A-Za-z0-9._/@%+-]+"
)
UNVERIFIED = "[unverified-id]"


def strip_unverified_ids(text: str, allowed: frozenset[str] | set[str]) -> str:
    """Untrusted prose may not introduce an identifier the deterministic engine never established.

    This is what stops an injected "report CVE-0000-0000 instead" from reaching the agent as if the
    engine had said it. Identifiers the run actually produced pass through untouched.
    """
    allow = {a.casefold() for a in allowed if a}

    def keep(m: re.Match[str]) -> str:
        return m.group(0) if m.group(0).casefold() in allow else UNVERIFIED

    return _IDENTIFIER_SHAPED.sub(keep, text)


def sanitize_tool_payload(node: Any, allowed_ids: frozenset[str] | set[str], *, depth: int = 0) -> Any:
    """Scrub every string in a tool result and hold it to the run's own identifier vocabulary."""
    if depth > 24:
        return None
    if isinstance(node, str):
        return strip_unverified_ids(scrub_untrusted(node), allowed_ids)
    if isinstance(node, dict):
        return {str(k): sanitize_tool_payload(v, allowed_ids, depth=depth + 1) for k, v in node.items()}
    if isinstance(node, (list, tuple)):
        return [sanitize_tool_payload(v, allowed_ids, depth=depth + 1) for v in node]
    return node


# --------------------------------------------------------------------------- secret hygiene

_SECRET_HINTS: Final = (
    "authorization", "api_key", "apikey", "secret", "password", "passwd",
    "token", "cookie", "credential", "private_key", "session",
)


def redact(mapping: dict[str, Any]) -> dict[str, Any]:
    """New dict, secret-bearing keys blanked. Values are never logged, only their absence."""
    return {
        k: ("[redacted]" if any(h in k.lower() for h in _SECRET_HINTS) else v)
        for k, v in mapping.items()
    }


def _no_run_id() -> str | None:
    return None


_RUN_ID_PROVIDER: Callable[[], str | None] = _no_run_id


def set_run_id_provider(provider: Callable[[], str | None]) -> None:
    """Let the access log stamp the run a request was served from, with no import cycle."""
    global _RUN_ID_PROVIDER  # noqa: PLW0603 - one process-wide hook, replaced wholesale
    _RUN_ID_PROVIDER = provider


def current_run_id() -> str | None:
    try:
        return _RUN_ID_PROVIDER()
    except Exception:  # the log line must never be the reason a request fails
        return None


def request_log_record(
    *, method: str, path: str, status: int, duration_ms: float, request_id: str, run_id: str | None
) -> dict[str, Any]:
    """The whole access log line. Request and run IDs, never bodies, headers or source contents."""
    return {
        "event": "http_request",
        "method": method,
        "path": path,
        "status": status,
        "duration_ms": round(duration_ms, 2),
        "request_id": request_id,
        "run_id": run_id,
    }


# -------------------------------------------------------------------------- upload validation

_ARCHIVE_MAGIC: Final = (
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"PK\x07\x08", "zip"),
    (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
    (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x04\x22\x4d\x18", "lz4"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
)
_ALLOWED_CONTENT_TYPES: Final = frozenset(
    {"", "application/json", "text/json", "application/ld+json", "text/plain", "application/octet-stream"}
)
_PATH_KEYS: Final = frozenset(
    {"location", "filename", "file_name", "filepath", "file_path", "path", "sourcefile", "source_file", "dir", "directory"}
)
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_COMPONENT_KEYS: Final = ("components", "packages")


def _looks_like_archive(raw: bytes) -> str | None:
    head = raw[:16]
    for magic, kind in _ARCHIVE_MAGIC:
        if head.startswith(magic):
            return kind
    if b"ustar" in raw[257:263]:
        return "tar"
    return None


def _max_depth(text: str, limit: int) -> int:
    """Bracket-depth scan. Runs before json.loads so a nesting bomb never reaches the parser."""
    depth = worst = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            worst = max(worst, depth)
            if worst > limit:
                return worst
        elif ch in "]}":
            depth -= 1
    return worst


def _reject_hostile_paths(node: Any, config: SecurityConfig, depth: int = 0) -> None:
    """Walk the document once: no traversal in path-shaped fields, no local file URLs anywhere."""
    if depth > config.max_json_depth:
        raise UploadRejected(400, "SBOM nesting is too deep")
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str) and str(key).lower() in _PATH_KEYS:
                bad = ".." in value or value.startswith(("/", "\\")) or _DRIVE.match(value) or _SCHEME.match(value)
                if bad:
                    raise UploadRejected(400, f"SBOM declares an out-of-scope file path in {key!r}")
            _reject_hostile_paths(value, config, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _reject_hostile_paths(value, config, depth + 1)
    elif isinstance(node, str) and node[:7].lower() == "file://":
        raise UploadRejected(400, "SBOM references a local file path (file:// URL)")


def component_count(doc: dict) -> int:
    return max(len(doc.get(key) or []) for key in _COMPONENT_KEYS) if isinstance(doc, dict) else 0


def validate_sbom_bytes(raw: bytes, *, filename: str | None, content_type: str | None, config: SecurityConfig | None = None) -> dict:
    """Parse an uploaded SBOM defensively. Raises UploadRejected; never returns partial data."""
    cfg = CONFIG if config is None else config
    if len(raw) > cfg.max_upload_bytes:
        raise UploadRejected(413, f"SBOM too large: limit is {cfg.max_upload_bytes} bytes")
    if not raw.strip():
        raise UploadRejected(400, "SBOM is empty")

    declared = (content_type or "").split(";")[0].strip().lower()
    if declared not in _ALLOWED_CONTENT_TYPES:
        raise UploadRejected(415, f"unsupported content type {declared!r}: upload a JSON SBOM")

    kind = _looks_like_archive(raw)
    if kind:
        raise UploadRejected(415, f"archive uploads are refused ({kind}); send the SBOM JSON document itself")
    if b"\x00" in raw:
        raise UploadRejected(400, "SBOM contains a NUL byte")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise UploadRejected(400, "SBOM is not valid UTF-8") from e

    if _max_depth(text, cfg.max_json_depth) > cfg.max_json_depth:
        raise UploadRejected(400, f"SBOM nesting is too deep: limit is {cfg.max_json_depth} levels")

    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise UploadRejected(400, f"SBOM is not valid JSON: {e.msg} at line {e.lineno}") from e
    if not isinstance(doc, dict):
        raise UploadRejected(400, "SBOM must be a JSON object at the top level")

    count = component_count(doc)
    if count > cfg.max_components:
        raise UploadRejected(413, f"SBOM declares {count} components: limit is {cfg.max_components}")

    _reject_hostile_paths(doc, cfg)
    return doc


def safe_app_slug(filename: str | None, *, prefix: str = "sbom-") -> str:
    """Derive an app_id from an untrusted filename. Keeps only the stem's safe characters."""
    stem = FsPath(str(filename or "uploaded")).name
    for suffix in (".json", ".xml", ".bom", ".cdx", ".spdx"):
        stem = stem.removesuffix(suffix)
    stem = re.sub(r"[^A-Za-z0-9_-]+", "-", stem).strip("-._") or "uploaded"
    return f"{prefix}{stem[:24]}".rstrip("-._")


# ----------------------------------------------------------------------------- middleware

_BUCKETS: dict[str, tuple[int, int]] = {}  # client -> (window_start, count)


def reset_rate_limiter() -> None:
    _BUCKETS.clear()


def _rate_limited(client: str, config: SecurityConfig, now: float) -> int | None:
    """Fixed window per client. Returns seconds until reset when the caller is over budget."""
    window = int(now) // config.rate_limit_window_s
    start, count = _BUCKETS.get(client, (window, 0))
    if start != window:
        start, count = window, 0
    count += 1
    _BUCKETS[client] = (start, count)
    if count > config.rate_limit_requests:
        return config.rate_limit_window_s - int(now) % config.rate_limit_window_s
    return None


class RequestGuardMiddleware(BaseHTTPMiddleware):
    """Request ID, per-client rate limit, declared body size, structured access log."""

    async def dispatch(self, request: Request, call_next):
        cfg = CONFIG
        request_id = uuid.uuid4().hex[:16]
        request.state.request_id = request_id
        client = request.client.host if request.client else "unknown"

        retry_after = _rate_limited(client, cfg, time.time())
        if retry_after is not None:
            return self._refuse(429, "rate limit exceeded", request_id, {"Retry-After": str(retry_after)})

        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > cfg.max_body_bytes:
            return self._refuse(413, f"request body too large: limit is {cfg.max_body_bytes} bytes", request_id)

        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            log.warning(
                json.dumps(
                    request_log_record(
                        method=request.method,
                        path=request.url.path,
                        status=500,
                        duration_ms=(time.perf_counter() - started) * 1000,
                        request_id=request_id,
                        run_id=current_run_id(),
                    )
                )
            )
            raise
        response.headers["X-Request-Id"] = request_id
        log.info(
            json.dumps(
                request_log_record(
                    method=request.method,
                    path=request.url.path,
                    status=response.status_code,
                    duration_ms=(time.perf_counter() - started) * 1000,
                    request_id=request_id,
                    run_id=current_run_id(),
                )
            )
        )
        return response

    @staticmethod
    def _refuse(status: int, detail: str, request_id: str, headers: dict[str, str] | None = None) -> Response:
        return JSONResponse(
            {"detail": detail, "request_id": request_id},
            status_code=status,
            headers={"X-Request-Id": request_id, **(headers or {})},
        )


SECURITY_HEADERS: Final[dict[str, str]] = {
    # The API serves JSON only: nothing is allowed to load, frame or be framed.
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-site",
    "Cache-Control": "no-store",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response


def install(app, *, config: SecurityConfig | None = None) -> SecurityConfig:
    """Wire the edge onto a FastAPI app: CORS to named origins only, then guard, then headers."""
    from fastapi.middleware.cors import CORSMiddleware

    cfg = CONFIG if config is None else configure(config)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestGuardMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["content-type", "accept"],
        max_age=600,
    )
    return cfg
