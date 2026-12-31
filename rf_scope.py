"""Strict origin allowlist for ReconForge's active web checks."""
from __future__ import annotations
import json
from pathlib import Path
from urllib.parse import urlsplit

def origin(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Scope entries must be complete http:// or https:// origins")
    if parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Scope entries must contain only scheme, host and optional port")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in scope origin") from exc
    host = parsed.hostname.lower().rstrip(".")
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Invalid hostname in scope origin")
    default = 443 if parsed.scheme == "https" else 80
    return f"{parsed.scheme}://{host}" + (f":{port}" if port and port != default else "")

def load_scope(path: str | Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read scope file: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("Unsupported scope file; expected schema_version 1")
    entries = data.get("origins")
    if not isinstance(entries, list) or not entries:
        raise ValueError("Scope must contain a non-empty origins list")
    allowed = sorted({origin(item) for item in entries if isinstance(item, str)})
    if len(allowed) != len(entries):
        raise ValueError("Scope origins must be unique strings")
    max_requests = data.get("max_requests", 4)
    timeout = data.get("timeout_seconds", 8)
    if not isinstance(max_requests, int) or isinstance(max_requests, bool) or not 1 <= max_requests <= 20:
        raise ValueError("max_requests must be an integer between 1 and 20")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 30:
        raise ValueError("timeout_seconds must be an integer between 1 and 30")
    return {"schema_version": 1, "origins": allowed, "max_requests": max_requests, "timeout_seconds": timeout}

def authorize_url(url: str, scope: dict) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must be an absolute http:// or https:// URL")
    if parsed.username or parsed.password or parsed.fragment or parsed.query:
        raise ValueError("Credentials, queries and URL fragments are not allowed in baseline targets")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid target port") from exc
    host = parsed.hostname.lower().rstrip(".")
    default = 443 if parsed.scheme == "https" else 80
    key = f"{parsed.scheme}://{host}" + (f":{port}" if port and port != default else "")
    if key not in scope["origins"]:
        raise ValueError(f"Out of scope: origin {key} is not listed in the scope file")
    return url
