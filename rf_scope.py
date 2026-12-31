"""Strict origin and network allowlist for ReconForge."""
from __future__ import annotations
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

def _split(value: str):
    try:
        return urlsplit(value)
    except ValueError as exc:
        raise ValueError(f"Malformed URL: {exc}") from exc

def _host_text(host: str) -> str:
    return f"[{host}]" if ":" in host else host

def origin(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Scope origins must be strings")
    parsed = _split(value)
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
    return f"{parsed.scheme}://{_host_text(host)}" + (f":{port}" if port and port != default else "")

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
    allowed = sorted({origin(item) for item in entries})
    if len(allowed) != len(entries):
        raise ValueError("Scope origins must be unique")
    limits = {
        "max_requests": (data.get("max_requests", 4), 1, 20),
        "timeout_seconds": (data.get("timeout_seconds", 8), 1, 30),
        "max_pages": (data.get("max_pages", 10), 1, 30),
        "max_js_files": (data.get("max_js_files", 10), 0, 30),
        "max_depth": (data.get("max_depth", 2), 0, 5),
        "network_timeout_seconds": (data.get("network_timeout_seconds", 2), 1, 5),
    }
    result = {"schema_version": 1, "origins": allowed}
    for key, (value, low, high) in limits.items():
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"{key} must be an integer between {low} and {high}")
        result[key] = value
    addresses = data.get("network_addresses", [])
    ports = data.get("network_ports", [])
    if not isinstance(addresses, list) or len(addresses) > 16:
        raise ValueError("network_addresses must be a list with at most 16 IP addresses")
    try:
        result["network_addresses"] = sorted({str(ipaddress.ip_address(item)) for item in addresses if isinstance(item, str)})
    except ValueError as exc:
        raise ValueError("network_addresses must contain valid IP address strings") from exc
    if len(result["network_addresses"]) != len(addresses):
        raise ValueError("network_addresses must contain unique IP address strings")
    if not isinstance(ports, list) or len(ports) > 32:
        raise ValueError("network_ports must be a list with at most 32 ports")
    if any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in ports):
        raise ValueError("network_ports must contain integers from 1 to 65535")
    if len(set(ports)) != len(ports):
        raise ValueError("network_ports must be unique")
    if len(result["network_addresses"]) * len(ports) > 32:
        raise ValueError("The network scope may contain at most 32 address/port pairs")
    result["network_ports"] = sorted(ports)
    return result

def authorize_url(url: str, scope: dict, allow_query: bool = False) -> str:
    if not isinstance(url, str):
        raise ValueError("Target URL must be a string")
    parsed = _split(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Target must be an absolute http:// or https:// URL")
    if parsed.username or parsed.password or parsed.fragment or (parsed.query and not allow_query):
        raise ValueError("Credentials, queries or URL fragments are not allowed in this request")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid target port") from exc
    host = parsed.hostname.lower().rstrip(".")
    default = 443 if parsed.scheme == "https" else 80
    key = f"{parsed.scheme}://{_host_text(host)}" + (f":{port}" if port and port != default else "")
    if key not in scope["origins"]:
        raise ValueError(f"Out of scope: origin {key} is not listed in the scope file")
    return url
