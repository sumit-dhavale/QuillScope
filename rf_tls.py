"""Verified TLS certificate and negotiated-session inspection for scoped HTTPS targets."""
from __future__ import annotations
import datetime
import json
import socket
import ssl
from pathlib import Path
from urllib.parse import urlsplit
import rf_scope

def run_tls(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    parsed = urlsplit(target)
    if parsed.scheme != "https":
        raise ValueError("TLS inspection requires an https:// target in scope")
    host = parsed.hostname
    port = parsed.port or 443
    result = {
        "schema_version": 1, "target": target, "host": host, "port": port,
        "verification": "not_completed", "certificate": None, "session": None, "error": None,
        "safety_note": "TLS handshake uses the system trust store and normal certificate verification. No verification bypass is attempted.",
    }
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=scope["timeout_seconds"]) as raw:
            with context.wrap_socket(raw, server_hostname=host) as conn:
                cert = conn.getpeercert()
                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                expiry_seconds = ssl.cert_time_to_seconds(not_after) if not_after else None
                days_remaining = ((expiry_seconds - datetime.datetime.now(datetime.timezone.utc).timestamp()) / 86400) if expiry_seconds else None
                result["verification"] = "passed"
                result["session"] = {
                    "tls_version": conn.version(),
                    "cipher": conn.cipher()[0] if conn.cipher() else None,
                    "cipher_protocol": conn.cipher()[1] if conn.cipher() else None,
                }
                result["certificate"] = {
                    "subject": cert.get("subject", ()),
                    "issuer": cert.get("issuer", ()),
                    "not_before": not_before,
                    "not_after": not_after,
                    "days_remaining": round(days_remaining, 2) if days_remaining is not None else None,
                    "subject_alt_names": [value for kind, value in cert.get("subjectAltName", ()) if kind in ("DNS", "IP Address")],
                }
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["verification"] = "failed"
        result["error"] = f"{type(exc).__name__}: {exc}"
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tls.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# ReconForge TLS inspection", "", f"Target: `{target}`", f"Endpoint: `{host}:{port}`", f"Certificate verification: **{result['verification']}**", ""]
    if result["certificate"]:
        cert = result["certificate"]
        lines += [f"- Subject: {cert['subject']}", f"- Issuer: {cert['issuer']}", f"- Valid from: {cert['not_before']}", f"- Valid until: {cert['not_after']}", f"- Days remaining: {cert['days_remaining']}", f"- Subject alternative names: {', '.join(cert['subject_alt_names']) or 'not supplied'}", f"- TLS version: {result['session']['tls_version']}", f"- Cipher: {result['session']['cipher']}"]
    if result["error"]:
        lines.append(f"- Error: {result['error']}")
    lines += ["", "> Certificate validation was not bypassed."]
    (folder / "tls.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result
