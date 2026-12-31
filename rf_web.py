"""Scope-gated, low-impact HTTP surface checks (GET only; no exploit payloads)."""
from __future__ import annotations
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlsplit
import rf_scope

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _fetch(url: str, timeout: int) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "ReconForge/0.3 (authorised assessment)", "Accept": "*/*"}, method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read(1_000_001)
        truncated = len(body) > 1_000_000
        body = body[:1_000_000]
        headers = {key.lower(): value for key, value in response.headers.items()}
        cookies = response.headers.get_all("Set-Cookie", []) or []
        cookie_flags = []
        for index, cookie in enumerate(cookies, 1):
            attrs = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]}
            cookie_flags.append({
                "index": index,
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": any(item.startswith("samesite") for item in attrs),
            })
        return {"status": response.code, "headers": headers, "body": body.decode("utf-8", "replace"), "body_bytes": len(body), "truncated": truncated, "cookie_flags": cookie_flags}

def _observations(url: str, headers: dict, cookie_flags: list) -> list:
    observations = []
    security_headers = {
        "content-security-policy": "Content-Security-Policy",
        "x-content-type-options": "X-Content-Type-Options",
        "referrer-policy": "Referrer-Policy",
    }
    for key, label in security_headers.items():
        if key not in headers:
            observations.append({"type": "configuration_observation", "severity": "informational", "title": f"{label} header not observed", "evidence": f"No {label} response header was present.", "remediation": f"Review whether {label} is appropriate for this application and configure a policy."})
    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        observations.append({"type": "configuration_observation", "severity": "informational", "title": "Clickjacking protection not observed", "evidence": "Neither X-Frame-Options nor CSP frame-ancestors was present.", "remediation": "Consider a suitable frame-ancestors CSP directive or X-Frame-Options policy."})
    if urlsplit(url).scheme == "https" and "strict-transport-security" not in headers:
        observations.append({"type": "configuration_observation", "severity": "informational", "title": "HSTS header not observed", "evidence": "No Strict-Transport-Security response header was present on this HTTPS response.", "remediation": "After confirming HTTPS is consistently available, consider an appropriate HSTS policy."})
    if headers.get("server"):
        observations.append({"type": "information_disclosure_observation", "severity": "informational", "title": "Server header disclosed", "evidence": f"Server header value: {headers['server'][:120]}", "remediation": "Consider reducing unnecessary server-version detail; this alone does not establish a vulnerability."})
    if headers.get("x-powered-by"):
        observations.append({"type": "information_disclosure_observation", "severity": "informational", "title": "X-Powered-By header disclosed", "evidence": f"X-Powered-By value: {headers['x-powered-by'][:120]}", "remediation": "Remove unnecessary framework or runtime disclosure where practical."})
    if headers.get("access-control-allow-origin") == "*":
        observations.append({"type": "cors_observation", "severity": "informational", "title": "Wildcard CORS origin observed", "evidence": "Access-Control-Allow-Origin was set to * on this response.", "remediation": "Confirm that the resource is intended to be publicly readable; avoid wildcard origins for sensitive credentialed resources."})
    for cookie in cookie_flags:
        missing = [name for name, present in (("Secure", cookie["secure"]), ("HttpOnly", cookie["httponly"]), ("SameSite", cookie["samesite"])) if not present]
        if missing:
            observations.append({"type": "cookie_configuration_observation", "severity": "informational", "title": f"Cookie {cookie['index']} missing attributes", "evidence": "Set-Cookie response omitted: " + ", ".join(missing) + ". Cookie values were not stored.", "remediation": "Review Secure, HttpOnly and SameSite attributes according to the cookie's purpose and application flow."})
    return observations

def run_web(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    target = rf_scope.authorize_url(target, scope)
    base = target if target.endswith("/") else target + "/"
    paths = ["", "robots.txt", "sitemap.xml", ".well-known/security.txt"]
    paths = paths[:scope["max_requests"]]
    results = []
    observations = []
    for path in paths:
        url = urljoin(base, path)
        rf_scope.authorize_url(url, scope)
        try:
            response = _fetch(url, scope["timeout_seconds"])
            headers = response["headers"]
            title_match = re.search(r"<title[^>]*>(.*?)</title\s*>", response["body"], re.I | re.S)
            title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else None
            row = {
                "url": url, "status": response["status"], "content_type": headers.get("content-type"),
                "content_length_header": headers.get("content-length"), "body_bytes_read": response["body_bytes"],
                "truncated": response["truncated"], "title": title,
                "server": headers.get("server"), "powered_by": headers.get("x-powered-by"),
                "interesting_headers": {key: headers[key] for key in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "access-control-allow-origin") if key in headers},
                "redirect_location": headers.get("location") if 300 <= response["status"] < 400 else None,
                "cookie_flags": response.get("cookie_flags", []),
            }
            results.append(row)
            observations.extend([dict(item, url=url) for item in _observations(url, headers, row["cookie_flags"])])
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            results.append({"url": url, "error": f"{type(exc).__name__}: {exc}"})
    data = {"schema_version": 1, "target": target, "mode": "scoped-web-baseline", "requests_sent": len(results), "scope_origins": scope["origins"], "method": "GET", "redirects_followed": False, "checks": results, "observations": observations, "classification_note": "Automated configuration observations only; not confirmed vulnerabilities. Review context and validate impact before reporting."}
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "web.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    lines = ["# ReconForge scoped web baseline", "", f"Target: `{target}`", f"Requests: {len(results)} (GET only; redirects not followed)", "", "## HTTP checks", ""]
    for row in results:
        lines += [f"### `{row['url']}`", ""]
        if "error" in row:
            lines.append(f"- Error: {row['error']}")
        else:
            lines += [f"- HTTP status: {row['status']}", f"- Content-Type: {row['content_type'] or 'not supplied'}", f"- Title: {row['title'] or 'not detected'}", f"- Server: {row['server'] or 'not disclosed'}", f"- X-Powered-By: {row['powered_by'] or 'not disclosed'}", f"- Security/CORS headers observed: {', '.join(row['interesting_headers']) or 'none of the selected headers observed'}", f"- Set-Cookie headers: {len(row['cookie_flags'])} (values not stored)"]
            if row["redirect_location"]:
                lines.append(f"- Redirect location (not followed): `{row['redirect_location']}`")
        lines.append("")
    lines += ["## Configuration observations", ""]
    lines += [f"- **{item['title']}** — {item['evidence']} Remediation: {item['remediation']} (URL: `{item['url']}`)" for item in observations] or ["- No selected configuration observations."]
    lines += ["", "> These are automated observations, not confirmed vulnerabilities. Validate context and impact before reporting."]
    (folder / "web.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return data
