"""Scope-gated, low-impact HTTP surface checks (GET only; no exploit payloads)."""
from __future__ import annotations
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin
import rf_scope

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _fetch(url: str, timeout: int) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": "ReconForge/0.2 (authorised assessment)", "Accept": "*/*"}, method="GET")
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
        return {"status": response.code, "headers": headers, "body": body.decode("utf-8", "replace"), "body_bytes": len(body), "truncated": truncated}

def run_web(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    target = rf_scope.authorize_url(target, scope)
    base = target if target.endswith("/") else target + "/"
    paths = ["", "robots.txt", "sitemap.xml", ".well-known/security.txt"]
    paths = paths[:scope["max_requests"]]
    results = []
    for path in paths:
        url = urljoin(base, path)
        rf_scope.authorize_url(url, scope)
        try:
            response = _fetch(url, scope["timeout_seconds"])
            headers = response["headers"]
            title_match = re.search(r"<title[^>]*>(.*?)</title\\s*>", response["body"], re.I | re.S)
            title = re.sub(r"\\s+", " ", title_match.group(1)).strip()[:200] if title_match else None
            results.append({
                "url": url, "status": response["status"], "content_type": headers.get("content-type"),
                "content_length_header": headers.get("content-length"), "body_bytes_read": response["body_bytes"],
                "truncated": response["truncated"], "title": title,
                "server": headers.get("server"), "powered_by": headers.get("x-powered-by"),
                "interesting_headers": {key: headers[key] for key in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "access-control-allow-origin") if key in headers},
                "redirect_location": headers.get("location") if 300 <= response["status"] < 400 else None,
            })
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            results.append({"url": url, "error": f"{type(exc).__name__}: {exc}"})
    data = {"schema_version": 1, "target": target, "mode": "scoped-web-baseline", "requests_sent": len(results), "scope_origins": scope["origins"], "method": "GET", "redirects_followed": False, "checks": results}
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "web.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    lines = ["# ReconForge scoped web baseline", "", f"Target: {target}", f"Requests: {len(results)} (GET only; redirects not followed)", ""]
    for row in results:
        lines += [f"## {row['url']}", ""]
        if "error" in row:
            lines.append(f"- Error: {row['error']}")
        else:
            lines += [f"- HTTP status: {row['status']}", f"- Content-Type: {row['content_type'] or 'not supplied'}", f"- Title: {row['title'] or 'not detected'}", f"- Server: {row['server'] or 'not disclosed'}", f"- X-Powered-By: {row['powered_by'] or 'not disclosed'}", f"- Security headers: {', '.join(row['interesting_headers']) or 'none of the selected headers observed'}"]
            if row["redirect_location"]:
                lines.append(f"- Redirect location (not followed): {row['redirect_location']}")
        lines.append("")
    (folder / "web.md").write_text("\\n".join(lines) + "\\n", encoding="utf-8")
    return data
