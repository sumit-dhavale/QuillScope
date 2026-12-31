"""Bounded, same-origin crawler and JavaScript endpoint inventory."""
from __future__ import annotations
from collections import deque
from html.parser import HTMLParser
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit
import urllib.error
import rf_scope
from rf_web import _fetch

class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.scripts = []
        self.inline_scripts = []
        self.forms = []
        self._form = None
        self._in_inline_script = False
    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag in ("a", "area") and values.get("href"):
            self.links.append(values["href"])
        if tag == "script":
            if values.get("src"):
                self.scripts.append(values["src"])
            else:
                self._in_inline_script = True
                self.inline_scripts.append([])
        if tag == "form":
            self._form = {"action": values.get("action", ""), "method": values.get("method", "get").upper(), "fields": []}
            self.forms.append(self._form)
        if tag in ("input", "textarea", "select") and self._form is not None and values.get("name"):
            self._form["fields"].append(values["name"])
    def handle_data(self, data):
        if self._in_inline_script and self.inline_scripts:
            self.inline_scripts[-1].append(data)
    def handle_endtag(self, tag):
        if tag == "script":
            self._in_inline_script = False
        if tag == "form":
            self._form = None

_JS_PATH = re.compile(r"""["']((?:https?://|/)(?:[^"'\s<>]|\\.){1,500})["']""", re.I)

def _safe_endpoint(url: str, scope: dict) -> tuple[str | None, list[str]]:
    try:
        rf_scope.authorize_url(url, scope, allow_query=True)
    except ValueError:
        return None, []
    parsed = urlsplit(url)
    params = sorted({key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    clean = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    return clean, params

def _markdown(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("`", "\\`").replace("|", "\\|").replace("\n", " ").replace("\r", " ")

def _record_js(source: str, base: str, scope: dict, endpoints: dict):
    for match in _JS_PATH.findall(source):
        absolute = urljoin(base, match.replace("\\/", "/"))
        clean, params = _safe_endpoint(absolute, scope)
        if clean:
            endpoints.setdefault(clean, set()).update(params)

def run_crawl(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    start = target
    queue = deque([(start, 0)])
    queued = {start}
    visited = set()
    js_queue = deque()
    js_seen = set()
    endpoints = {}
    forms = []
    pages = []
    errors = []
    while queue and len(visited) < scope["max_pages"]:
        url, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        try:
            response = _fetch(url, scope["timeout_seconds"])
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            errors.append({"url": url, "error": f"{type(exc).__name__}: {exc}"})
            continue
        headers = response["headers"]
        content_type = headers.get("content-type", "")
        pages.append({"url": url, "status": response["status"], "content_type": content_type, "bytes_read": response["body_bytes"], "truncated": response["truncated"]})
        if response["status"] < 200 or response["status"] >= 300:
            continue
        body = response["body"]
        if "html" not in content_type.lower() and "<html" not in body[:1000].lower():
            continue
        parser = _PageParser()
        try:
            parser.feed(body)
        except Exception:
            errors.append({"url": url, "error": "HTML parser could not process the complete response"})
        for raw in parser.links:
            absolute = urljoin(url, raw)
            clean, params = _safe_endpoint(absolute, scope)
            if clean is None:
                continue
            endpoints.setdefault(clean, set()).update(params)
            parsed = urlsplit(absolute)
            if not parsed.query and clean not in queued and depth < scope["max_depth"] and len(queued) < scope["max_pages"] * 5:
                queued.add(clean)
                queue.append((clean, depth + 1))
        for raw in parser.scripts:
            absolute = urljoin(url, raw)
            clean, _ = _safe_endpoint(absolute, scope)
            if clean and clean.lower().endswith(".js") and clean not in js_seen and len(js_queue) < scope["max_js_files"]:
                js_seen.add(clean)
                js_queue.append(clean)
        for inline in parser.inline_scripts:
            _record_js("".join(inline), url, scope, endpoints)
        for form in parser.forms:
            action = urljoin(url, form["action"] or url)
            clean, params = _safe_endpoint(action, scope)
            if clean:
                endpoints.setdefault(clean, set()).update(params)
                forms.append({"page": url, "action": clean, "method": form["method"], "fields": sorted(set(form["fields"]))})
    js_files = []
    while js_queue and len(js_files) < scope["max_js_files"]:
        url = js_queue.popleft()
        try:
            response = _fetch(url, scope["timeout_seconds"])
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            errors.append({"url": url, "error": f"{type(exc).__name__}: {exc}"})
            continue
        js_files.append({"url": url, "status": response["status"], "bytes_read": response["body_bytes"], "truncated": response["truncated"]})
        if 200 <= response["status"] < 300:
            _record_js(response["body"], url, scope, endpoints)
    result = {
        "schema_version": 1, "target": start, "mode": "same-origin-crawl",
        "limits": {key: scope[key] for key in ("max_pages", "max_js_files", "max_depth", "timeout_seconds")},
        "pages": pages, "javascript_files": js_files,
        "endpoints": [{"url": key, "query_parameter_names": sorted(value)} for key, value in sorted(endpoints.items())],
        "forms": forms, "errors": errors,
        "safety_note": "Only exact allowlisted origins were fetched. Query-bearing URLs were inventoried but not requested. Forms were not submitted. Redirects were not followed.",
    }
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "crawl.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# ReconForge crawl and endpoint inventory", "", f"Target: {_markdown(start)}", f"Pages fetched: {len(pages)}", f"JavaScript files fetched: {len(js_files)}", "", "## Discovered endpoints", ""]
    lines += [f"- `{_markdown(item['url'])}` — parameters: {', '.join(_markdown(p) for p in item['query_parameter_names']) or 'none observed'}" for item in result["endpoints"]]
    lines += ["", "## Forms (not submitted)", ""]
    lines += [f"- `{_markdown(item['action'])}` — {item['method']} — fields: {', '.join(_markdown(p) for p in item['fields']) or 'none'}" for item in forms]
    lines += ["", "## JavaScript files", ""]
    lines += [f"- `{_markdown(item['url'])}` — HTTP {item['status']}" for item in js_files]
    lines += ["", "## Collection errors", ""]
    lines += [f"- {_markdown(item['url'])}: {_markdown(item['error'])}" for item in errors] or ["- None reported"]
    (folder / "crawl.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result
