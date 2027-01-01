"""Additional scoped ReconForge adapters for DNS, HTTP, crawling and intelligence."""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import rf_scope


def _run(binary: str, args: list[str], timeout: int = 120, stdin: str | None = None):
    path = shutil.which(binary)
    if not path:
        raise ValueError(f"{binary} is not installed or not on PATH")
    try:
        proc = subprocess.run([path, *args], input=stdin, capture_output=True,
                              text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{binary} timed out after {timeout}s") from exc
    if proc.returncode not in (0, 1):
        raise ValueError(f"{binary} exited {proc.returncode}: {(proc.stderr or proc.stdout)[-800:]}")
    return proc


def _save(folder: str | Path, name: str, target: str, data: dict) -> dict:
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    result = {"schema_version": 1, "tool": name, "target": target, **data}
    (out / f"{name}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def _url(target: str, scope_file: str | Path) -> tuple[dict, str]:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    return scope, target


def run_dnsx(target: str, output: str | Path) -> dict:
    domain = urlsplit(target).hostname or target
    proc = _run("dnsx", ["-silent", "-a", "-aaaa", "-cname", "-resp"], 90, domain + "\\n")
    return _save(output, "dnsx", domain, {"records": proc.stdout.splitlines(), "record_count": len(proc.stdout.splitlines())})


def run_httpx(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("httpx", ["-silent", "-status-code", "-title", "-tech-detect",
                          "-content-type", "-follow-redirects", "-maxr", "1",
                          "-timeout", str(scope["timeout_seconds"])], 45, target + "\\n")
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    return _save(output, "httpx", target, {"results": lines, "count": len(lines),
                    "note": "Only the exact explicitly scoped target URL was supplied."})


def run_tlsx(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    host = urlsplit(target).hostname
    port = urlsplit(target).port or (443 if urlsplit(target).scheme == "https" else 80)
    if port != 443:
        raise ValueError("tlsx adapter currently runs only against the HTTPS default port 443")
    proc = _run("tlsx", ["-silent", "-san", "-cn", "-so", "-resp"], 45, host + "\\n")
    return _save(output, "tlsx", target, {"certificates": proc.stdout.splitlines(),
                    "count": len(proc.stdout.splitlines())})


def run_naabu(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    host = urlsplit(target).hostname
    addresses = scope["network_addresses"]
    ports = scope["network_ports"]
    if not addresses or not ports:
        raise ValueError("Naabu requires explicit network_addresses and network_ports in scope")
    if host not in {urlsplit(o).hostname for o in scope["origins"]}:
        raise ValueError("Target hostname is not an exact scoped origin")
    proc = _run("naabu", ["-silent", "-host", ",".join(addresses), "-p",
                          ",".join(map(str, ports)), "-rate", "10", "-retries", "1",
                          "-timeout", str(scope["network_timeout_seconds"] * 1000)], 90)
    return _save(output, "naabu", target, {"open_ports": proc.stdout.splitlines(),
                    "count": len(proc.stdout.splitlines()), "scope_addresses": addresses, "scope_ports": ports})


def run_katana(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("katana", ["-u", target, "-silent", "-json", "-d", str(scope["max_depth"]),
                          "-c", "2", "-rl", "2", "-timeout", str(scope["timeout_seconds"]),
                          "-fs", "fqdn"], 120)
    rows = []
    for line in proc.stdout.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        found = row.get("request", {}).get("endpoint") or row.get("url")
        if isinstance(found, str):
            try:
                rf_scope.authorize_url(found, scope, allow_query=True)
                p = urlsplit(found)
                rows.append(p._replace(query="", fragment="").geturl())
            except ValueError:
                continue
    return _save(output, "katana", target, {"endpoints": sorted(set(rows)), "count": len(set(rows)),
                    "limits": {"depth": scope["max_depth"], "rate_per_second": 2, "concurrency": 2}})


def _archive(binary: str, target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    domain = urlsplit(target).hostname
    proc = _run(binary, ["--subs", domain] if binary == "gau" else [], 120,
                 None if binary == "gau" else domain + "\\n")
    urls = set()
    for line in proc.stdout.splitlines():
        try:
            rf_scope.authorize_url(line.strip(), scope, allow_query=True)
            p = urlsplit(line.strip())
            urls.add(p._replace(query="", fragment="").geturl())
        except ValueError:
            continue
    return _save(output, binary, target, {"urls": sorted(urls), "count": len(urls),
                    "note": "Only exact-origin archive URLs retained; query strings removed."})


def run_gau(target: str, scope_file: str | Path, output: str | Path) -> dict:
    return _archive("gau", target, scope_file, output)


def run_waybackurls(target: str, scope_file: str | Path, output: str | Path) -> dict:
    return _archive("waybackurls", target, scope_file, output)


def run_whatweb(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("whatweb", ["--color=never", "--no-errors", "--log-json=-", "--max-threads=1",
                            "--wait=1", target], 60)
    return _save(output, "whatweb", target, {"observations": proc.stdout.splitlines()})


def run_wafw00f(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("wafw00f", ["-a", "-o", "-", target], 60)
    return _save(output, "wafw00f", target, {"observations": proc.stdout.splitlines()})


def run_ffuf(target: str, wordlist: str | Path | None, scope_file: str | Path,
             output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    if wordlist is None or not Path(wordlist).is_file() or Path(wordlist).is_symlink():
        raise ValueError("ffuf requires an existing regular local wordlist via --wordlist")
    proc = _run("ffuf", ["-u", target.rstrip("/") + "/FUZZ", "-w", str(wordlist),
                         "-of", "json", "-o", str(Path(output) / "ffuf-raw.json"),
                         "-mc", "all", "-fc", "404", "-t", "2", "-rate", "2",
                         "-maxtime", "60", "-timeout", str(scope["timeout_seconds"]),
                         "-noninteractive"], 75)
    raw = Path(output) / "ffuf-raw.json"
    data = json.loads(raw.read_text(encoding="utf-8")) if raw.exists() else {}
    raw.unlink(missing_ok=True)
    results = []
    for row in data.get("results", []):
        found = row.get("url")
        if isinstance(found, str):
            try:
                rf_scope.authorize_url(found, scope)
                results.append({"url": found, "status": row.get("status"), "length": row.get("length")})
            except ValueError:
                continue
    return _save(output, "ffuf", target, {"results": results, "count": len(results),
                    "limits": {"threads": 2, "rate_per_second": 2, "max_runtime_seconds": 60}})


def run_arjun(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("arjun", ["-u", target, "-oJ", str(Path(output) / "arjun-raw.json"),
                          "--stable", "-t", "2", "-T", str(scope["timeout_seconds"]),
                          "--rate-limit", "2"], 90)
    raw = Path(output) / "arjun-raw.json"
    data = json.loads(raw.read_text(encoding="utf-8")) if raw.exists() else {}
    raw.unlink(missing_ok=True)
    # Parameter names only; do not preserve discovered values.
    params = data.get(target, []) if isinstance(data, dict) else []
    return _save(output, "arjun", target, {"parameter_names": sorted(set(map(str, params))),
                    "count": len(set(map(str, params))),
                    "note": "Parameter names only; request values are not persisted."})


def run_nuclei(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope, target = _url(target, scope_file)
    proc = _run("nuclei", ["-u", target, "-jsonl", "-silent", "-tags", "misconfig,exposure",
                           "-severity", "info,low,medium", "-rl", "2", "-c", "2",
                           "-timeout", str(scope["timeout_seconds"]), "-retries", "0",
                           "-no-interactsh"], 120)
    rows = []
    for line in proc.stdout.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = row.get("info", {})
        rows.append({"template_id": row.get("template-id"), "name": info.get("name"),
                     "severity": info.get("severity"), "matched_at": row.get("matched-at"),
                     "type": row.get("type"), "matcher_name": row.get("matcher-name")})
    return _save(output, "nuclei", target, {"observations": rows, "count": len(rows),
                    "classification": "Unvalidated template matches; manually verify before reporting."})


def _api_json(url: str, headers: dict, timeout: int = 20, body: dict | None = None) -> dict:
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=payload, headers=headers, method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read(2_000_000).decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise ValueError(f"External intelligence API request failed: {type(exc).__name__}: {exc}") from exc


def run_shodan(target: str, output: str | Path) -> dict:
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        raise ValueError("Set SHODAN_API_KEY to enable Shodan enrichment")
    host = urlsplit(target).hostname or target
    query = urllib.parse.urlencode({"key": key})
    data = _api_json(f"https://api.shodan.io/dns/resolve?hostnames={urllib.parse.quote(host)}&{query}", {})
    # Never store the API key or request URL.
    return _save(output, "shodan", host, {"dns_resolution": data, "credential_source": "SHODAN_API_KEY"})


def run_censys(target: str, output: str | Path) -> dict:
    uid, secret = os.environ.get("CENSYS_API_ID"), os.environ.get("CENSYS_API_SECRET")
    if not uid or not secret:
        raise ValueError("Set CENSYS_API_ID and CENSYS_API_SECRET to enable Censys enrichment")
    host = urlsplit(target).hostname or target
    token = base64.b64encode(f"{uid}:{secret}".encode()).decode()
    data = _api_json("https://api.platform.censys.io/v3/global/search/query",
                     {"Authorization": f"Basic {token}", "Content-Type": "application/json"},
                     body={"q": host, "per_page": 5})
    # API credentials are never included in the output. Query response may be limited by provider access.
    return _save(output, "censys", host, {"response": data, "credential_source": "CENSYS_API_ID/CENSYS_API_SECRET",
                    "note": "Provider API response retained; validate host association before using as target evidence."})
