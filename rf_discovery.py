"""Scope-aware adapters for URL discovery and bounded content/parameter discovery."""
from __future__ import annotations

import json
import itertools
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import rf_scope


def _run(binary: str, args: list[str], timeout: int, stdin: str | None = None):
    path = shutil.which(binary)
    if not path:
        raise ValueError(f"{binary} is not installed or not on PATH")
    try:
        proc = subprocess.run(
            [path, *args], input=stdin, capture_output=True, text=True,
            timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{binary} timed out after {timeout}s") from exc
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout)[-500:]
        raise ValueError(f"{binary} exited {proc.returncode}: {detail}")
    return proc


def _safe_url_line(line: str, scope: dict) -> str | None:
    value = line.strip()
    if not value:
        return None
    try:
        rf_scope.authorize_url(value, scope, allow_query=True)
    except ValueError:
        return None
    parsed = urlsplit(value)
    # Never persist archived query values, which may contain tokens or PII.
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))


def _write_result(folder: Path, name: str, target: str, urls: list[str],
                  errors: list[str] | None = None) -> dict:
    folder.mkdir(parents=True, exist_ok=True)
    result = {
        "schema_version": 1, "target": target, "mode": name,
        "urls": sorted(set(urls)), "count": len(set(urls)),
        "errors": errors or [],
        "safety_note": "Only exact scope origins are retained. Query strings and their values are omitted.",
    }
    (folder / f"{name}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (folder / f"{name}.txt").write_text("\n".join(result["urls"]) + ("\n" if urls else ""), encoding="utf-8")
    return result


def run_waymore(domain: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    hosts = {urlsplit(item).hostname for item in scope["origins"]}
    if domain.lower().rstrip(".") not in hosts:
        raise ValueError("waymore domain must exactly match a hostname in the scope manifest")
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    raw_file = folder / "waymore-raw.txt"
    proc = _run("waymore", ["-i", domain, "-mode", "U", "-oU", str(raw_file), "-l", "1000"],
                timeout=180)
    raw = raw_file.read_text(encoding="utf-8", errors="replace") if raw_file.exists() else proc.stdout
    urls = [safe for line in raw.splitlines() if (safe := _safe_url_line(line, scope))]
    raw_file.unlink(missing_ok=True)
    result = _write_result(folder, "waymore", domain, urls)
    return result


def run_uro(input_file: str | Path, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    source = Path(input_file)
    if not source.is_file() or source.is_symlink():
        raise ValueError("uro input must be an existing regular file")
    candidates = [safe for line in source.read_text(encoding="utf-8", errors="replace").splitlines()
                  if (safe := _safe_url_line(line, scope))]
    proc = _run("uro", [], timeout=30, stdin="\n".join(candidates) + "\n")
    urls = [safe for line in proc.stdout.splitlines() if (safe := _safe_url_line(line, scope))]
    return _write_result(Path(output), "uro", ",".join(scope["origins"]), urls)


def run_xnlinkfinder(input_file: str | Path, scope_file: str | Path,
                     output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    source = Path(input_file)
    if not source.exists() or source.is_symlink():
        raise ValueError("xnLinkFinder input must be an existing local file or directory")
    if source.is_dir() and any(p.is_symlink() for p in source.rglob("*")):
        raise ValueError("xnLinkFinder input directory must not contain symlinks")
    if len(scope["origins"]) != 1:
        raise ValueError("xnLinkFinder currently requires exactly one scoped origin for safe relative-URL prefixing")
    dest = Path(output)
    dest.mkdir(parents=True, exist_ok=True)
    raw_file = dest / "xnlinkfinder-raw.txt"
    _run("xnLinkFinder", ["-i", str(source), "-o", str(raw_file), "-ow",
                          "-sp", scope["origins"][0]], timeout=120)
    raw = raw_file.read_text(encoding="utf-8", errors="replace") if raw_file.exists() else ""
    urls = [safe for line in raw.splitlines() if (safe := _safe_url_line(line, scope))]
    raw_file.unlink(missing_ok=True)
    return _write_result(dest, "xnlinkfinder", scope["origins"][0], urls)


def run_x8(target: str, wordlist: str | Path, scope_file: str | Path,
           output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    source = Path(wordlist)
    if not source.is_file() or source.is_symlink():
        raise ValueError("x8 requires an existing regular parameter wordlist")
    words = [line.strip() for line in source.read_text(encoding="utf-8", errors="replace").splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    # Hard cap input size and concurrency. x8 does active HTTP requests.
    words = words[:100]
    if not words:
        raise ValueError("x8 wordlist contains no usable parameter names")
    # x8 opens its output path before ReconForge can read it, so create the
    # destination directory before launching the subprocess.
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="reconforge-x8-") as td:
        limited = Path(td) / "parameters.txt"
        limited.write_text("\n".join(words) + "\n", encoding="utf-8")
        proc = _run("x8", [
            "-u", target, "-w", str(limited), "-c", "1", "-W", "1",
            "-d", "250", "--timeout", str(scope["timeout_seconds"]),
            "--learn-requests", "1", "-m", "100", "-o", str(Path(output) / "x8-raw.txt"),
            "--disable-colors", "--disable-progress-bar",
        ], timeout=180)
    raw_file = folder / "x8-raw.txt"
    raw = raw_file.read_text(encoding="utf-8", errors="replace") if raw_file.exists() else proc.stdout
    # Keep findings as redacted lines; raw query values and response bodies are not stored.
    findings = [line.strip()[:500] for line in raw.splitlines()
                if line.strip() and ("found" in line.lower() or "parameter" in line.lower())]
    raw_file.unlink(missing_ok=True)
    result = {
        "schema_version": 1, "target": target, "mode": "x8",
        "wordlist_entries": len(words), "findings_summary": findings,
        "safety_note": "Exact-origin target validation; one worker, 250ms delay, 100-parameter cap, no redirect-follow flag. Active requests were sent.",
    }
    (folder / "x8.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def run_feroxbuster(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    raw_file = folder / "feroxbuster-raw.jsonl"
    args = [
        "-u", target, "--json", "--silent", "--threads", "2",
        "--scan-limit", "1", "--rate-limit", "2",
        "--time-limit", "60s", "--timeout", str(scope["timeout_seconds"]),
        "--no-state", "-o", str(raw_file),
    ]
    if scope["max_depth"] == 0:
        args.append("--no-recursion")
    else:
        args.extend(["--depth", str(scope["max_depth"])])
    _run("feroxbuster", args, timeout=75)
    raw_output = raw_file.read_text(encoding="utf-8", errors="replace") if raw_file.exists() else ""
    findings = []
    errors = []
    for line in raw_output.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = row.get("url") or row.get("input")
        if isinstance(url, str):
            safe = _safe_url_line(url, scope)
            if safe:
                findings.append({
                    "url": safe, "status": row.get("status"),
                    "content_length": row.get("content_length"),
                    "type": row.get("type"),
                })
    raw_file.unlink(missing_ok=True)
    result = {
        "schema_version": 1, "target": target, "mode": "feroxbuster",
        "findings": findings, "count": len(findings),
        "limits": {"threads": 2, "scan_limit": 1, "rate_per_second": 2, "time_limit_seconds": 60,
                   "depth": scope["max_depth"], "redirects": "not enabled"},
        "safety_note": "Exact-origin target validation; low request rate and bounded duration/depth. Review server-side scope before use.",
    }
    (folder / "feroxbuster.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
