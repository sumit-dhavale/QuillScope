"""Passive reconnaissance adapters. This module never probes target services."""
from __future__ import annotations
import concurrent.futures
import json
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2:
        raise ValueError("Target must be a fully-qualified DNS domain (for example example.com)")
    for label in labels:
        if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-":
            raise ValueError("Target must be a fully-qualified DNS domain (for example example.com)")
        if any(not (ch.isascii() and (ch.isalnum() or ch == "-")) for ch in label):
            raise ValueError("Target must be a fully-qualified DNS domain (for example example.com)")
    if not labels[-1].isalpha() or len(labels[-1]) < 2:
        raise ValueError("Target must be a fully-qualified DNS domain (for example example.com)")
    return value

def _command(binary: str, args: list[str], timeout: int = 120) -> tuple[list[str], str | None]:
    path = shutil.which(binary)
    if not path:
        return [], f"{binary}: not installed"
    try:
        result = subprocess.run([path, *args], capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode not in (0, 1):
            return [], f"{binary}: exited {result.returncode}: {result.stderr[-500:]}"
        return [line.strip() for line in result.stdout.splitlines() if line.strip()], None
    except subprocess.TimeoutExpired:
        return [], f"{binary}: timed out after {timeout}s"
    except OSError as exc:
        return [], f"{binary}: {exc}"

def _crtsh(domain: str, timeout: int = 20) -> tuple[list[str], str | None]:
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    request = urllib.request.Request(url, headers={"User-Agent": "ReconForge/0.1 (passive asset inventory)"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            rows = json.loads(response.read(5_000_000).decode("utf-8"))
        names = []
        for row in rows:
            names.extend(str(row.get("name_value", "")).splitlines())
        return names, None
    except Exception as exc:
        return [], f"crt.sh: {type(exc).__name__}: {exc}"

def _dns(domain: str) -> dict:
    import socket
    try:
        addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(domain, None)})
        return {"hostname": domain, "addresses": addresses, "error": None}
    except OSError as exc:
        return {"hostname": domain, "addresses": [], "error": str(exc)}

def run_passive(target: str, output: Path, timeout: int = 120) -> dict:
    domain = normalize_domain(target)
    output.mkdir(parents=True, exist_ok=True)
    raw_dir = output / "raw"
    raw_dir.mkdir(exist_ok=True)
    jobs = {
        "subfinder": lambda: _command("subfinder", ["-silent", "-d", domain], timeout),
        "assetfinder": lambda: _command("assetfinder", ["--subs-only", domain], timeout),
        "amass": lambda: _command("amass", ["enum", "-passive", "-d", domain], timeout),
        "crtsh": lambda: _crtsh(domain),
    }
    assets, errors, raw = {domain}, {}, {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(fn): name for name, fn in jobs.items()}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                lines, error = future.result()
            except Exception as exc:
                lines, error = [], f"{type(exc).__name__}: {exc}"
            raw[name] = lines
            if error:
                errors[name] = error
            for line in lines:
                candidate = line.strip().lower().lstrip("*.").rstrip(".")
                if (candidate == domain or candidate.endswith("." + domain)) and DOMAIN_RE.fullmatch(candidate):
                    assets.add(candidate)
    for name, lines in raw.items():
        (raw_dir / f"{name}.txt").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        resolved = list(pool.map(_dns, sorted(assets)))
    result = {
        "schema_version": 1, "target": domain, "mode": "passive",
        "authorization_note": "Passive collection and DNS lookups only; no service ports or web paths were probed.",
        "subdomains": sorted(assets), "dns": resolved, "errors": errors,
        "sources": {name: len(lines) for name, lines in raw.items()},
    }
    (output / "recon.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    md = [f"# ReconForge passive reconnaissance", f"Target: `{domain}`", f"Discovered hostnames: {len(assets)}", ""] 
    md += [f"- `{host}`" for host in sorted(assets)]
    md += ["", "## DNS resolution", ""] + [f"- `{row['hostname']}`: {', '.join(row['addresses']) or 'no address'}" for row in resolved]
    md += ["", "## Collection errors", ""] + ([f"- {key}: {val}" for key, val in errors.items()] or ["- None reported"])
    (output / "recon.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return result
