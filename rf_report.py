"""Combine ReconForge evidence files into a review-ready assessment summary."""
from __future__ import annotations
import html
import json
from pathlib import Path
from urllib.parse import urlsplit

def _load(folder: Path, filename: str):
    path = folder / filename
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Unsupported evidence path: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read {filename}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Invalid evidence structure in {filename}")
    return data

def _md(value) -> str:
    return str(value).replace("\\", "\\\\").replace("`", "\\`").replace("|", "\\|").replace("\n", " ").replace("\r", " ")

def _target_host(value: str) -> str:
    parsed = urlsplit(value)
    return (parsed.hostname or value).lower().rstrip(".")

def build_assessment(folder: str | Path) -> dict:
    root = Path(folder)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Assessment path must be an existing, non-symlink directory")
    recon = _load(root, "recon.json")
    web = _load(root, "web.json")
    crawl = _load(root, "crawl.json")
    tls = _load(root, "tls.json")
    network = _load(root, "network.json")
    nmap = _load(root, "nmap.json")
    if not any((recon, web, crawl, tls, network, nmap)):
        raise ValueError("No ReconForge evidence found in assessment directory")
    sources = (web, crawl, tls, network, nmap, recon)
    targets = [item.get("target") for item in sources if item and item.get("target")]
    if len({_target_host(value) for value in targets}) > 1:
        raise ValueError("Evidence files refer to different target hosts; combine only matching assessment data")
    observations = web.get("observations", []) if web else []
    endpoints = crawl.get("endpoints", []) if crawl else []
    pages = crawl.get("pages", []) if crawl else []
    assets = recon.get("subdomains", []) if recon else []
    result = {
        "schema_version": 1,
        "target": targets[0] if targets else "Unknown target",
        "sources_present": [name for name, item in (("recon.json", recon), ("web.json", web), ("crawl.json", crawl), ("tls.json", tls), ("network.json", network), ("nmap.json", nmap)) if item],
        "summary": {
            "discovered_hostnames": len(assets),
            "http_checks": len(web.get("checks", [])) if web else 0,
            "crawled_pages": len(pages),
            "javascript_files": len(crawl.get("javascript_files", [])) if crawl else 0,
            "endpoints": len(endpoints),
            "forms": len(crawl.get("forms", [])) if crawl else 0,
            "tls_inspected": int(bool(tls)),
            "network_attempts": network.get("attempts", 0) if network else 0,
            "nmap_services": len(nmap.get("services", [])) if nmap else 0,
            "automated_observations": len(observations),
        },
        "assets": assets,
        "endpoints": endpoints,
        "forms": crawl.get("forms", []) if crawl else [],
        "tls": tls,
        "network": network,
        "nmap": nmap,
        "observations": observations,
        "source_errors": {
            "passive_recon": recon.get("errors", {}) if recon else {},
            "web": [row for row in web.get("checks", []) if "error" in row] if web else [],
            "crawl": crawl.get("errors", []) if crawl else [],
            "tls": tls.get("error") if tls else None,
            "nmap": nmap.get("errors", []) if nmap else [],
        },
        "classification_note": "Automated observations are not confirmed vulnerabilities. Validate exploitability, business impact and affected assets before assigning severity or reporting a security finding.",
    }
    (root / "assessment.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# ReconForge assessment summary", "", f"**Target:** `{_md(result['target'])}`", "", "## Coverage", "", "| Evidence type | Count |", "|---|---:|"]
    lines += [f"| {key.replace('_', ' ').title()} | {value} |" for key, value in result["summary"].items()]
    lines += ["", "## Discovered hostnames", ""]
    lines += [f"- `{_md(item)}`" for item in assets] or ["- No passive hostname inventory included."]
    lines += ["", "## Endpoints", ""]
    lines += [f"- `{_md(item.get('url', ''))}` — query parameters: {', '.join(_md(p) for p in item.get('query_parameter_names', [])) or 'none observed'}" for item in endpoints] or ["- No crawl endpoint inventory included."]
    lines += ["", "## Forms", ""]
    lines += [f"- `{_md(item.get('action', ''))}` — {item.get('method', 'UNKNOWN')} — fields: {', '.join(_md(p) for p in item.get('fields', [])) or 'none'}" for item in result["forms"]] or ["- No forms discovered."]
    lines += ["", "## TLS", ""]
    if tls:
        lines += [f"- Certificate verification: {tls.get('verification', 'unknown')}", f"- TLS version: {(tls.get('session') or {}).get('tls_version', 'not available')}", f"- Certificate expiry: {(tls.get('certificate') or {}).get('not_after', 'not available')}"]
        if tls.get("error"):
            lines.append(f"- Error: {_md(tls['error'])}")
    else:
        lines.append("- No TLS inspection included.")
    lines += ["", "## Network reachability", ""]
    lines += [f"- `{item['address']}:{item['port']}` — {item['state']}" for item in (network or {}).get("results", [])] or ["- No TCP reachability checks included."]
    lines += ["", "## Nmap services", ""]
    lines += [f"- `{item['address']}:{item['port']}/{item['protocol']}` — {item['state']} — {item.get('service') or 'unknown'} {item.get('product') or ''} {item.get('version') or ''}".rstrip() for item in (nmap or {}).get("services", [])] or ["- No Nmap service inventory included."]
    lines += ["", "## Automated configuration observations", ""]
    if observations:
        for item in observations:
            lines += [f"### {_md(item.get('title', 'Observation'))}", f"- Severity label: {_md(item.get('severity', 'informational'))}", f"- Evidence: {_md(item.get('evidence', ''))}", f"- Remediation: {_md(item.get('remediation', ''))}", f"- URL: `{_md(item.get('url', ''))}`", ""]
    else:
        lines.append("- No automated observations were recorded.")
    lines += ["", "## Collection errors", ""]
    errors = result["source_errors"]
    if not any(errors.values()):
        lines.append("- None recorded.")
    else:
        lines += [f"- {name}: {json.dumps(value, ensure_ascii=False)}" for name, value in errors.items() if value]
    lines += ["", "> " + result["classification_note"]]
    (root / "assessment.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    page = "<!doctype html><meta charset=\"utf-8\"><title>ReconForge assessment</title><style>body{max-width:70rem;margin:3rem auto;padding:0 1rem;font:16px system-ui;color:#193449}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>ReconForge assessment summary</h1><p><b>Target:</b> " + html.escape(str(result["target"])) + "</p><h2>Summary</h2><pre>" + html.escape(json.dumps(result["summary"], indent=2)) + "</pre><h2>Observations</h2><pre>" + html.escape(json.dumps(observations, indent=2)) + "</pre><h2>Endpoints</h2><pre>" + html.escape(json.dumps(endpoints, indent=2)) + "</pre><h2>TLS</h2><pre>" + html.escape(json.dumps(tls, indent=2)) + "</pre><h2>Network</h2><pre>" + html.escape(json.dumps(network, indent=2)) + "</pre><h2>Nmap</h2><pre>" + html.escape(json.dumps(nmap, indent=2)) + "</pre><p>" + html.escape(result["classification_note"]) + "</p>"
    (root / "assessment.html").write_text(page, encoding="utf-8")
    return result
