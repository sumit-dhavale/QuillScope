"""Single-command, scope-gated ReconForge assessment orchestration."""
from __future__ import annotations
import json
from pathlib import Path
from urllib.parse import urlsplit
import rf_scope
import rf_recon
import rf_discovery
import rf_web
import rf_crawl
import rf_tls
import rf_network
import rf_nmap
import rf_report


def run_assessment(target: str, scope_file: str | Path, output: str | Path,
                   active: bool = False, wordlist: str | Path | None = None) -> dict:
    """Run passive collection by default; add bounded checks only with active=True."""
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    parsed = urlsplit(target)
    domain = parsed.hostname
    if not domain:
        raise ValueError("Target must contain a hostname")
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    results, errors = [], []

    def execute(name, function, *args):
        try:
            value = function(*args)
            results.append({"module": name, "status": "completed"})
            return value
        except (ValueError, OSError, RuntimeError, KeyError, TypeError) as exc:
            errors.append({"module": name, "error": f"{type(exc).__name__}: {exc}"})
            results.append({"module": name, "status": "failed"})
            return None

    execute("passive_recon", rf_recon.run_passive, domain, folder)
    scoped_hosts = {urlsplit(origin).hostname for origin in scope["origins"]}
    if domain in scoped_hosts:
        execute("waymore", rf_discovery.run_waymore, domain, scope_file, folder)
    else:
        results.append({"module": "waymore", "status": "skipped",
                        "reason": "target hostname is not an exact hostname in scope origins"})

    if active:
        execute("web_baseline", rf_web.run_web, target, scope_file, folder)
        execute("same_origin_crawl", rf_crawl.run_crawl, target, scope_file, folder)
        if parsed.scheme == "https":
            execute("tls_inspection", rf_tls.run_tls, target, scope_file, folder)
        else:
            results.append({"module": "tls_inspection", "status": "skipped",
                            "reason": "TLS inspection requires an HTTPS target"})
        if scope["network_addresses"] and scope["network_ports"]:
            execute("tcp_reachability", rf_network.run_network, target, scope_file, folder)
            execute("nmap_service_discovery", rf_nmap.run_nmap, target, scope_file, folder)
        else:
            results.append({"module": "network_and_nmap", "status": "skipped",
                            "reason": "scope has no explicit network_addresses and network_ports"})
        execute("feroxbuster", rf_discovery.run_feroxbuster, target, scope_file, folder)
        if wordlist is not None:
            execute("x8", rf_discovery.run_x8, target, wordlist, scope_file, folder)
        else:
            results.append({"module": "x8", "status": "skipped",
                            "reason": "provide --wordlist to enable active parameter discovery"})

    report = execute("assessment_report", rf_report.build_assessment, folder)
    summary = {
        "schema_version": 1, "target": target, "active_mode": bool(active),
        "modules": results, "errors": errors,
        "note": "Automated output is reconnaissance evidence, not confirmed vulnerabilities. Verify authorisation and manually validate findings.",
        "report_generated": report is not None,
    }
    (folder / "run.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
