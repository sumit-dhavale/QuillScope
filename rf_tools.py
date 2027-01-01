"""Detect tools and distinguish installation from real ReconForge integration."""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import asdict, dataclass

@dataclass
class Tool:
    name: str
    binary: str
    available: bool
    status: str
    path: str | None = None
    version: str | None = None
    error: str | None = None

TOOLS = {
    "subfinder": ("subfinder", ["-version"], ["-h"]),
    "assetfinder": ("assetfinder", ["-h"], ["--help"]),
    "amass": ("amass", ["-version"], ["-h"]),
    "dnsx": ("dnsx", ["-version"], ["-h"]),
    "httpx": ("httpx", ["-version"], ["-h"]),
    "tlsx": ("tlsx", ["-version"], ["-h"]),
    "naabu": ("naabu", ["-version"], ["-h"]),
    "nmap": ("nmap", ["--version"], ["-h"]),
    "katana": ("katana", ["-version"], ["-h"]),
    "gau": ("gau", ["--help"], ["-h"]),
    "waybackurls": ("waybackurls", ["-h"], ["--help"]),
    "whatweb": ("whatweb", ["--version"], ["--help"]),
    "wafw00f": ("wafw00f", ["--version"], ["-h"]),
    "ffuf": ("ffuf", ["-V"], ["-h"]),
    "feroxbuster": ("feroxbuster", ["--version"], ["--help"]),
    "arjun": ("arjun", ["--version"], ["-h"]),
    "nuclei": ("nuclei", ["-version"], ["-h"]),
    "waymore": ("waymore", ["--version"], ["-h"]),
    "uro": ("uro", ["--version"], ["--help"]),
    "xnLinkFinder": ("xnLinkFinder", ["--version"], ["-h"]),
    "x8": ("x8", ["--version"], ["--help"]),
    "dnsx": ("dnsx", ["-version"], ["-h"]),
    "httpx": ("httpx", ["-version"], ["-h"]),
    "naabu": ("naabu", ["-version"], ["-h"]),
    "tlsx": ("tlsx", ["-version"], ["-h"]),
    "katana": ("katana", ["-version"], ["-h"]),
    "gau": ("gau", ["--help"], ["-h"]),
    "waybackurls": ("waybackurls", ["-h"], ["--help"]),
    "whatweb": ("whatweb", ["--version"], ["--help"]),
    "wafw00f": ("wafw00f", ["--version"], ["-h"]),
    "ffuf": ("ffuf", ["-V"], ["-h"]),
    "arjun": ("arjun", ["--version"], ["-h"]),
    "nuclei": ("nuclei", ["-version"], ["-h"]),
}

# Only tools with an implemented adapter are listed here. A tool being detected
# must never be presented as integrated or executed.
INTEGRATIONS = {
    "subfinder": "passive_recon",
    "assetfinder": "passive_recon",
    "amass": "passive_recon",
    "waymore": "historical_url_discovery",
    "feroxbuster": "content_discovery",
    "x8": "parameter_discovery",
    "nmap": "service_discovery",
    "dnsx": "dns_record_enumeration",
    "httpx": "http_probe",
    "naabu": "bounded_port_discovery",
    "tlsx": "tls_metadata",
    "katana": "bounded_web_crawl",
    "gau": "historical_url_collection",
    "waybackurls": "historical_url_collection",
    "whatweb": "technology_fingerprinting",
    "wafw00f": "waf_fingerprinting",
    "ffuf": "bounded_content_discovery",
    "arjun": "bounded_parameter_discovery",
    "nuclei": "safe_template_intelligence",
    "shodan": "external_intelligence_api",
    "censys": "external_intelligence_api",
}
NATIVE_MODULES = {
    "dns_resolution": "passive_recon",
    "http_baseline": "web_baseline",
    "same_origin_crawler": "same_origin_crawl",
    "tls_inspection": "tls_inspection",
    "tcp_reachability": "tcp_reachability",
    "url_normalization": "uro_adapter",
    "javascript_endpoint_extraction": "xnlinkfinder_adapter",
}

def _run_probe(path: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([path, *args], capture_output=True, text=True, timeout=8, check=False)

def inspect_tool(name: str, binary: str, version_args: list[str],
                 help_args: list[str] | None = None) -> Tool:
    path = shutil.which(binary)
    if not path:
        return Tool(name, binary, False, "UNAVAILABLE", error="not installed or not on PATH")
    attempts = [version_args]
    if help_args and help_args != version_args:
        attempts.append(help_args)
    errors = []
    for args in attempts:
        try:
            proc = _run_probe(path, args)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(str(exc))
            continue
        output = (proc.stdout + "\\n" + proc.stderr).strip()
        if proc.returncode not in (0, 1):
            errors.append(f"{' '.join(args)} exited {proc.returncode}")
            continue
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        summary = next((line for line in lines if not line.startswith(("Usage:", "usage:"))), None)
        summary = summary or "CLI responded; version not reported"
        warning = any(marker in output.lower() for marker in ("warning", "fallback", "not suitable", "unsupported"))
        return Tool(name, binary, True, "WARNING" if warning else "AVAILABLE",
                    path, summary[:240], "Compatibility warning reported by tool" if warning else None)
    return Tool(name, binary, False, "UNAVAILABLE", path,
                error="; ".join(errors) or "version/help probe failed")

def inventory() -> list[dict]:
    return [asdict(inspect_tool(name, binary, version_args, help_args))
            for name, (binary, version_args, help_args) in TOOLS.items()]

def integration_inventory(executed_tools: set[str] | None = None) -> list[dict]:
    """Return independent detected/integrated/executed states for every tool."""
    executed = executed_tools or set()
    detected = {row["name"]: row for row in inventory()}
    rows = []
    for name in list(TOOLS) + ["shodan", "censys"]:
        if name in detected:
            probe = detected[name]
            is_detected = bool(probe["available"])
            detection_status = probe["status"]
            version, path, error = probe["version"], probe["path"], probe["error"]
        elif name == "shodan":
            import os
            is_detected = bool(os.environ.get("SHODAN_API_KEY"))
            detection_status = "CONFIGURED" if is_detected else "NOT_CONFIGURED"
            version, path, error = None, None, None if is_detected else "SHODAN_API_KEY not set"
        else:
            import os
            is_detected = bool(os.environ.get("CENSYS_API_ID") and os.environ.get("CENSYS_API_SECRET"))
            detection_status = "CONFIGURED" if is_detected else "NOT_CONFIGURED"
            version, path, error = None, None, None if is_detected else "CENSYS_API_ID/CENSYS_API_SECRET not set"
        adapter = INTEGRATIONS.get(name)
        rows.append({
            "name": name, "detected": is_detected,
            "detection_status": detection_status,
            "integrated": adapter is not None, "adapter": adapter,
            "executed": name in executed, "version": version,
            "path": path, "error": error,
        })
    return rows
