"""Low-rate Nmap service discovery restricted to explicit scope IPs and ports."""
from __future__ import annotations
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
import rf_scope

def run_nmap(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    addresses = scope["network_addresses"]
    ports = scope["network_ports"]
    if not addresses or not ports:
        raise ValueError("Add explicitly authorised IPs and ports to network_addresses and network_ports in the scope file")
    binary = shutil.which("nmap")
    result = {
        "schema_version": 1, "target": target, "mode": "scoped-nmap-service-discovery",
        "addresses": addresses, "ports": ports, "status": "not_started",
        "services": [], "errors": [],
        "safety_note": "Nmap TCP connect and light service-version detection only. No NSE scripts, vulnerability scripts, UDP scan or unrestricted port range.",
    }
    if not binary:
        result["status"] = "unavailable"
        result["errors"].append("nmap is not installed or not on PATH")
    else:
        command = [
            binary, "-sT", "-sV", "--version-light", "-Pn", "-n", "-T2",
            "--max-retries", "1", "--host-timeout", "180s",
            "-p", ",".join(str(port) for port in ports), "-oX", "-", *addresses,
        ]
        timeout = min(300, max(60, len(addresses) * len(ports) * scope["network_timeout_seconds"] * 2))
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
            if completed.returncode not in (0, 1):
                result["status"] = "failed"
                result["errors"].append(f"nmap exited {completed.returncode}: {completed.stderr[-1000:]}")
            else:
                root = ET.fromstring(completed.stdout)
                for host in root.findall("host"):
                    address_node = host.find("address")
                    address = address_node.get("addr") if address_node is not None else "unknown"
                    for port_node in host.findall("./ports/port"):
                        state_node = port_node.find("state")
                        service_node = port_node.find("service")
                        result["services"].append({
                            "address": address,
                            "protocol": port_node.get("protocol"),
                            "port": int(port_node.get("portid", "0")),
                            "state": state_node.get("state") if state_node is not None else "unknown",
                            "service": service_node.get("name") if service_node is not None else None,
                            "product": service_node.get("product") if service_node is not None else None,
                            "version": service_node.get("version") if service_node is not None else None,
                            "tunnel": service_node.get("tunnel") if service_node is not None else None,
                        })
                result["status"] = "completed"
                if completed.stderr.strip():
                    result["errors"].append(completed.stderr[-1000:])
        except (OSError, subprocess.TimeoutExpired, ET.ParseError) as exc:
            result["status"] = "failed"
            result["errors"].append(f"{type(exc).__name__}: {exc}")
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "nmap.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# ReconForge scoped Nmap service discovery", "", f"Target: `{target}`", f"Status: **{result['status']}**", f"Scope: {len(addresses)} IPs, {len(ports)} TCP ports", ""]
    lines += [f"- `{item['address']}:{item['port']}/{item['protocol']}` — {item['state']} — {item['service'] or 'unknown'} {item['product'] or ''} {item['version'] or ''}".rstrip() for item in result["services"]] or ["- No service records returned."]
    lines += ["", "## Errors", ""] + [f"- {error}" for error in result["errors"]] if result["errors"] else ["", "## Errors", "", "- None"]
    lines += ["", "> TCP connect and light service detection only; no NSE scripts."]
    (folder / "nmap.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result
