"""Explicit-IP, explicit-port TCP reachability checks for scoped assessments."""
from __future__ import annotations
import json
import socket
from pathlib import Path
import rf_scope

def run_network(target: str, scope_file: str | Path, output: str | Path) -> dict:
    scope = rf_scope.load_scope(scope_file)
    rf_scope.authorize_url(target, scope)
    if not scope["network_addresses"] or not scope["network_ports"]:
        raise ValueError("Add explicitly authorised IPs and ports to network_addresses and network_ports in the scope file")
    results = []
    for address in scope["network_addresses"]:
        for port in scope["network_ports"]:
            try:
                with socket.create_connection((address, port), timeout=scope["network_timeout_seconds"]):
                    state, detail = "open", "TCP connection established"
            except socket.timeout:
                state, detail = "filtered_or_timeout", "Connection timed out"
            except ConnectionRefusedError:
                state, detail = "closed", "Connection refused"
            except OSError as exc:
                state, detail = "unreachable_or_filtered", f"{type(exc).__name__}: {exc}"
            results.append({"address": address, "port": port, "state": state, "detail": detail})
    result = {
        "schema_version": 1, "target": target, "mode": "explicit-scope-tcp-connect",
        "addresses": scope["network_addresses"], "ports": scope["network_ports"],
        "attempts": len(results), "results": results,
        "safety_note": "Only IP addresses and ports explicitly listed in the scope file were tested. TCP connect checks only; no service probes or exploit payloads were sent.",
    }
    folder = Path(output)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "network.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# ReconForge TCP reachability", "", f"Target: `{target}`", f"Attempts: {len(results)}", ""]
    lines += [f"- `{item['address']}:{item['port']}` — **{item['state']}** — {item['detail']}" for item in results]
    lines += ["", "> Explicit IP/port scope only. TCP connect checks; no service probes."]
    (folder / "network.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return result
