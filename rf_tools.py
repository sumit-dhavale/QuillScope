"""Detect supported security tools and report whether their CLI responds."""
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


# Prefer a real version flag where the tool supports one. Some tools (GAU,
# Assetfinder, Waybackurls and Python CLIs) expose help but no stable version flag.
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
}


def _run_probe(path: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [path, *args], capture_output=True, text=True, timeout=8, check=False
    )


def inspect_tool(name: str, binary: str, version_args: list[str],
                 help_args: list[str] | None = None) -> Tool:
    path = shutil.which(binary)
    if not path:
        return Tool(name, binary, False, "UNAVAILABLE",
                    error="not installed or not on PATH")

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

        output = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode not in (0, 1):
            errors.append(f"{' '.join(args)} exited {proc.returncode}")
            continue

        lines = [line.strip() for line in output.splitlines() if line.strip()]
        summary = next((line for line in lines
                        if not line.startswith(("Usage:", "usage:"))), None)
        summary = summary or (lines[0] if lines else "CLI responded; version not reported")
        warning_markers = ("warning", "fallback", "not suitable", "unsupported")
        warning = any(marker in output.lower() for marker in warning_markers)
        return Tool(
            name, binary, True, "WARNING" if warning else "AVAILABLE",
            path, summary[:240],
            "Compatibility warning reported by tool" if warning else None,
        )

    return Tool(
        name, binary, False, "UNAVAILABLE", path,
        error="; ".join(errors) or "version/help probe failed",
    )


def inventory() -> list[dict]:
    return [
        asdict(inspect_tool(name, binary, version_args, help_args))
        for name, (binary, version_args, help_args) in TOOLS.items()
    ]
