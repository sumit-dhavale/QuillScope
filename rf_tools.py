"""Detect local security tools without assuming their presence."""
from __future__ import annotations
import shutil
import subprocess
from dataclasses import asdict, dataclass

@dataclass
class Tool:
    name: str
    binary: str
    available: bool
    path: str | None = None
    version: str | None = None
    error: str | None = None

TOOLS = {
    "subfinder": ("subfinder", ["-version"]), "assetfinder": ("assetfinder", ["-h"]),
    "amass": ("amass", ["-version"]), "dnsx": ("dnsx", ["-version"]),
    "httpx": ("httpx", ["-version"]), "tlsx": ("tlsx", ["-version"]),
    "naabu": ("naabu", ["-version"]), "nmap": ("nmap", ["--version"]),
    "katana": ("katana", ["-version"]), "gau": ("gau", ["-version"]),
    "waybackurls": ("waybackurls", ["-h"]), "whatweb": ("whatweb", ["--version"]),
    "wafw00f": ("wafw00f", ["--version"]), "ffuf": ("ffuf", ["-V"]),
    "feroxbuster": ("feroxbuster", ["--version"]), "arjun": ("arjun", ["--version"]),
    "nuclei": ("nuclei", ["-version"]),
}

def inspect_tool(name: str, binary: str, args: list[str]) -> Tool:
    path = shutil.which(binary)
    if not path:
        return Tool(name, binary, False, error="not installed or not on PATH")
    try:
        proc = subprocess.run([path, *args], capture_output=True, text=True, timeout=5, check=False)
        output = (proc.stdout + "\n" + proc.stderr).strip()
        version = next((line.strip() for line in output.splitlines() if line.strip()), None)
        return Tool(name, binary, True, path, version or "version not reported",
                    None if proc.returncode in (0, 1) else f"version command exit {proc.returncode}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Tool(name, binary, True, path, error=str(exc))

def inventory() -> list[dict]:
    return [asdict(inspect_tool(name, binary, args)) for name, (binary, args) in TOOLS.items()]
