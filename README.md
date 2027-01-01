# ReconForge

**Prepared by Sam** · Modular reconnaissance, web assessment and evidence management for Parrot OS, Kali Linux and Debian.

ReconForge combines local package inventory, analyst-evidence review, security-tool discovery, passive domain intelligence, scoped HTTP checks, bounded crawling, TLS inspection, explicit TCP reachability checks, Nmap service discovery and consolidated reporting.

## Install

```sh
git clone https://github.com/sumit-dhavale/QuillScope.git "$HOME/ReconForge"
cd "$HOME/ReconForge"
sh install.sh
```

The default `main` branch contains the complete ReconForge CLI. The installer builds a self-contained Python zip application at `~/.local/bin/reconforge`. Python 3.9+ and `dpkg-query` are required for the retained inventory command. After installation, run `reconforge --help` to see all available actions and options.

## Commands

### Local package inventory

```sh
reconforge inventory
```

Writes private JSON and CSV data plus HTML and Markdown reports under `~/.local/share/reconforge`.

### Security tool discovery

```sh
reconforge --check-tools
reconforge --list-modules
```

The registry probes each supported CLI with tool-specific version/help arguments and reports `AVAILABLE`, `WARNING` or `UNAVAILABLE`. The registry includes Subfinder, Assetfinder, Amass, dnsx, httpx, tlsx, naabu, Nmap, Katana, GAU, Waybackurls, WhatWeb, WAFW00F, ffuf, Feroxbuster, Arjun, Nuclei, waymore, uro, xnLinkFinder and x8. Detection confirms that a binary responds to a basic CLI probe; it does not mean every listed tool is already wired into an assessment workflow. Feroxbuster is detected but its execution adapter, like the adapters for waymore, uro, xnLinkFinder and x8, is being added separately.

### Passive reconnaissance

```sh
reconforge -t staging.example.com
```

Uses available Subfinder, Assetfinder and Amass passive enumeration adapters plus crt.sh, then deduplicates hostnames, filters results to the requested DNS suffix, resolves names and saves raw source output with JSON/Markdown reports. This mode does not probe HTTP services or ports.

### Scoped web baseline

```sh
cp examples/scope.example.json scope.json
nano scope.json
reconforge --web -t https://staging.example.com/ --scope scope.json
```

Makes bounded GET requests to the supplied target path, `robots.txt`, `sitemap.xml` and `.well-known/security.txt`. It records status codes, title, content type, selected response headers, redirect locations and cookie attribute metadata without storing cookie values. It reports configuration observations such as missing security headers, wildcard CORS and cookie attributes. These are informational observations, not confirmed vulnerabilities.

### Same-origin crawling and endpoint discovery

```sh
reconforge --crawl -t https://staging.example.com/ --scope scope.json
```

The crawler is limited by `max_pages`, `max_js_files`, `max_depth` and `timeout_seconds`. It discovers same-origin links, JavaScript assets, URL paths, query parameter names and HTML form fields without submitting forms. Query values are not saved and query-bearing URLs are not requested. External origins are excluded. Redirects are not followed.

### TLS inspection

```sh
reconforge --tls -t https://staging.example.com/ --scope scope.json
```

Performs a normal certificate-verified TLS handshake and records the negotiated TLS version, cipher, certificate subject/issuer, validity dates and SANs. It does not bypass certificate verification.

### TCP reachability checks

Add only the exact IP addresses and ports you are authorised to test to the scope manifest:

```json
"network_addresses": ["203.0.113.10"],
"network_ports": [80, 443, 8080],
"network_timeout_seconds": 2
```

Then run:

```sh
reconforge --network -t https://staging.example.com/ --scope scope.json
```

This performs TCP connect checks only, against explicit IP/port pairs. It does not perform service fingerprinting or send exploit payloads. At most 32 address/port pairs are accepted. The documentation IP above is a placeholder; replace it with an authorised address.

### Nmap service discovery

```sh
reconforge --nmap -t https://staging.example.com/ --scope scope.json
```

Uses Nmap TCP connect scanning and light service-version detection only on the explicit IP/port allowlist. It uses low-rate timing, one retry and a host timeout. It does not run NSE scripts, vulnerability scripts, UDP scans or unrestricted port ranges. Nmap must be installed and available on PATH.

### Consolidated assessment report

All modes write to the same target-specific directory. After running the modes you need for the same host:

```sh
reconforge --assessment-report ~/.local/share/reconforge/assessment-staging_example_com
```

Creates `assessment.json`, `assessment.md` and `assessment.html`, combining available evidence. Evidence from different target hosts is rejected.

## Scope schema

```json
{
  "schema_version": 1,
  "origins": ["https://staging.example.com"],
  "max_requests": 4,
  "timeout_seconds": 8,
  "max_pages": 10,
  "max_js_files": 10,
  "max_depth": 2,
  "network_addresses": ["203.0.113.10"],
  "network_ports": [80, 443, 8080],
  "network_timeout_seconds": 2
}
```

Allowed limits: `max_requests` 1–20, `timeout_seconds` 1–30, `max_pages` 1–30, `max_js_files` 0–30, `max_depth` 0–5, `network_timeout_seconds` 1–5, at most 16 network IPs and 32 ports, with no more than 32 address/port pairs. Network IPs and ports are optional unless `--network` or `--nmap` is used. Exact origins include scheme and optional port; subdomains and alternate ports are not implicitly authorised.

### Analyst evidence review

```sh
reconforge review --input examples/review.jsonl
```

This offline feature summarizes redacted analyst records. Classifications are supplied by the reviewer; the program does not independently validate findings.

## Current implementation status

| Capability | Status |
|---|---|
| Package inventory and offline review | Implemented |
| Tool presence/version inventory | Implemented |
| Passive subdomain collection and DNS resolution | Implemented |
| Scope manifest and exact-origin enforcement | Implemented |
| Bounded HTTP baseline and configuration observations | Implemented |
| Same-origin crawler and JavaScript/API endpoint inventory | Implemented |
| Verified TLS certificate/session inspection | Implemented |
| Explicit-IP/port TCP reachability checks | Implemented |
| Nmap TCP service discovery on explicit scope | Implemented |
| Consolidated JSON/Markdown/HTML assessment report | Implemented |
| Active parameter testing and vulnerability validation | Planned |
| Nuclei integration and resumable orchestration | Not implemented |
| HexStrike MCP and YesWeHack | Not integrated |

ReconForge does not currently claim to find or validate SQL injection, XSS, IDOR, SSRF or other exploit classes. Those require separate, scope-gated modules with controlled test cases and reproducible evidence.

## Testing

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
sh tests/check.sh
```

Tests use mocked tool outputs and local fixtures; they do not run reconnaissance against public targets.

## Data handling

Run outputs are created with a restrictive umask. Treat raw reconnaissance results and reports as potentially sensitive. Keep them out of version control and share only after review and redaction.
