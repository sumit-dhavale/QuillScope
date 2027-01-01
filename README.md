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

### One-command assessment

```sh
reconforge run -t https://staging.example.com/
```

The default runner derives and saves a single-origin scope from the supplied target when --scope is omitted. It performs passive subdomain/DNS collection and in-scope historical URL collection, then builds a combined JSON, Markdown and HTML report. It does not send active HTTP discovery requests by default. Supply --scope FILE to use a pre-defined scope manifest, including explicit network IP/port authorisation.

To include bounded active checks:

```sh
reconforge run -t https://staging.example.com/ --active
```

Active mode adds the existing scoped HTTP baseline, same-origin crawler, verified TLS inspection (HTTPS only), low-rate Feroxbuster discovery and, only when the scope manifest explicitly lists IP addresses and ports, TCP reachability and Nmap service discovery. x8 is opt-in within active mode and requires a local wordlist:

```sh
reconforge run -t https://staging.example.com/ --active --wordlist ./params.txt
```

Each module is recorded as completed, failed or skipped in `run.json`; a module error does not stop later modules. Output is stored in the target-specific assessment directory under the configured output folder. Confirm that every active technique is permitted by the engagement rules before using `--active`. Automated observations are not confirmed vulnerabilities.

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

The registry probes each supported CLI with tool-specific version/help arguments. `--check-tools` reports detection separately from integration: `DETECTED` means the binary responds to a version/help probe; `INTEGRATED` means ReconForge has an adapter; `EXECUTED` is recorded per assessment in `run.json`. A detected tool is not automatically integrated, and an integrated tool is not automatically run. The registry includes Subfinder, Assetfinder, Amass, dnsx, httpx, tlsx, naabu, Nmap, Katana, GAU, Waybackurls, WhatWeb, WAFW00F, ffuf, Feroxbuster, Arjun, Nuclei, waymore, uro, xnLinkFinder and x8. Detection confirms only that a binary responds to a basic CLI probe. External adapters include Subfinder, Assetfinder and Amass; dnsx; Waymore, GAU and Waybackurls; httpx, WhatWeb and WAFW00F; Katana; tlsx; Naabu and Nmap; Feroxbuster and ffuf; x8 and Arjun; and Nuclei. Shodan and Censys use optional API credentials. Some adapters are passive by default; active web, content, parameter, port and template checks require `--active`. ffuf and x8 require `--wordlist`; Naabu requires explicit `network_addresses` and `network_ports` in the scope manifest. Shodan requires `SHODAN_API_KEY`; Censys requires `CENSYS_API_ID` and `CENSYS_API_SECRET`. Tool detection, integration and execution remain separate statuses. API keys are read from environment variables and must not be pasted into reports.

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

### Historical URL collection

```sh
reconforge --waymore -t staging.example.com --scope scope.json
```

Runs Waymore in URL-only mode for a hostname that exactly matches an origin in the scope manifest. Archived results are filtered to the exact authorised origin; query strings and values are removed before evidence is saved.

### URL normalisation

```sh
reconforge --uro --input archived-urls.txt --scope scope.json
```

Runs uro on a local URL list after filtering it to exact scoped origins. Query strings are removed before the tool receives the list.

### JavaScript endpoint extraction

```sh
reconforge --xnlinkfinder --input ./downloaded-js --scope scope.json
```

Runs xnLinkFinder against a local file or directory only; it does not ask xnLinkFinder to crawl a remote target. Relative paths are prefixed using the single origin in the scope manifest. Extracted endpoints are filtered and query values are removed before evidence is saved.

### Hidden parameter discovery

```sh
reconforge --x8 -t https://staging.example.com/search --wordlist ./params.txt --scope scope.json
```

This is an active test. It requires an exact scoped URL and a local wordlist. ReconForge caps the wordlist at 100 entries, uses one worker, adds a delay between requests, limits the per-request parameter batch, sets a request timeout and does not enable redirect following. Use only where the program explicitly permits parameter discovery.

### Recursive content discovery

```sh
reconforge --feroxbuster -t https://staging.example.com/ --scope scope.json
```

Runs Feroxbuster with two threads, a low request rate, the scope depth limit and a 60-second time limit. Redirect following is not enabled. Confirm that directory/content discovery is permitted by the program before running it.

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
| Tool health checks and presence/version inventory | Implemented |
| Passive subdomain collection and DNS resolution | Implemented |
| Scope manifest and exact-origin enforcement, including automatic exact-origin scope for one-command runs | Implemented |
| Bounded HTTP baseline and configuration observations | Implemented |
| Same-origin crawler and JavaScript/API endpoint inventory | Implemented |
| Waymore historical URL collection, uro URL normalization, xnLinkFinder local-file extraction | Implemented |
| x8 bounded active parameter discovery and Feroxbuster bounded content discovery | Implemented |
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
