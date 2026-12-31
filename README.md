# ReconForge

**Prepared by Sam** · Modular reconnaissance, web assessment and evidence management for Parrot OS, Kali Linux and Debian.

ReconForge combines local package inventory, analyst-evidence review, security-tool discovery, passive domain intelligence, scoped HTTP checks and bounded same-origin crawling.

## Install

```sh
git clone --branch reconforge-engine https://github.com/sumit-dhavale/QuillScope.git "$HOME/ReconForge"
cd "$HOME/ReconForge"
sh install.sh
```

The installer builds a self-contained Python zip application at `~/.local/bin/reconforge`. Python 3.9+ and `dpkg-query` are required for the retained inventory command.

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

The registry checks whether supported binaries are on PATH and records the first version/help output line.

### Passive reconnaissance

```sh
reconforge -t example.com
reconforge -t example.com --passive
```

Uses available Subfinder, Assetfinder and Amass passive enumeration adapters plus crt.sh, then deduplicates hostnames, filters results to the requested DNS suffix, resolves names and saves raw source output with JSON/Markdown reports. This mode does not probe HTTP services or ports.

### Scoped web baseline

Create a scope manifest from the example and replace the sample origin with the exact origin you are authorised to test:

```sh
cp examples/scope.example.json scope.json
nano scope.json
reconforge --web -t https://staging.example.com --scope scope.json
```

The web baseline makes a bounded number of GET requests to the supplied target path, `robots.txt`, `sitemap.xml` and `.well-known/security.txt`. It records status codes, page title, content type, selected response headers and redirect locations. It does not follow redirects, submit forms, authenticate, fuzz parameters or send exploit payloads.

### Same-origin crawling and endpoint discovery

```sh
reconforge --crawl -t https://staging.example.com/ --scope scope.json
```

The crawler is limited by `max_pages`, `max_js_files`, `max_depth` and `timeout_seconds` in the scope manifest. It discovers same-origin links, JavaScript assets, URL paths and query parameter names, and records HTML form actions and input names without submitting forms. Query values are not saved and query-bearing URLs are not requested. External origins are excluded. Redirects are not followed.

Scope schema:

```json
{
  "schema_version": 1,
  "origins": ["https://staging.example.com"],
  "max_requests": 4,
  "timeout_seconds": 8,
  "max_pages": 10,
  "max_js_files": 10,
  "max_depth": 2
}
```

Allowed limits: `max_requests` 1–20, `timeout_seconds` 1–30, `max_pages` 1–30, `max_js_files` 0–30 and `max_depth` 0–5. Exact origins include scheme and optional port; subdomains and alternate ports are not implicitly authorised.

### Analyst evidence review

```sh
reconforge review --input examples/review.jsonl
```

This offline feature summarizes redacted analyst records. Classifications are supplied by the reviewer; the program does not independently validate findings.

### Report regeneration

```sh
reconforge --report inventory-ID
```

Use the inventory directory name printed by the inventory command.

## Current implementation status

| Capability | Status |
|---|---|
| Package inventory and offline review | Implemented |
| Tool presence/version inventory | Implemented |
| Passive subdomain collection and DNS resolution | Implemented |
| Scope manifest and exact-origin enforcement | Implemented |
| Bounded HTTP baseline and response evidence | Implemented |
| Same-origin crawler and JavaScript/API endpoint inventory | Implemented (bounded, no form submission) |
| Parameter discovery and controlled input testing | Planned |
| Vulnerability validation modules (IDOR, XSS, SQLi, SSRF, etc.) | Planned |
| TLS/service and network enumeration | Not implemented |
| Nuclei integration and resumable orchestration | Not implemented |
| HexStrike MCP and YesWeHack | Not integrated |

The crawler is an endpoint discovery feature, not a vulnerability scanner. Vulnerability testing modules will require explicit scope, conservative request limits, validation and evidence handling.

## Testing

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
sh tests/check.sh
```

Tests use mocked tool outputs and local fixtures; they do not run reconnaissance against public targets.

## Data handling

Run outputs are created with a restrictive umask. Treat raw reconnaissance results and reports as potentially sensitive. Keep them out of version control and share only after review and redaction.
