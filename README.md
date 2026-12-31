# ReconForge

**Prepared by Sam** · Modular reconnaissance, web assessment and evidence management for Parrot OS, Kali Linux and Debian.

ReconForge combines local package inventory, analyst-evidence review, security-tool discovery, passive domain intelligence and an initial scope-gated web assessment engine. It is designed for explicitly authorised security work.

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
# equivalent explicit mode
reconforge -t example.com --passive
```

Uses available Subfinder, Assetfinder and Amass passive enumeration adapters plus crt.sh, then deduplicates hostnames, filters results to the requested DNS suffix, resolves names and saves raw source output with JSON/Markdown reports. This mode does not probe HTTP services or ports.

### Scoped web baseline

Create a scope manifest from the example and replace the sample origin with the exact origin you are authorised to test:

```sh
cp examples/scope.example.json scope.json
# edit scope.json and set your authorised origin
reconforge --web -t https://staging.example.com --scope scope.json
```

The initial web engine makes a bounded number of GET requests to the target path, `robots.txt`, `sitemap.xml` and `.well-known/security.txt`. It records status codes, page title, content type, selected response headers and redirect locations in JSON/Markdown. It does not follow redirects, submit forms, authenticate, fuzz parameters or send exploit payloads. The scope file uses exact origins; subdomains and alternate ports are not implicitly authorised.

Scope schema:

```json
{
  "schema_version": 1,
  "origins": ["https://staging.example.com"],
  "max_requests": 4,
  "timeout_seconds": 8
}
```

`max_requests` is limited to 1–20 and `timeout_seconds` to 1–30. This is a deliberately conservative first active-web milestone, not a vulnerability scanner or proof of exploitability.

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
| Bounded HTTP baseline and response evidence | Implemented (GET only) |
| HTTP crawling and JavaScript/API endpoint discovery | Planned |
| Parameter discovery and controlled input testing | Planned |
| Vulnerability validation modules (IDOR, XSS, SQLi, SSRF, etc.) | Planned |
| TLS/service and network enumeration | Not implemented |
| Nuclei integration and resumable orchestration | Not implemented |
| HexStrike MCP and YesWeHack | Not integrated |

## Testing

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
sh tests/check.sh
```

Tests use mocked tool outputs and local fixtures; they do not run reconnaissance against public targets.

## Data handling

Run outputs are created with a restrictive umask. Treat raw reconnaissance results and reports as potentially sensitive. Keep them out of version control and share only after review and redaction.
