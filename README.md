# ReconForge

**Prepared by Sam** · Modular reconnaissance and evidence management for Parrot OS, Kali Linux and Debian.

ReconForge currently provides local package inventory, offline analyst-evidence review, local security-tool discovery, and a passive domain-intelligence workflow. It is designed for explicitly authorised security work. Active probing is not enabled in this milestone.

## Install

```sh
git clone --branch reconforge-engine https://github.com/sumit-dhavale/QuillScope.git "$HOME/ReconForge"
cd "$HOME/ReconForge"
sh install.sh
```

The installer builds a self-contained Python zip application at `~/.local/bin/reconforge`. Python 3.9+ and `dpkg-query` are required for the retained inventory command. Reconnaissance adapters use optional external tools when installed.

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

The registry checks whether supported binaries are on PATH and records the first version/help output line. A detected binary is not proof that every feature or invocation is compatible.

### Passive reconnaissance

```sh
reconforge -t example.com
# equivalent explicit mode
reconforge -t example.com --passive
```

The current passive workflow runs available Subfinder, Assetfinder and Amass passive enumeration adapters plus a certificate-transparency query to crt.sh. It deduplicates names, restricts accepted results to the requested DNS suffix, resolves discovered names, and saves raw source output and structured JSON/Markdown under a target-specific directory. External-tool execution uses fixed argument arrays (not a shell) and a per-tool timeout. Missing tools and command failures are recorded without aborting the other passive sources.

No ports, HTTP endpoints, directories, credentials or application functions are tested by this command. DNS resolution sends ordinary DNS queries and the crt.sh adapter makes a public HTTPS request. Missing tools and source failures are retained in the report.

### Analyst evidence review

```sh
reconforge review --input examples/review.jsonl
```

This offline feature summarizes redacted analyst records in HTML, Markdown and JSON. Classifications are supplied by the reviewer; the program does not independently validate findings.

### Report regeneration

```sh
reconforge --report inventory-ID
```

Use the inventory directory name printed by the inventory command. The `--output` parent must match the original inventory location.

## Current implementation status

| Capability | Status |
|---|---|
| Package inventory and offline review | Implemented |
| Tool presence/version inventory | Implemented |
| Passive subdomain collection | Implemented for Subfinder, Assetfinder, Amass and crt.sh |
| DNS resolution and raw evidence storage | Implemented |
| Live HTTP/technology detection | Not implemented |
| TLS/service and network enumeration | Not implemented |
| Web crawling, JavaScript and API discovery | Not implemented |
| Nuclei vulnerability checks | Not implemented |
| Scope import/enforcement and resumable orchestration | Not implemented |
| HexStrike MCP and YesWeHack | Not integrated |

The `--web`, `--network` and `--full` flags are reserved and deliberately rejected. Do not treat a discovered hostname as authorised scope. Active modules will require an explicit scope record, exclusions and a verified authorisation gate before they are implemented.

## Testing

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
sh tests/check.sh
```

GitHub Actions runs Python compilation, the new unit tests and the existing regression suite on pushes and pull requests.

Tests use mocked tool outputs and local fixtures. They do not run reconnaissance against public targets.

## Data handling

Run outputs are created with a restrictive umask. Treat raw reconnaissance results and reports as potentially sensitive. Keep them out of version control and share only after review and redaction.
