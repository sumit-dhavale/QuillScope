# QuillScope

An offline terminal notebook for reviewing security evidence. Group observations by project, compare hosts with a declared list and export private reports. No network requests, API keys or pip packages.

## Kali Linux and Parrot OS

Use Python 3.9+ with SQLite. From the extracted folder or cloned repository run as your normal user.

~~~sh
sudo apt update
sudo apt install python3
sh tests/check.sh
sh install.sh
~/.local/bin/quillscope
~~~

Skip apt if Python is already installed. For a portable run use `python3 quillscope.py`. If the short command is missing, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile. Set NO_COLOR=1 to disable color. Reinstall after updates. Uninstall by removing only the installed executable.

## First project

1. Choose 1 and enter a new ID such as training. Enter demo.invalid and DEMO at the next prompts.
2. Choose 2 and enter examples/demo.jsonl from the project root.
3. Choose 3. Expect MATCH for demo.invalid and HOLD for other.invalid. A match compares exact hostnames only. Verify permission, exclusions, paths, ports, time windows and limits independently. Create a new project ID when scope changes.
4. Choose 4 to review unverified observations. Choose 5 for HTML, CSV, JSON and Markdown copies. All include HOLD metadata. Inspect before sharing.
5. Choose 6 for creation history in UTC. Reopen by ID with option 1. Exit with 0.

## Imports

Use trusted, sanitized UTF-8 files up to 16 MiB. Import one file at a time. Split larger files into valid documents first.

| Format | Retained information |
|---|---|
| Nmap XML | IPv4 address or fallback hostname and product labels |
| Burp XML issues or items | Host and issue title or history label |
| httpx JSONL | URL hostname and tech array |
| Nuclei JSONL | Host or matched-at hostname and template-id |

Use DNS names or IPv4. IPv6 is unsupported. For an import error check field names, file size and encoding. Remove XML entity declarations. JSONL needs one object per line. The parser accepts only the documented subsets.

SQLite data and report folders live in ~/.local/share/quillscope and are unencrypted. Keep this directory private and follow retention requirements. Raw files stay with you. Each observation retains the original file SHA-256. Identical observations within a project and file digest collapse. Different source files retain separate provenance. Keep source files outside Git.

## Publishing

Create a private GitHub repository first. Upload only the source, synthetic examples, test, installer and project documentation. Replace the provisional LICENSE notice with your chosen terms before distributing. Confirm rights to any contributions and check similar trademarks in intended markets. The name has not been cleared. A software license governs code permissions. Trademark protection concerns branding.
