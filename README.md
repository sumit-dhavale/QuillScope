# QuillScope

An offline terminal notebook for reviewing security evidence. Group observations by project, compare hosts with a declared list and export private reports. No network requests, API keys or pip packages.

## Install from GitHub on Parrot OS or Kali Linux

### 1. Check prerequisites

Run `git --version` and `python3 --version`. If Git or Python 3.9+ with SQLite is missing, install the distribution packages.

~~~sh
sudo apt update && sudo apt install -y git python3
~~~

### 2. Clone and enter the project

For a private repository, sign in with an account that has access. Keep credentials out of the clone URL.

~~~sh
git clone https://github.com/sumit-dhavale/QuillScope.git "$HOME/QuillScope" &&
cd "$HOME/QuillScope" &&
ls install.sh tests/check.sh quillscope.py
~~~

If you already cloned the repository, update the existing checkout with `cd "$HOME/QuillScope" && git pull --ff-only` before testing.

### 3. Test, install and start

Run as your normal user inside the project folder. The test uses temporary storage. After **Smoke test passed**, the installer copies the CLI to your user account. Press Enter at the empty target prompt to quit.

~~~sh
sh tests/check.sh &&
sh install.sh &&
"$HOME/.local/bin/quillscope"
~~~

### 4. Optional short command

Run `export PATH="$HOME/.local/bin:$PATH"` for this terminal. For future terminals add that line once to `~/.bashrc` for Bash or `~/.zshrc` for Zsh. Run `quillscope` from any directory.

### Updates and troubleshooting

~~~sh
cd "$HOME/QuillScope" &&
git pull --ff-only &&
sh tests/check.sh &&
sh install.sh
~~~

- **Cannot open install.sh or tests/check.sh** — Run `pwd` and `find "$HOME/QuillScope" -name install.sh`. Change into the directory containing the script. If GitHub contains only a ZIP, extract it first. Maintainers should commit the extracted files at the repository root.
- **Destination already exists** — Check `git -C "$HOME/QuillScope" remote -v` before updating. Keep unrelated folders intact.
- **Command not found** — Try `"$HOME/.local/bin/quillscope"`. If missing, check the installation output above.
- **Portable use** — Run `python3 quillscope.py` from the source directory. Set NO_COLOR=1 to disable color.
- **Uninstall** — Remove only `~/.local/bin/quillscope` to preserve your data.

## Local package inventory

Run the integrated ReconForge inventory on Parrot, Kali or Debian with dpkg-query installed. No separate installation or root access is required.

~~~sh
~/.local/bin/quillscope inventory
~~~

Each run prints the path to a new private folder under `~/.local/share/quillscope`. To choose another parent directory, use `inventory --output "$HOME/reports"`. The folder contains **packages.csv** with package names and versions and **inventory.json** with the same data plus the installed count, kernel and Python versions.

Only installed dpkg packages appear. Software installed manually may be absent. Keep these reports private. Inventory runs locally and does not modify saved evidence or contact any hosts.

## One-prompt review · Prepared by Sam

Launch `~/.local/bin/quillscope` and enter a hostname or IPv4 address. The CLI reads local exports from `~/.local/share/quillscope/inbox` and creates HTML, CSV, JSON and Markdown reports for exact matches. No target is contacted. Press Enter on an empty line to exit.

Try the included sample from the repository folder.

~~~sh
mkdir -p ~/.local/share/quillscope/inbox
cp examples/demo.jsonl ~/.local/share/quillscope/inbox/
~/.local/bin/quillscope
~~~

Enter `demo.invalid`. Expect one httpx record with the sample alone. Use only sanitized .xml and .jsonl files from one engagement at a time. The inbox combines matching records across files and stays separate from saved projects. A host match does not establish authorization.

## Saved projects

Run `~/.local/bin/quillscope --projects` for the original menu and project history.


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
