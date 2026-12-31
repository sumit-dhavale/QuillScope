# ReconForge

**Prepared by Sam** · Offline evidence review and package inventory for Parrot OS, Kali Linux and Debian.

Export installed package versions, kernel release and Python version. Runs locally with Python 3.9+ and dpkg-query. No network scans or pip dependencies.

## Install from GitHub

If needed, install dependencies with `sudo apt update && sudo apt install -y git python3 dpkg`. For private access, authenticate with GitHub CLI using `gh auth login` and `gh auth setup-git`.

~~~sh
git clone --branch inventory-reports https://github.com/sumit-dhavale/QuillScope.git "$HOME/ReconForge" &&
cd "$HOME/ReconForge" &&
sh install.sh &&
"$HOME/.local/bin/reconforge" inventory
~~~

Already cloned? From the existing checkout run `git fetch origin && git switch inventory-reports && git pull --ff-only && sh install.sh`. The installer leaves existing reports and previous executables untouched. For a ZIP download, enter the extracted directory and run `sh install.sh`.

## Review analyst records

From the checkout, try the synthetic example.

~~~sh
~/.local/bin/reconforge review --input examples/review.jsonl
~~~

Use one redacted JSON object per line per engagement. Supply printable strings for id, title, evidence (an opaque reference) and status (observation, potential or validated). Validated records require reviewer, impact and verification. These are human judgments. The CLI checks completeness only. Identical normalized records collapse by ID. Conflicting IDs stop the import. Extra fields are ignored.

Each review writes private HTML, Markdown and JSON reports with an input SHA-256 digest under the printed directory. Use --output to select a parent folder. Keep original evidence secure outside Git. To refresh a review, rerun with a corrected file.

## Inventory reports

Each run creates a private directory under `~/.local/share/reconforge`. Choose a different parent folder with `~/.local/bin/reconforge inventory --output "$HOME/reports"`.

- **inventory.json** contains the kernel release, Python version, package count and versions.
- **packages.csv** lists the installed dpkg packages and versions.

Keep reports private. Manually installed software may be absent. Inventory does not determine whether packages are vulnerable.

## Verify or remove

Run `sh tests/check.sh` from the checkout to test installation, report consistency and directory permissions in a temporary home. To uninstall, remove only `~/.local/bin/reconforge`.

## Offline inventory reports

Each inventory also produces report.html and report.md. Use the printed directory name as the ID for `reconforge --report ID` to render a saved inventory again, including older inventory.json files. For custom locations repeat the original `--output` parent directory. Use trusted local inventories only. Run `reconforge --list-modules` to see supported modules.

## Coverage audit

The original six files at fe9f4c3 provided a single dpkg command, installer, smoke test, README, license and ignore rules. The installer now bundles the independent rf_inventory module with the CLI. Tests cover package filtering, missing dependencies, timeouts, failed commands, report regeneration and invalid IDs.

Target modes, scanner adapters, discovery, orchestration, recovery, scope enforcement, HexStrike and YesWeHack are absent. Review reports summarize supplied records. No active assessment or finding validation occurs.
