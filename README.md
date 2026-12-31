# ReconForge

**Prepared by Sam** · Offline package inventory for Parrot OS, Kali Linux and Debian.

Export installed package versions, kernel release and Python version. Runs locally with Python 3.9+ and dpkg-query. No network scans or pip dependencies.

## Install from GitHub

If needed, install dependencies with `sudo apt update && sudo apt install -y git python3 dpkg`. For private access, authenticate with GitHub CLI using `gh auth login` and `gh auth setup-git`.

~~~sh
git clone https://github.com/sumit-dhavale/QuillScope.git "$HOME/ReconForge" &&
cd "$HOME/ReconForge" &&
sh install.sh &&
"$HOME/.local/bin/reconforge" inventory
~~~

Already cloned? From the existing checkout run `git pull --ff-only && sh install.sh`. The installer leaves existing reports and previous executables untouched. For a ZIP download, enter the extracted directory and run `sh install.sh`.

## Reports

Each run creates a private directory under `~/.local/share/reconforge`. Choose a different parent folder with `~/.local/bin/reconforge inventory --output "$HOME/reports"`.

- **inventory.json** contains the kernel release, Python version, package count and versions.
- **packages.csv** lists the installed dpkg packages and versions.

Keep reports private. Manually installed software may be absent. Inventory does not determine whether packages are vulnerable.

## Verify or remove

Run `sh tests/check.sh` from the checkout to test installation, report consistency and directory permissions in a temporary home. To uninstall, remove only `~/.local/bin/reconforge`.
