#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -c 'import sys; sys.version_info >= (3,9) or sys.exit("Python 3.9+ required")'
command -v dpkg-query >/dev/null || { echo 'Missing dpkg-query' >&2; exit 1; }
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
mkdir "$build/src"
cp reconforge "$build/src/__main__.py"
cp rf_inventory.py rf_review.py rf_tools.py rf_recon.py rf_scope.py rf_web.py rf_crawl.py rf_tls.py rf_network.py rf_nmap.py rf_report.py rf_discovery.py rf_extended.py rf_runner.py "$build/src/"
python3 -m zipapp "$build/src" -p "/usr/bin/env python3" -o "$build/app.pyz"
install -Dm755 "$build/app.pyz" "$HOME/.local/bin/reconforge"
echo 'Run ~/.local/bin/reconforge --help'
