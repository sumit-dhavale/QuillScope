#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -c 'import sys; sys.version_info >= (3,9) or sys.exit("Python 3.9+ required")'
command -v dpkg-query >/dev/null || { echo 'Missing dpkg-query' >&2; exit 1; }
install -Dm755 reconforge "$HOME/.local/bin/reconforge"
echo 'Run ~/.local/bin/reconforge inventory'
