#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -c 'import sqlite3,sys; sys.exit(sys.version_info < (3,9))'
mkdir -p "$HOME/.local/bin"
install -m 755 quillscope.py "$HOME/.local/bin/quillscope"
echo 'Run ~/.local/bin/quillscope'
