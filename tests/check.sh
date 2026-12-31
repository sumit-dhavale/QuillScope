#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
HOME=$(mktemp -d)
export HOME
trap 'rm -rf "$HOME"' EXIT
sh install.sh
dir="$HOME/results"
"$HOME/.local/bin/reconforge" inventory --output "$dir"
python3 - "$dir" <<'PY'
import json,csv,sys,pathlib
folder=next(pathlib.Path(sys.argv[1]).iterdir())
data=json.loads((folder/'inventory.json').read_text())
with (folder/'packages.csv').open() as f:
    rows=list(csv.reader(f))[1:]
assert len(rows)==data['installed_count']>0
assert dict(rows)==data['packages']
assert folder.stat().st_mode & 0o077 == 0
print('Report checks passed')
PY
