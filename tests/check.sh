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
cli="$HOME/.local/bin/reconforge"
"$cli" --list-modules | grep -q inventory
"$cli" --report "$(basename "$dir"/inventory-*)" --output "$dir"
grep -q 'installed packages' "$dir"/inventory-*/report.html
grep -q 'installed packages' "$dir"/inventory-*/report.md
if "$cli" --report ../bad 2>/dev/null; then exit 1; fi
python3 - <<'PY'
from unittest.mock import patch
import rf_inventory as inv
import subprocess
with patch('shutil.which', return_value=None):
    try:
        inv.packages()
    except SystemExit:
        pass
    else:
        raise AssertionError()
with patch('subprocess.check_output',return_value='installed\ta\t1\nconfig-files\tb\t2'):
    assert inv.packages()==[['a','1']]
for error in [subprocess.TimeoutExpired('dpkg-query',60), subprocess.CalledProcessError(1,'dpkg-query')]:
    with patch('subprocess.check_output',side_effect=error):
        try:
            inv.packages()
        except SystemExit:
            pass
        else:
            raise AssertionError()
print('Inventory failure and parsing checks passed')
PY
