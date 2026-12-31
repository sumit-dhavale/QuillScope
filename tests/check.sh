#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
HOME=$(mktemp -d)
export HOME
trap 'rm -rf "$HOME"' EXIT
sh install.sh >/dev/null
echo '<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>' > "$HOME/n.xml"
echo '<issues><issue><host>https://demo.invalid</host><name>Example</name></issue></issues>' > "$HOME/b.xml"
"$HOME/.local/bin/quillscope" --projects >/dev/null <<EOF
1
sample
demo.invalid
DEMO
2
examples/demo.jsonl
2
examples/demo.jsonl
2
$HOME/n.xml
2
$HOME/b.xml
3
4
5
6
0
EOF
python3 - <<'PY'
from pathlib import Path
import csv,json
folder=next((Path.home()/'.local/share/quillscope').glob('review-*'))
rows=json.loads((folder/'review.json').read_text())
assert len(rows)==4 and sum(r['scope']=='MATCH' for r in rows)==2
assert len(list(csv.DictReader((folder/'review.csv').open())))==4
for ext in ['md','html']:
    assert 'ExampleServer' in (folder/('review.'+ext)).read_text()
print('Smoke test passed')
PY
base="$HOME/.local/share/quillscope"
mkdir -p "$base/inbox"
cp examples/demo.jsonl "$base/inbox/"
printf 'DEMO.invalid.\n' | "$HOME/.local/bin/quillscope" > "$HOME/result"
grep -q 'Prepared by Sam' "$HOME/result"
grep -q '1 unverified record' "$HOME/result"
printf 'absent.invalid\n' | "$HOME/.local/bin/quillscope" | grep -q 'No exact matches'
echo "Offline target review passed"

if command -v dpkg-query >/dev/null; then
dir="$HOME/reports"
"$HOME/.local/bin/quillscope" inventory --output "$dir"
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
fi
