#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
HOME=$(mktemp -d)
export HOME
trap 'rm -rf "$HOME"' EXIT
sh install.sh
echo '<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>' > "$HOME/n.xml"
echo '<issues><issue><host>https://demo.invalid</host><name>Example</name></issue></issues>' > "$HOME/b.xml"
"$HOME/.local/bin/quillscope" <<EOF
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
