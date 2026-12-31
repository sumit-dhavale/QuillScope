#!/usr/bin/env python3
"""Local package inventory only."""
import csv
import json
import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path


def packages():
    binary = shutil.which('dpkg-query')
    if not binary:
        raise SystemExit('Missing dpkg-query. This inventory requires a Debian-based system.')
    try:
        data = subprocess.check_output(
            [binary, '-W', '-f=${db:Status-Status}\\t${binary:Package}\\t${Version}\\n'],
            text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Inventory failed: {error}')
    return sorted([name, version] for status, name, version in
                  (line.split('\t', 2) for line in data.splitlines()) if status == 'installed')


def collect(root):
    try:
        rows = packages()
    except ValueError as exc:
        raise SystemExit('Malformed package records') from exc
    root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=root, prefix='inventory-'))
    info = dict(kernel=platform.release(), python=platform.python_version(),
                installed_count=len(rows), packages=dict(rows))
    (folder/'inventory.json').write_text(json.dumps(info, indent=2))
    with (folder/'packages.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['package', 'version'])
        writer.writerows(rows)
    return folder
