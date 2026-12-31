#!/usr/bin/env python3
"""Offline evidence register."""
import argparse
import platform
import shutil
import subprocess
import csv
import hashlib
import html
import json
import os
import re
import sqlite3
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit


def host(value):
    value = value.strip().lower()
    name = urlsplit(value if '://' in value else '//' + value).hostname
    if not name or not re.fullmatch(r'[a-z0-9][a-z0-9.-]*', name):
        raise ValueError("Expected DNS name or IPv4")
    return name.rstrip('.')


def parse(raw):
    text = raw.decode('utf-8-sig').strip()
    if text.startswith('<'):
        if '<!ENTITY' in text or '\0' in text:
            raise ValueError("Unsupported XML")
        root = ET.fromstring(text)
        if root.tag == 'nmaprun':
            for item in root.findall('host'):
                addr = item.find("address[@addrtype='ipv4']")
                if addr is None:
                    addr = item.find('address')
                name = item.find('hostnames/hostname')
                yield 'Nmap', host(addr.get('addr') if addr is not None else name.get('name')), 'Inventory'
                for service in item.findall('ports/port/service'):
                    if service.get('product'):
                        yield 'Nmap', host(addr.get('addr') if addr is not None else name.get('name')), service.get('product')
        elif root.tag in ('issues', 'items'):
            for item in root:
                yield 'Burp', host(item.findtext('host')), item.findtext('name') or 'History'
        else:
            raise ValueError("Unsupported XML")
    else:
        for line in text.splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            if 'template-id' in record:
                yield 'Nuclei', host(record.get('host') or record['matched-at']), record['template-id']
            else:
                name = host(record['url'])
                tech = record.get('tech') or ['HTTP observation']
                if not isinstance(tech, list):
                    raise ValueError("Expected technology list")
                for label in tech:
                    yield 'httpx', name, label


def ingest(db, project, raw):
    digest = hashlib.sha256(raw).hexdigest()
    count = 0
    with db:
        for source, name, label in parse(raw):
            label = ' '.join(label.split())[:160]
            if not label or not label.isprintable():
                raise ValueError("Invalid label")
            count += db.execute('INSERT OR IGNORE INTO evidence VALUES(?,?,?,?,?)',
                                (project, source, name, label, digest)).rowcount
    return count


def export(rows, base):
    folder = Path(tempfile.mkdtemp(prefix='review-', dir=base))
    fields = list(rows[0])
    (folder/'review.json').write_text(json.dumps(rows, indent=2))
    with (folder/'review.csv').open('w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(fields)
        for row in rows:
            writer.writerow(["'"+x if x.startswith(tuple('+-=@')) else x for x in row.values()])
    md = ['# QuillScope | Unverified observations', '']
    page = ['<meta charset="utf-8"><title>QuillScope</title><style>body{background:#102338;color:#def;font:16px monospace;padding:4%}h1{color:#63e3ca}pre{white-space:pre-wrap;overflow-wrap:anywhere;border-left:3px solid #63e3ca;padding:1em}</style><h1>QuillScope</h1>Unverified observations']
    for row in rows:
        block = '\n'.join(f'{key}: {value}' for key, value in row.items())
        md.extend(['    '+line for line in block.splitlines()] + [''])
        page.append('<pre>'+html.escape(block)+'</pre>')
    (folder/'review.md').write_text('\n'.join(md))
    (folder/'review.html').write_text('\n'.join(page))
    return folder


def quick(base):
    inbox = base / 'inbox'
    inbox.mkdir(exist_ok=True)
    print(f'  Local exports  {inbox}\n')
    while True:
        target = input('  Target  ›  ').strip().lower().rstrip('.')
        if not target:
            return
        if len(target) <= 253 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                                      for part in target.split('.')):
            break
        print('  Enter a hostname or IPv4 address without a URL or port.')

    db = sqlite3.connect(':memory:')
    db.execute('CREATE TABLE evidence(project,source,asset,label,digest, UNIQUE(project,source,asset,label,digest))')
    count = 0
    for path in sorted(inbox.iterdir()):
        if path.suffix.lower() not in ('.xml', '.jsonl') or path.is_symlink():
            continue
        try:
            if not path.is_file() or path.stat().st_size > 16*1024**2:
                raise ValueError()
            ingest(db, target, path.read_bytes())
            count += 1
        except (ValueError, OSError, ET.ParseError, KeyError, TypeError, AttributeError, RecursionError):
            print('  Skipped invalid or oversized input', ascii(path.name))
    rows = [dict(project='Offline review', asset=target, scope='Exact host only',
                 source=source, observation=label, sha256=digest)
            for source, label, digest in db.execute(
                'SELECT source,label,digest FROM evidence WHERE asset=? ORDER BY source,label,digest', (target,))]
    db.close()
    print(f'\n  {target}  /  {count} files read  /  {len(rows)} unverified record{"" if len(rows) == 1 else "s"}')
    if not rows:
        print('  No exact matches. Add sanitized XML or JSONL exports to the inbox and run again.')
        return
    for source in ('Burp', 'httpx', 'Nmap', 'Nuclei'):
        total = sum(row['source'] == source for row in rows)
        print(f'  {source:<10} {total:>5}')
    print('\n  Report  › ', export(rows, base) / 'review.html')


def banner():
    title = ('\n  ╭──────────────────────────────────────╮\n'
             '  │    Q U I L L S C O P E               │\n'
             '  │    Prepared by Sam                   │\n'
             '  ╰──────────────────────────────────────╯\n')
    color = sys.stdout.isatty() and 'NO_COLOR' not in os.environ
    print('\033[96m' + title + '\033[0m' if color else title)
    print('  OFFLINE  /  Local data only')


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


def inventory(output):
    rows = packages()
    output.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=output, prefix='inventory-'))
    info = dict(kernel=platform.release(), python=platform.python_version(),
                installed_count=len(rows), packages=dict(rows))
    (folder/'inventory.json').write_text(json.dumps(info, indent=2))
    with (folder/'packages.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['package', 'version'])
        writer.writerows(rows)
    print(f'{len(rows)} installed packages | {folder}')


def main():
    os.umask(0o077)
    base = Path.home()/'.local/share/quillscope'
    base.mkdir(parents=True, exist_ok=True)
    parser = argparse.ArgumentParser(description="Review saved evidence or inventory local packages.")
    parser.add_argument('--projects', action='store_true', help='Open the saved project menu')
    commands = parser.add_subparsers(dest='command')
    inv = commands.add_parser('inventory', help='Export installed dpkg packages')
    inv.add_argument('--output', type=Path, default=base, help='Parent directory for private reports')
    args = parser.parse_args()
    banner()
    if args.command == 'inventory':
        if args.projects:
            parser.error('Choose inventory or --projects separately')
        try:
            return inventory(args.output)
        except OSError as error:
            parser.error(str(error))
    if not args.projects:
        return quick(base)
    db = sqlite3.connect(base/'cases.db')
    db.executescript("""
    CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY, scope TEXT, reference TEXT, created DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS evidence(project,source,asset,label,digest, UNIQUE(project,source,asset,label,digest));
    """)
    current = None
    while True:
        try:
            print(f'\n[{current or "No project"}]  1 Create/open   2 Import   3 Scope   4 Review   5 Export   6 History   0 Quit')
            choice = input('> ').strip()
            if choice == '0':
                return
            if choice == '6':
                for row in db.execute('SELECT id,created FROM projects ORDER BY created DESC'):
                    print(*row)
                continue
            if choice == '1':
                key = input('Project ID > ').strip()
                if not re.fullmatch('[A-Za-z0-9_-]{1,60}', key):
                    raise ValueError()
                if not db.execute('SELECT 1 FROM projects WHERE id=?',(key,)).fetchone():
                    names = input('Exact hosts after exclusions, comma separated > ').split(',')
                    if any(re.search(r'[^A-Za-z0-9.-]', x.strip()) for x in names):
                        raise ValueError()
                    scope = ','.join(sorted(set(host(x) for x in names)))
                    ref = input('Authorization reference or DEMO > ').strip()
                    if not ref or not ref.isprintable():
                        raise ValueError()
                    with db:
                        db.execute('INSERT INTO projects(id,scope,reference) VALUES(?,?,?)',(key,scope,ref))
                current = key
                continue
            if not current:
                print('Open a project first.')
                continue
            scope, ref = db.execute('SELECT scope,reference FROM projects WHERE id=?',(current,)).fetchone()
            if choice == '2':
                path = Path(input('Sanitized file > ').strip()).expanduser()
                if not path.is_file() or path.stat().st_size > 16*1024**2:
                    raise ValueError()
                print(ingest(db,current,path.read_bytes()), 'new evidence records')
                continue
            print('Declared hosts:',scope,'| Reference:',ref)
            rows = [dict(project=current,asset=name,scope='MATCH' if name in scope.split(',') else 'HOLD',
                         source=source,observation=label,sha256=digest)
                    for source,name,label,digest in db.execute('SELECT source,asset,label,digest FROM evidence WHERE project=? ORDER BY asset,source,label',(current,))]
            if choice == '3':
                for pair in sorted(set((r['scope'],r['asset']) for r in rows)):
                    print(*pair)
            elif choice == '4':
                print(len(rows),'unverified records')
                for r in rows:
                    print(r['scope'],r['asset'],r['source'],r['observation'],r['sha256'][:12])
            elif choice == '5' and rows:
                print('Includes HOLD metadata. Private folder:',export(rows,base))
            else:
                print('Choose an available action. Export requires records.')
        except (ValueError, OSError, ET.ParseError, KeyError, TypeError, AttributeError, RecursionError):
            print('Check project ID, scope, file path, size and format. See README.')


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print()
