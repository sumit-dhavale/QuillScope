"""Summarize redacted analyst records without contacting external systems."""
import hashlib
import html
import json
import tempfile
from pathlib import Path

CATEGORIES = ('observation', 'potential', 'validated')


def parse(raw):
    records = {}
    for number, line in enumerate(raw.decode('utf-8-sig').splitlines(), 1):
        if not line.strip():
            continue
        item = json.loads(line)
        if not isinstance(item, dict) or item.get('status') not in CATEGORIES:
            raise ValueError(f'Line {number}: invalid review status')
        required = ['id', 'title', 'evidence']
        if item['status'] == 'validated':
            required += ['reviewer', 'impact', 'verification']
        for key in required:
            value = item.get(key)
            if not isinstance(value, str) or not value.strip() or not value.isprintable():
                raise ValueError(f'Line {number}: missing or invalid {key}')
        record = {key: item[key].strip() for key in ['status'] + required}
        identifier = record['id']
        if identifier in records and records[identifier] != record:
            raise ValueError(f'Line {number}: conflicting records for the same ID')
        records[identifier] = record
    if not records:
        raise ValueError('No review records supplied')
    return list(records.values())


def review(source, root):
    raw = Path(source).read_bytes()
    records = parse(raw)
    digest = hashlib.sha256(raw).hexdigest()
    summary = {'sha256': digest, 'records': records, 'counts': {}}
    title = 'ReconForge | Analyst review'
    note = 'Status supplied by the reviewer. No independent validation performed.'
    md = ['# ' + title, note, 'Input SHA-256 ' + digest]
    page = ['<!doctype html><meta charset="utf-8"><title>ReconForge review</title>',
            '<style>body{max-width:60rem;margin:4% auto;font:16px system-ui;color:#193449;padding:1rem;overflow-wrap:anywhere}article{border-left:4px solid teal;background:#edf6f6;padding:1rem;margin:1rem 0}pre{white-space:pre-wrap}</style>',
            f'<h1>{title}</h1><p>{note}</p>Input SHA-256 <code>{digest}</code>']
    for status in CATEGORIES:
        group = [r for r in records if r['status'] == status]
        summary['counts'][status] = len(group)
        heading = f'{status.title()} ({len(group)})'
        page.append(f'<h2>{heading}</h2>')
        md.append('## ' + heading)
        for record in group:
            lines = [f'{k.title()}: {v}' for k, v in record.items() if k != 'status']
            page.append('<article><pre>' + html.escape('\n'.join(lines)) + '</pre></article>')
            md.append('\n'.join('    ' + line for line in lines))
    root.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=root, prefix='review-'))
    for ext, body in [('html', '\n'.join(page)), ('md', '\n\n'.join(md)),
                      ('json', json.dumps(summary, indent=2))]:
        (folder / ('report.' + ext)).write_text(body, encoding='utf-8')
    print(summary['counts'], folder, sep='\n')
