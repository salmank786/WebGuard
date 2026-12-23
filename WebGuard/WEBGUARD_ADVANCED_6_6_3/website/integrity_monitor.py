# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Local website file-integrity snapshots. Read-only; never changes monitored files."""
from __future__ import annotations
import hashlib, os, time
from pathlib import Path

EXCLUDED = {'.git', '.venv', 'venv', '__pycache__', 'node_modules', '.idea', '.pytest_cache'}
MAX_FILES = 10000
MAX_FILE_BYTES = 25 * 1024 * 1024


def validate_root(raw: str) -> Path:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError('Choose a website directory first.')
    root = Path(raw).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError('The selected path is not a directory.')
    # Prevent scanning broad/system roots by mistake.
    if root == Path(root.anchor) or len(root.parts) < 3:
        raise ValueError('Select a specific website folder, not a drive or system root.')
    return root


def snapshot(raw_root: str) -> dict:
    root = validate_root(raw_root)
    files, skipped = {}, 0
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in EXCLUDED and not (Path(base) / d).is_symlink()]
        for name in names:
            p = Path(base) / name
            try:
                if p.is_symlink() or not p.is_file():
                    skipped += 1; continue
                size = p.stat().st_size
                if size > MAX_FILE_BYTES:
                    skipped += 1; continue
                rel = p.relative_to(root).as_posix()
                h = hashlib.sha256()
                with p.open('rb') as f:
                    for chunk in iter(lambda: f.read(1024 * 1024), b''):
                        h.update(chunk)
                files[rel] = {'sha256': h.hexdigest(), 'size': size, 'modified': int(p.stat().st_mtime)}
                if len(files) >= MAX_FILES:
                    return {'root': str(root), 'files': files, 'skipped': skipped, 'truncated': True}
            except (OSError, PermissionError):
                skipped += 1
    return {'root': str(root), 'files': files, 'skipped': skipped, 'truncated': False}


def compare(before: dict, after: dict) -> list[dict]:
    old, new = before.get('files', {}), after.get('files', {})
    changes = []
    for path in sorted(set(old) | set(new)):
        if path not in old:
            kind, prior, current = 'added', None, new[path]
        elif path not in new:
            kind, prior, current = 'deleted', old[path], None
        elif old[path]['sha256'] != new[path]['sha256']:
            kind, prior, current = 'modified', old[path], new[path]
        else:
            continue
        ext = Path(path).suffix.lower()
        high = kind == 'deleted' or ext in {'.js', '.php', '.py', '.html', '.htm', '.asp', '.aspx', '.jsp', '.sh'}
        changes.append({'path': path, 'change': kind, 'risk': 'high' if high else ('medium' if kind == 'modified' else 'low'),
                        'before': prior, 'current': current})
    return changes
