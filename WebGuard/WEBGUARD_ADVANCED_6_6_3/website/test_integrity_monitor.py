# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import tempfile
from pathlib import Path
import pytest
import integrity_monitor as im


def test_snapshot_and_detect_modified_added_deleted(tmp_path):
    root = tmp_path / 'site'; root.mkdir()
    (root / 'index.html').write_text('<h1>hello</h1>', encoding='utf-8')
    (root / 'style.css').write_text('body{}', encoding='utf-8')
    baseline = im.snapshot(str(root))
    (root / 'index.html').write_text('<h1>changed</h1>', encoding='utf-8')
    (root / 'app.js').write_text('alert(1)', encoding='utf-8')
    (root / 'style.css').unlink()
    current = im.snapshot(str(root))
    changes = im.compare(baseline, current)
    assert {(c['path'], c['change']) for c in changes} == {
        ('app.js', 'added'), ('index.html', 'modified'), ('style.css', 'deleted')}
    assert next(c for c in changes if c['path'] == 'index.html')['risk'] == 'high'


def test_excluded_folders_and_symlinks_are_not_followed(tmp_path):
    root = tmp_path / 'site'; root.mkdir()
    (root / '.git').mkdir(); (root / '.git' / 'secret').write_text('x')
    outside = tmp_path / 'outside'; outside.mkdir(); (outside / 'secret').write_text('x')
    try: (root / 'linked').symlink_to(outside, target_is_directory=True)
    except OSError: pass
    snap = im.snapshot(str(root))
    assert not snap['files']


def test_rejects_drive_or_filesystem_root():
    with pytest.raises(ValueError):
        im.validate_root(Path('/').anchor)
