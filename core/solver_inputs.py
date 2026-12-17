"""Bounded local file selection and provenance; no inferred key/message associations."""
import json
from pathlib import Path

MAX_FILES = 100
MAX_BYTES = 5_000_000


def load_inputs(paths):
    selected = {}
    ignored = []
    for raw in paths:
        path = Path(raw).expanduser().resolve(strict=True)
        candidates = sorted(path.rglob('*')) if path.is_dir() else [path]
        for item in candidates:
            if item.is_symlink() or not item.is_file():
                continue
            if item.suffix.lower() not in ('.json', '.txt', '.log'):
                if not path.is_dir():
                    raise ValueError(f'{item}: expected JSON, TXT or LOG')
                continue
            selected[item.resolve()] = None
            if len(selected) > MAX_FILES:
                raise ValueError(f'At most {MAX_FILES} input files are supported')
    if not selected:
        raise ValueError('No supported local input files found')
    if sum(p.stat().st_size for p in selected) > MAX_BYTES:
        raise ValueError('Combined input exceeds 5 MB limit')
    inventory = []
    files = []
    for path in selected:
        text = path.read_text(encoding='utf-8-sig')
        suffix = path.suffix.lower()
        if suffix == '.json':
            try:
                content = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f'{path}: invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}') from exc
        else:
            content = text
        inventory.append({'source':str(path), 'file_type':suffix, 'content':content})
        if suffix == '.log':
            ignored.append(str(path))
        else:
            files.append(path)
    return files, inventory, ignored
