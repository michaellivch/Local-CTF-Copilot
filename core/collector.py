import json
from pathlib import Path

SUPPORTED_EXTENSIONS = {'.json', '.txt'}


def collect_file(path: Path) -> dict:
    suffix = path.suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise ValueError(f'Unsupported file type: {suffix}')
    content = path.read_text(encoding='utf-8')
    if suffix == '.json':
        content = json.loads(content)
    return {'source': str(path), 'file_type': suffix, 'content': content}


def collect(path: str) -> list[dict]:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(path)
    if target.is_file():
        return [collect_file(target)]
    return [collect_file(f) for f in sorted(target.rglob('*'))
            if f.is_file() and not f.is_symlink() and f.suffix.lower() in SUPPORTED_EXTENSIONS]
