"""Install the public-document PGP reporting update into a v1.2.3 tree.

Validate all text anchors before modifying any files. Preserve unrelated local
changes. Existing solver and challenge contents are not replaced wholesale.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys


def install(check_only=False):
    here = Path(__file__).resolve().parent
    root = here.parent
    if not (root/'main.py').is_file() or not (root/'core'/'pgp_audit.py').is_file():
        raise ValueError('Extract the update into the root of your v1.2.3 Copilot repository first.')
    patches = json.loads((here/'patches.json').read_text(encoding='utf-8'))
    edits = {}
    for rel, changes in patches.items():
        target = root/rel
        if not target.is_file() or target.is_symlink():
            raise ValueError(f'Expected regular source file missing: {rel}')
        original = target.read_bytes()
        text = original.decode('utf-8').replace('\r\n','\n')
        new = text
        for i, patch in enumerate(changes,1):
            old, updated = patch['old'], patch['new']
            if new.count(updated) == 1:
                continue
            if new.count(old) != 1:
                raise ValueError(f'{rel}: update block {i} does not match your local version. Nothing changed.')
            new = new.replace(old,updated,1)
        if new != text:
            edits[target] = (original, new.encode('utf-8'))
    for source in sorted((here/'payload').rglob('*')):
        if not source.is_file():
            continue
        target = root/source.relative_to(here/'payload')
        data = source.read_bytes()
        if target.is_symlink():
            raise ValueError(f'Will not overwrite symlink: {target}')
        if target.exists():
            if not target.is_file() or target.read_bytes()!=data:
                raise ValueError(f'New file conflicts with local content: {target.relative_to(root)}. Nothing changed.')
        else:
            edits[target]=(None,data)
    if not edits:
        print('Already installed. No files changed.')
        return
    print(f'Validated {len(edits)} file changes in {root}')
    if check_only:
        print('Validation only: no files changed.')
        return
    backups=here/'backups'
    for target,(original,_) in edits.items():
        if original is not None:
            backup=backups/target.relative_to(root)
            if not backup.exists():
                backup.parent.mkdir(parents=True,exist_ok=True)
                shutil.copy2(target,backup)
    written=[]
    try:
        for target,(original,data) in edits.items():
            target.parent.mkdir(parents=True,exist_ok=True)
            written.append((target,original))
            target.write_bytes(data)
    except OSError:
        for target,original in reversed(written):
            if original is None:
                target.unlink(missing_ok=True)
            else:
                target.write_bytes(original)
        raise
    print('Installed v1.2.4 public PGP reporting. Existing source backups:',backups)
    print('Run: python main.py check --suite pgp-practice')
    print('Then: python main.py check')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-only',action='store_true',help='Validate without modifying files')
    args=parser.parse_args()
    try:
        install(args.check_only)
    except (OSError,ValueError) as exc:
        print('Installation stopped:',exc,file=sys.stderr)
        sys.exit(1)
