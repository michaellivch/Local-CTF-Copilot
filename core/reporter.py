import json
from datetime import datetime
from pathlib import Path


def print_report(report: dict, verbose: bool = False) -> None:
    print('=' * 60)
    print('LOCAL CTF COPILOT')
    print('=' * 60)
    project = report.get('project_analysis', {})
    if project:
        print('\n[PROJECT]', len(report['files']), 'files')
        print('Algorithm candidates:', ', '.join(project['candidates']) or 'Unknown')
        print('Basis:', project['basis'])
        for role in project['roles'] if verbose or len(report['files']) == 1 else []:
            print(f"  {role['source']} :: {role['name']}: {role['role']}")
        if not verbose and len(report['files']) > 1:
            roles = sorted({(r['name'].split('.')[-1], r['role']) for r in project['roles']})
            if roles:
                print('Recognized parameters:')
                for name, role in roles:
                    print(f'  {name}: {role}')
        for finding in project.get('findings',[]):
            print('[FINDING]', finding['text'])
            for source in finding['sources']:
                print('  ',source)
        for association in project.get('associations',[]):
            print(f"[LINK] {association['message']} -> {association['key']} (explicit key_id)")
        for entry in project['repeated_values']:
            if entry['field']=='e' and entry['value']==65537 and not verbose:
                print('[INFO] Common RSA public exponent 65537; repetition alone is normal.')
                continue
            print(f"[FACT] Repeated {entry['field']}: {entry['value']}")
            for loc in entry['locations']:
                print(f"  {loc['source']} :: {loc['name']}")
        for entry in project['decoded_log_entries']:
            print(f"[LOG] {entry['source']}:{entry['line']} {entry['label']} ({entry['encoding']}): {entry['text']!r}")
        for topic in report.get('inventory_topics',[]):
            print(f"[STUDY] {topic['topic']}: {topic['reference']}")
            if verbose: print('  '+topic['check'])
        for note in project['notes']:
            print('[INFO]',note)
    if project and len(report['files']) > 1 and not verbose:
        print('\n[FILES]')
        for file in report['files']:
            print(f"  {file['source']} ({len(file['parameters'])} parameters)")
        print('Use --verbose for per-file parameter details.')
        print('Analysis completed.')
        return
    for file in report['files']:
        print(f"\n[FILE] {file['source']}")
        print(f"Parameters: {len(file['parameters'])}")
        crypto = file.get('crypto_analysis', {})
        candidates = crypto.get('candidates', [])
        print('Algorithm candidates:', ', '.join(candidates) or 'Unknown')
        if crypto.get('basis'): print('Basis:', crypto['basis'])
        for role in crypto.get('roles', []):
            print(f"  {role['name']}: {role['role']}")
        for obs in crypto.get('observations', []):
            print(f"[{obs['level'].upper()}] {obs['message']}")
        if crypto.get('study_topics'):
            print('Study topics:', '; '.join(crypto['study_topics']))
        if not verbose:
            for p in file['parameters']:
                for item in p['interpretations']:
                    if item['decoded_text'] is not None and item['encoding'] != 'integer':
                        print(f"  {p['name']} ({item['encoding']}): {item['decoded_text']!r}")
            continue
        for p in file['parameters']:
            print('\n' + '-' * 40)
            print(f"Name:  {p['name']}\nType:  {p['type']}\nValue: {p['value']!r}")
            if 'bit_length' in p:
                print(f"Bits:  {p['bit_length']}")
            for item in p['interpretations']:
                print(f"\n  Possible format: {item['encoding']}")
                print(f"  Byte length: {item['byte_length']}")
                print(f"  Hex: {item['hex']}")
                print(f"  Integer: {item['integer']}")
                if item['decoded_text'] is not None:
                    print(f"  Text: {item['decoded_text']!r}")
    print('\n' + '=' * 60)
    print('Analysis completed.')
    print('=' * 60)


def save_report(report: dict) -> Path:
    directory = Path('reports')
    directory.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    path = directory / f'report_{timestamp}.json'
    path.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding='utf-8')
    return path


def save_text_report(path: Path, render, *args, **kwargs) -> Path:
    from contextlib import redirect_stdout
    from io import StringIO
    buffer = StringIO()
    with redirect_stdout(buffer):
        render(*args, **kwargs)
    target = path.with_suffix('.txt')
    target.write_text(buffer.getvalue(), encoding='utf-8')
    return target
