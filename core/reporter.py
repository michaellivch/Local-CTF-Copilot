import json
from datetime import datetime
from pathlib import Path


def print_report(report: dict) -> None:
    print('=' * 60)
    print('LOCAL CTF COPILOT')
    print('=' * 60)
    for file in report['files']:
        print(f"\n[FILE] {file['source']}")
        print(f"Parameters: {len(file['parameters'])}")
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
