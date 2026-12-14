import argparse
from core.collector import collect
from core.extractor import extract_values
from core.analyzer import analyze
from core.reporter import print_report, save_report

VERSION = '0.1.0'


def analyze_challenge(path: str) -> None:
    report = {'version': VERSION, 'files': []}
    for file in collect(path):
        report['files'].append({'source': file['source'], 'file_type': file['file_type'],
                                'parameters': analyze(extract_values(file['content']))})
    print_report(report)
    print(f'\nReport saved: {save_report(report)}')


def main() -> None:
    parser = argparse.ArgumentParser(description='Local CTF Copilot')
    parser.add_argument('--version', action='version', version=VERSION)
    commands = parser.add_subparsers(dest='command', required=True)
    analyze_parser = commands.add_parser('analyze', help='Analyze local challenge files')
    analyze_parser.add_argument('path', help='Path to a challenge file or directory')
    args = parser.parse_args()
    try:
        if args.command == 'analyze':
            analyze_challenge(args.path)
    except (OSError, ValueError) as error:
        parser.exit(1, f'Error: {error}\n')


if __name__ == '__main__':
    main()
