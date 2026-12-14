import argparse
from core.collector import collect
from core.extractor import extract_values
from core.analyzer import analyze
from core.reporter import print_report, save_report

from core.engine import run, METHODS

VERSION = '0.2.0'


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
    solve_parser = commands.add_parser('solve', help='Run local educational solvers')
    solve_parser.add_argument('paths', nargs='+')
    solve_parser.add_argument('--method', choices=('auto', *METHODS), default='auto')
    solve_parser.add_argument('--profile', choices=('fast','balanced','deep'), default='fast')
    solve_parser.add_argument('--timeout', type=int, default=30)
    commands.add_parser('list-solvers', help='List available methods')
    args = parser.parse_args()
    try:
        if args.command == 'analyze':
            analyze_challenge(args.path)
        elif args.command == 'list-solvers':
            print('\n'.join(METHODS))
        elif args.command == 'solve':
            import json
            if not 1 <= args.timeout <= 300:
                raise ValueError('Timeout must be between 1 and 300 seconds')
            result = run(args.paths, args.method, args.profile, args.timeout)
            if result.get('stdout'):
                print(result['stdout'])
            if result.get('stderr'):
                print(result['stderr'])
            if 'stdout' not in result:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            print('Status:', result['status'])
            print('Report saved:', save_report({'version': VERSION, **result}))
            if result['status'] != 'completed':
                raise SystemExit(2)
    except (OSError, ValueError) as error:
        parser.exit(1, f'Error: {error}\n')


if __name__ == '__main__':
    main()
