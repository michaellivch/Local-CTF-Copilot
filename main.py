import argparse
import subprocess
from core.collector import collect, SUPPORTED_EXTENSIONS
from pathlib import Path
from core.extractor import extract_values
from core.analyzer import analyze
from core.reporter import print_report, save_report, save_text_report

from core.dispatch import run, METHODS

from analyzers.crypto import inspect_crypto

from analyzers.project import inspect_project

from core.solver_report import summarize, print_solver_report

from core.inventory import inventory, save_inventory
from analyzers.course_topics import TOPICS

from core.cli_guide import (METHOD_GUIDES, print_inputs, explain_topic, print_explanation, print_overview)

VERSION = '1.2.4'


def analyze_challenge(path: str, verbose: bool = False) -> None:
    report = {'version': VERSION, 'files': []}
    inputs = inventory([path])
    target = Path(path)
    if target.is_file() and target.suffix.lower() not in SUPPORTED_EXTENSIONS:
        files = []  # inventory and format-specific analysis handle non-text inputs
    else:
        files = collect(path)
    report['project_analysis'] = inspect_project(files)
    report['inventory_topics'] = inputs['topics']
    report['inventory_file_count'] = len(inputs['files'])
    if (any('pgp' in t.get('topic','').lower() for t in inputs['topics'])
            or any(f.get('type') in ('.asc','.gpg','.pgp','.sig') for f in inputs['files'])):
        from core.pgp_audit import audit
        try:
            report['pgp_audit'] = audit([path])
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            report['pgp_audit_note'] = str(exc)
    for file in files:
        parameters = analyze(extract_values(file['content']))
        report['files'].append({'source': file['source'], 'file_type': file['file_type'],
                                'parameters': parameters, 'crypto_analysis': inspect_crypto(file['content'], parameters)})
    print_analysis(report, verbose=verbose)
    path = save_report(report)
    print(f'\nReport saved: {path}')
    print('Text report:', save_text_report(path, print_analysis, report, verbose=verbose))
    print('Input inventory:', save_inventory(inputs, path))


def print_analysis(report, verbose=False):
    print('MODE: ANALYZE — evidence and observations; no final answer established.')
    print_report(report, verbose=verbose)
    if 'pgp_audit' in report:
        from core.pgp_audit import print_audit, print_summary
        (print_audit if verbose else print_summary)(report['pgp_audit'])
    if 'pgp_audit_note' in report: print('PGP audit:', report['pgp_audit_note'])
    print('For course context: python main.py explain PATH')
    print('For input requirements: python main.py inputs [METHOD]')


def render_solve(result, verbose=False, debug=False):
    print('MODE: SOLVE — existing calculations and verification results')
    print_overview(result)
    if result.get("pgp_public_evidence") is not None:
        from core.pgp_evidence import print_evidence, public_only
        print_evidence(result["pgp_public_evidence"], verbose=verbose)
        if not verbose and not debug and public_only(result):
            # Keep optional pre-existing report extensions; no new flag logic.
            from solvers import pgp_signatures
            renderer = getattr(pgp_signatures, 'print_flag_assembly', None)
            if callable(renderer):
                renderer(result)
            for msg in result.get('diagnostics', []):
                print('[DIAGNOSTIC]', msg)
            print('Status:', result.get('status', 'unknown'))
            from core.outcome import print_outcome
            print_outcome(result)
            print('Use --verbose for original rows; JSON retains full metadata.')
            return
    print("\nDETAILS")
    print_solver_report(result, verbose, debug)


def main() -> None:
    parser = argparse.ArgumentParser(description='Local CTF Copilot — inspect inputs, analyze evidence, explain course context, solve supported calculations.', epilog='Use inputs [METHOD] for required fields and optional inputs. Use COMMAND --help for CLI syntax.')
    parser.add_argument('--version', action='version', version=VERSION)
    commands = parser.add_subparsers(dest='command', required=True)
    analyze_parser = commands.add_parser('analyze', help='Analyze local challenge files')
    analyze_parser.add_argument('path', help='Path to a challenge file or directory')
    analyze_parser.add_argument('--verbose', action='store_true', help='Show all raw parameter interpretations')
    solve_parser = commands.add_parser('solve', help='Run local educational solvers')
    solve_parser.add_argument('paths', nargs='+', help='Local file(s) or folder(s)')
    solve_parser.add_argument('--method', choices=('auto', *METHODS), default='auto', help='auto: select a unique recognized method; all: recognized methods only')
    solve_parser.add_argument('--profile', choices=('fast','balanced','deep'), default='fast', help='Legacy solver profile (default: fast; not applicable to every method)')
    solve_parser.add_argument('--timeout', type=int, default=30, help='Timeout per subprocess in seconds (1–300; default: 30)')
    solve_parser.add_argument('--verbose', action='store_true', help='Show additional results and methods')
    solve_parser.add_argument('--debug', action='store_true', help='Show raw legacy output as well')
    solve_parser.add_argument('--no-prompt', action='store_true', help='Never offer interactive PGP decryption; report evidence only unless explicit decryption arguments are supplied')
    solve_parser.add_argument('--decrypt-message', help='Explicitly selected local OpenPGP message')
    solve_parser.add_argument('--key', help='Explicitly selected supplied OpenPGP secret key; requires --decrypt-message and --method pgp')
    explain_parser = commands.add_parser('explain', help='Explain possible course topics without running a solver')
    explain_parser.add_argument('--topic', help='Explicit topic name; see topics')
    explain_parser.add_argument('paths', nargs='*', help='Local files or folders')
    inputs_parser = commands.add_parser('inputs', help='Show existing method input requirements and options')
    inputs_parser.add_argument('method', nargs='?', choices=tuple(METHOD_GUIDES), help='Omit to show all method guides')
    commands.add_parser('list-solvers', help='List available methods')
    inspect_parser = commands.add_parser('inspect', help='Inventory local files, exact values and study topics')
    inspect_parser.add_argument('paths', nargs='+')
    commands.add_parser('topics', help='List course topics and references')
    check_parser = commands.add_parser('check', help='Check optional tools and run regression tests')
    check_parser.add_argument('--suite', choices=('all','pgp-audit','pgp-practice'), default='all', help='Run all tests or the selected PGP test suite')
    decrypt_parser=commands.add_parser('pgp-decrypt',help='Decrypt a local exercise message with an explicitly selected supplied key')
    decrypt_parser.add_argument('message')
    decrypt_parser.add_argument('--key',required=True)
    audit_parser = commands.add_parser('pgp-audit', help='Read-only armor, packet and public identity inspection')
    audit_parser.add_argument('paths', nargs='+', help='Local files or folders')
    audit_parser.add_argument('--expected-fingerprint', help='Optional independently trusted full public fingerprint')
    audit_parser.add_argument('--timeout', type=int, default=10, help='GnuPG timeout per file (1–60 seconds)')
    args = parser.parse_args()
    if args.command == 'explain':
        if (args.topic is not None) == bool(args.paths):
            explain_parser.error('Provide either PATH(s) or --topic TOPIC, not both.')
    try:
        if args.command == 'check':
            import shutil, sys
            from pathlib import Path
            print('Local CTF Copilot',VERSION,flush=True)
            for tool in ('gpg','tshark'):
                print(f'{tool}: {shutil.which(tool) or "not installed (optional)"}',flush=True)
            cmd = [sys.executable,'-m','unittest','discover','-s','tests','-v']
            if args.suite == 'pgp-audit': cmd.extend(['-p','test_pgp_audit_v12*.py'])
            if args.suite == 'pgp-practice':
                if not shutil.which('gpg'):
                    raise ValueError('GnuPG required for PGP practice acceptance tests')
                cmd.extend(['-p','test_pgp_evidence_v124.py'])
            sys.exit(subprocess.call(cmd,cwd=Path(__file__).resolve().parent))
        elif args.command == 'pgp-audit':
            from core.pgp_audit import audit, print_audit
            result = audit(args.paths, args.expected_fingerprint, args.timeout)
            print_audit(result)
            report = save_report({'version': VERSION, **result})
            print('JSON report:', report)
            print('Text report:', save_text_report(report, print_audit, result))
        elif args.command == 'pgp-decrypt':
            from solvers.pgp_review import decrypt_local
            import sys
            data=decrypt_local(args.message,args.key)
            # Preserve exact bytes; no secret plaintext is saved to reports.
            sys.stdout.buffer.write(data)
        elif args.command == 'inputs':
            print_inputs(args.method)
        elif args.command == 'explain':
            if args.topic:
                explanation = {'topics': [explain_topic(args.topic)]}
            else:
                data = inventory(args.paths)
                explanation = {'topics': data['topics'], 'file_count': len(data['files'])}
            print_explanation(explanation)
            report = save_report({'version': VERSION, 'mode': 'explain', **explanation})
            print('JSON report:', report)
            print('Text report:', save_text_report(report, print_explanation, explanation))
        elif args.command == 'analyze':
            analyze_challenge(args.path, args.verbose)
        elif args.command == 'inspect':
            result = inventory(args.paths)
            base = save_report({'version': VERSION, 'inventory': result})
            print(f"Files: {len(result['files'])} | Extracted values: {len(result['fields'])}")
            for t in result['topics']:
                print(f"[TOPIC] {t['topic']}: {t['check']} ({t['reference']})")
            print('JSON report:', base)
            print('Input inventory:', save_inventory(result, base))
        elif args.command == 'topics':
            for name, _, _, pages, action in TOPICS:
                print(f'{name}: {pages}\n  {action}')
        elif args.command == 'list-solvers':
            print('\n'.join(METHODS))
        elif args.command == 'solve':
            if not 1 <= args.timeout <= 300:
                raise ValueError('Timeout must be between 1 and 300 seconds')
            explicit = args.decrypt_message is not None or args.key is not None
            if explicit and (args.method != 'pgp' or not args.decrypt_message or not args.key):
                raise ValueError('Specify --method pgp, --decrypt-message and --key together')
            result = run(args.paths, args.method, args.profile, args.timeout)
            if result.get('method') == 'pgp':
                from core.pgp_evidence import collect_evidence
                result['pgp_public_evidence'] = collect_evidence(result, args.paths, args.timeout)
            plaintext = None
            if explicit:
                from pathlib import Path
                from solvers.pgp_review import decrypt_local
                message, key = (Path(p).resolve(strict=True) for p in (args.decrypt_message, args.key))
                if not {str(message), str(key)} <= {str(Path(p).resolve()) for p in result['inputs']}:
                    raise ValueError('Selected message and key must both be in the supplied input paths')
                plaintext = decrypt_local(message, key, timeout=args.timeout)
                result['explicit_decryption'] = {'message': str(message), 'key': str(key),
                    'byte_count': len(plaintext), 'verification': 'GnuPG successful decryption; sender identity not established'}
            if not explicit and not args.no_prompt:
                from core.pgp_prompt import offer_decryption
                plaintext = offer_decryption(result, timeout=args.timeout)
            if 'summary' not in result:
                result['summary'] = summarize(result)
            from core.outcome import annotate
            annotate(result)
            render_solve(result, args.verbose or args.debug, args.debug)
            path = save_report({'version': VERSION, **result})
            if result['status'] == 'needs_method' and result.get('candidates'):
                import shlex
                quoted = ' '.join(shlex.quote(p) for p in args.paths)
                print(f'Try: python main.py solve {quoted} --method all')
            print('Report saved:', path)
            print('Text report:', save_text_report(path, render_solve, result, args.verbose, False))
            if plaintext is not None:
                try:
                    print('[DECRYPTED TEXT]', repr(plaintext.decode('utf-8')))
                except UnicodeError:
                    print('[DECRYPTED BYTES (HEX)]', plaintext.hex())
                print('Plaintext displayed only; not stored in reports.')
            if result['status'] != 'completed':
                raise SystemExit(2)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'Error: {error}\n')


if __name__ == '__main__':
    main()
