"""Interactive handoff to existing explicit local OpenPGP decryption."""
from pathlib import Path
import subprocess
import sys


def offer_decryption(result, timeout=30):
    """Offer a single explicit pair. Never decrypt without terminal confirmation."""
    if result.get('method') != 'pgp' or result.get('status') != 'completed':
        return None
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return None
    messages = result.get('pgp_review', {}).get('messages', [])
    if len(messages) != 1:
        return None
    message = messages[0]
    matches = message.get('matches', [])
    if len(matches) != 1:
        return None
    try:
        msg = Path(message['file']).resolve(strict=True)
        key = Path(matches[0]['file']).resolve(strict=True)
        scope = {Path(p).resolve(strict=True) for p in result.get('inputs', [])}
        if msg == key or not {msg, key} <= scope or not msg.is_file() or not key.is_file():
            return None
    except (OSError, ValueError, KeyError):
        return None
    print('\nPGP — OPTIONAL DECRYPTION')
    print('Message:', repr(str(msg)))
    print('Supplied key:', repr(str(key)))
    print('Recipient key ID:', repr(matches[0].get('key_id', 'unknown')))
    print('A key match does not establish authorization or sender identity.')
    try:
        answer = input('Confirm you are authorized to decrypt this message with this exact key [y/N]: ')
    except (EOFError, KeyboardInterrupt):
        print('\nDecryption skipped.')
        return None
    if answer.strip().lower() not in ('y', 'yes'):
        print('Decryption skipped.')
        return None
    from solvers.pgp_review import decrypt_local
    try:
        data = decrypt_local(msg, key, timeout=timeout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        result.setdefault('diagnostics', []).append('Confirmed decryption failed: '+str(error))
        return None
    result['explicit_decryption'] = {
        'message': str(msg), 'key': str(key), 'byte_count': len(data),
        'verification': 'GnuPG successful decryption; sender identity not established',
        'selection': 'interactive confirmation',
    }
    return data
