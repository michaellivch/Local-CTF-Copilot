"""Read-only evidence presentation for existing OpenPGP review results.

No new decryption, key recovery, passphrase guessing or network actions.
A reference match is not a trust decision. Text previews are public-document
inputs already checked by the existing verifier, not decrypted plaintext.
"""
from pathlib import Path
import hashlib
import re
import subprocess

from core.pgp_audit import audit

PREVIEW_LIMIT = 4096
REFERENCE = re.compile(r'^\s*expected\s+(?:primary\s+)?fingerprint\s*:\s*([0-9A-Fa-f ]+)\s*$', re.I)


def preview_verified_document(raw, typ):
    if len(raw) > PREVIEW_LIMIT:
        return None
    if b'-----BEGIN PGP PRIVATE KEY BLOCK-----' in raw:
        return None
    try:
        text = raw.decode('utf-8')
    except UnicodeError:
        return None
    if any(not c.isprintable() and c not in '\n\r\t' for c in text):
        return None
    if typ == 'clear-signed message':
        # Display the signed cleartext only; do not include armor/signature bytes.
        lines = text.splitlines()
        if (not lines or lines[0] != '-----BEGIN PGP SIGNED MESSAGE-----'
                or lines.count('-----BEGIN PGP SIGNED MESSAGE-----') != 1
                or lines.count('-----BEGIN PGP SIGNATURE-----') != 1
                or lines.count('-----END PGP SIGNATURE-----') != 1):
            return None
        try:
            first = lines.index('') + 1
            end = lines.index('-----BEGIN PGP SIGNATURE-----', first)
            footer = lines.index('-----END PGP SIGNATURE-----', end)
            if any(line.strip() for line in lines[footer+1:]):
                return None
        except ValueError:
            return None
        text = '\n'.join(line[2:] if line.startswith('- ') else line for line in lines[first:end])
    elif '-----BEGIN PGP ' in text:
        return None
    # Reject binary data and terminal control characters. Newlines and tabs are fine.
    if any(not c.isprintable() and c not in '\n\r\t' for c in text):
        return None
    return text


def references(items):
    rows = []
    for item in items:
        p = Path(item['file'])
        if item['type'] != 'other' or p.suffix.lower() not in ('.txt', '.md'):
            continue
        if p.is_symlink() or item['size'] > PREVIEW_LIMIT:
            continue
        try:
            with p.open('rb') as stream:
                raw = stream.read(PREVIEW_LIMIT+1)
            if len(raw) > PREVIEW_LIMIT:
                continue
            lines = raw.decode('utf-8').splitlines()
        except (OSError, UnicodeError):
            continue
        for i, line in enumerate(lines, 1):
            match = REFERENCE.fullmatch(line)
            if match:
                fp = match.group(1).replace(' ', '').upper()
                if len(fp) in (40, 64):
                    rows.append({'source':str(p), 'line':i, 'fingerprint':fp})
    return rows


def collect_evidence(result, paths, timeout=10):
    """Use audit observations and signature rows already produced by the CLI."""
    try:
        data = audit(paths, timeout=min(60, max(1, timeout)))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {'error':str(exc)}
    refs = references(data['files'])
    fingerprints = {r['fingerprint'] for r in refs}
    matches = []
    if len(fingerprints) == 1:
        expected = next(iter(fingerprints))
        for item in data['files']:
            for k in item.get('public_keys', []):
                matches.append({'file':item['file'], 'fingerprint':k['fingerprint'],
                                'matches_reference':k['fingerprint'].upper() == expected})
    allowed = {Path(p).resolve() for p in result.get('inputs', [])}
    docs = []
    for row in result.get('summary', []):
        if row.get('category') != 'document signature' or not isinstance(row.get('value'), dict):
            continue
        item = row['value']
        record = {k:item[k] for k in ('document','signature','type','status','signer_fingerprints','detail') if k in item}
        p = Path(item['document'])
        if item.get('status') == 'VALID' and item.get('verified_document_sha256'):
            try:
                if p.resolve() in allowed and not p.is_symlink() and p.stat().st_size <= PREVIEW_LIMIT:
                    with p.open('rb') as stream:
                        raw = stream.read(PREVIEW_LIMIT+1)
                    if hashlib.sha256(raw).hexdigest() == item['verified_document_sha256']:
                        text = preview_verified_document(raw, item['type'])
                        if text is not None:
                            record['verified_text_preview'] = text
                    else:
                        record['preview_note'] = 'Document changed after verification; text not displayed.'
            except OSError:
                record['preview_note'] = 'Verified document no longer readable.'
        docs.append(record)
    root = Path(paths[0]).resolve() if len(paths) == 1 and Path(paths[0]).is_dir() else None
    return {'audit':data,'display_root':str(root) if root is not None else None,
            'references':refs,'reference_conflict':len(fingerprints)>1,
            'reference_comparisons':matches,'documents':docs}


def print_evidence(data, verbose=False):
    print('\nPGP — PUBLIC FORMAT AND DOCUMENT EVIDENCE')
    if 'error' in data:
        print('[AUDIT UNAVAILABLE]',repr(data['error']))
        return
    root = Path(data['display_root']) if data.get('display_root') else Path.cwd()
    def name(p):
        # Relative paths are easier to compare; full provenance remains in JSON.
        try: return str(Path(p).relative_to(root))
        except ValueError: return str(p)
    if data.get('display_root'):
        print('Input root:',name(root) if root == Path.cwd() else str(root))
    audit_data=data['audit']
    for item in audit_data['files']:
        if 'armor' in item:
            for h in item['armor']['headers']:
                print('[ARMOR HEADER — UNAUTHENTICATED]',name(item['file']),h['name']+':',repr(h['value']))
            if verbose or item['armor']['headers'] or 'mismatch' in item['armor']['integrity']:
                print('  Armor integrity:',name(item['file']),item['armor']['integrity'])
        for p in item.get('packets',[]):
            # Keep key and signature internals in JSON/verbose. The default
            # view focuses on packet-only data and noteworthy conditions.
            if not verbose and (item.get('public_keys') or p['tag'] == 2) and not p.get('note'):
                continue
            print('[PACKET]',name(item['file']),f"tag={p['tag']} ({p['name']}); body length={p['length']}; partial={'yes' if p.get('partial') else 'no'}" + (f"; segments={p['segments']}" if 'segments' in p else ''))
            if p.get('note'): print('  Note:',repr(p['note']))
        for k in item.get('public_keys',[]):
            print('[PUBLIC FINGERPRINT]',name(item['file']),k['fingerprint'])
        if item.get('note') and (item['type']!='other' or Path(item['file']).suffix.lower() in ('.pgp','.asc','.sig','.gpg')): print('[FORMAT NOTE]',name(item['file']),repr(item['note']))
    for conflict in audit_data['uid_conflicts']:
        print('[DUPLICATE UID]',repr(conflict['uid']),'; '.join(conflict['fingerprints']))
    for ref in data['references']:
        print('[SUPPLIED REFERENCE — TRUST NOT ESTABLISHED]',name(ref['source']),ref['fingerprint'])
    if data['reference_conflict']:
        print('[AMBIGUOUS REFERENCE] Conflicting supplied fingerprints; no match selected.')
    for match in data['reference_comparisons']:
        print('[REFERENCE MATCH]' if match['matches_reference'] else '[REFERENCE MISMATCH]',name(match['file']),match['fingerprint'])
    for d in data['documents']:
        print('['+d['status']+']',name(d['document']))
        if verbose: print('  Signature:',name(d['signature']))
        if d.get('signer_fingerprints'):
            print('  Signer fingerprint:', ', '.join(d['signer_fingerprints']))
        if 'verified_text_preview' in d:
            print('  Verified document text (against supplied key; identity not established):')
            if d['type'] == 'clear-signed message' and verbose:
                print('  Clear-signed text uses OpenPGP canonicalization; byte-for-byte signature coverage is not claimed.')
            for line in d['verified_text_preview'].splitlines(): print('    '+repr(line))
        if d.get('preview_note'): print('  '+d['preview_note'])
        if d.get('detail'): print('  '+d['detail'])
        guidance = {
            'MISSING_DOCUMENT': 'Supply the exact original signed document in the input folder; rerun solve.',
            'MISSING_PUBLIC_KEY': 'Supply the signer public key from a trusted source; rerun solve.',
            'INVALID': 'Do not treat this document as verified evidence.',
            'EXPIRED': 'Review signature and key expiry against the exercise requirements.',
            'REVOKED_KEY': 'Review revocation status; do not infer identity trust.',
            'UNVERIFIED': 'Review file format, supplied key and verification diagnostics.',
        }.get(d['status'])
        if guidance: print('  '+guidance)
    print('Format observations, signature checks and reference comparisons do not establish identity or authorization.')


def public_only(result):
    """The compact report must not hide an encrypted-message or trust-graph review."""
    review = result.get('pgp_review', {})
    evidence = result.get('pgp_public_evidence')
    return (result.get('method') == 'pgp' and isinstance(evidence, dict)
            and 'error' not in evidence and bool(review)
            and not any(review.get(k) for k in ('messages', 'edges', 'root_candidates', 'secret_files')))
