"""Verify local signatures with supplied public keys, without inferring identity trust."""
from pathlib import Path
import re
import subprocess
import hashlib
import tempfile

FLAG_PART = re.compile(r'(?m)^FLAG_PART(\d{1,4})=([^\r\n]+?)[ \t]*\r?$')


def signature_type(path, start):
    if start.startswith(b'-----BEGIN PGP SIGNED MESSAGE-----'):
        return 'clear-signed message'
    if start.startswith(b'-----BEGIN PGP SIGNATURE-----'):
        return 'detached signature'
    # Old/new OpenPGP packet tag 2 (signature); require a signature suffix.
    if path.suffix.lower() in ('.sig', '.pgp', '.gpg') and start and start[0] in (0x88,0x89,0x8a,0x8b,0xc2):
        return 'detached signature'
    return None


def classify_status(returncode, status):
    records = [line[len('[GNUPG:] '):].split() for line in status.splitlines()
               if line.startswith('[GNUPG:] ')]
    codes = {r[0] for r in records if r}
    valid = [r[1] for r in records if len(r)>1 and r[0]=='VALIDSIG']
    # A mixed multi-signature file is not wholly valid if any verification failed.
    if 'BADSIG' in codes: label = 'INVALID'
    elif codes & {'REVKEYSIG','KEYREVOKED'}: label = 'REVOKED_KEY'
    elif codes & {'EXPKEYSIG','KEYEXPIRED','EXPSIG','SIGEXPIRED'}: label = 'EXPIRED'
    elif 'NO_PUBKEY' in codes: label = 'MISSING_PUBLIC_KEY'
    elif codes & {'NODATA','ERRSIG','FAILURE','ERROR'}: label = 'UNVERIFIED'
    elif returncode == 0 and valid and 'GOODSIG' in codes: label = 'VALID'
    else: label = 'UNVERIFIED'
    return label, valid, sorted(codes)


def verify_signatures(base, signatures, supplied_files, timeout, max_file):
    allowed = set(supplied_files)
    results = []
    for path, typ in signatures:
        document = path if typ == 'clear-signed message' else path.with_suffix('')
        item = {'signature': str(path), 'document': str(document), 'type': typ,
                'status': 'UNVERIFIED', 'signer_fingerprints': [], 'status_codes': []}
        if typ == 'detached signature' and (not path.suffix or document not in allowed):
            item['status'] = 'MISSING_DOCUMENT'
            item['detail'] = 'No exact same-directory filename match in supplied inputs.'
        elif document not in allowed or document.stat().st_size > max_file:
            item['status'] = 'UNVERIFIED'
            item['detail'] = 'Document outside supplied inputs or exceeds size limit.'
        else:
            args = [str(path)] if typ == 'clear-signed message' else [str(path), str(document)]
            try:
                # Verify small documents from a bounded snapshot. A later text
                # preview must match these exact bytes, not a mutable path.
                snapshot = None
                if document.stat().st_size <= 4096:
                    with document.open('rb') as stream:
                        candidate = stream.read(4097)
                    if len(candidate) <= 4096:
                        snapshot = candidate
                if snapshot is not None:
                    with tempfile.TemporaryDirectory(prefix='pgp-verify-') as home:
                        saved = Path(home) / 'document'
                        saved.write_bytes(snapshot)
                        checked = [str(saved)] if typ == 'clear-signed message' else [str(path), str(saved)]
                        cp = subprocess.run(base+['--status-fd','1','--verify',*checked],
                                            capture_output=True,text=True,errors='replace',timeout=timeout)
                else:
                    cp = subprocess.run(base+['--status-fd','1','--verify',*args],
                                        capture_output=True,text=True,errors='replace',timeout=timeout)
                item['status'], item['signer_fingerprints'], item['status_codes'] = classify_status(cp.returncode,cp.stdout)
                if item['status'] == 'VALID' and snapshot is not None:
                    item['verified_document_sha256'] = hashlib.sha256(snapshot).hexdigest()
            except OSError:
                item['status']='UNVERIFIED'; item['detail']='Document unavailable during verification.'
            except subprocess.TimeoutExpired:
                item['status']='UNVERIFIED'; item['detail']='Verification timed out.'
        results.append(item)
    return results


def assemble_flag_parts(results, supplied_files, max_file):
    """Join FLAG_PARTn lines, using only documents whose detached signatures all verify.

    Clear-signed files are skipped: they may hold text outside the signed block.
    """
    allowed = set(supplied_files)
    documents = {}
    for item in results:
        if item['type'] == 'detached signature':
            documents.setdefault(item['document'], []).append(item['status'])
    used, excluded = {}, []
    for document, statuses in sorted(documents.items()):
        path = Path(document)
        if path not in allowed or path.stat().st_size > max_file:
            continue
        parts = FLAG_PART.findall(path.read_bytes().decode('utf-8', errors='replace'))
        bad = sorted(set(statuses) - {'VALID'})
        for number, value in parts:
            if bad:
                excluded.append({'part': int(number), 'document': document, 'status': ', '.join(bad)})
            else:
                used.setdefault(int(number), {}).setdefault(value, document)
    if not used and not excluded:
        return None
    conflicts = sorted(n for n, values in used.items() if len(values) > 1)
    candidate = None
    if used and not conflicts:
        candidate = ''.join(next(iter(used[n])) for n in sorted(used))
    return {'candidate': candidate,
            'parts': [{'part': n, 'document': d} for n in sorted(used) for d in used[n].values()],
            'excluded': sorted(excluded, key=lambda x: (x['part'], x['document'])),
            'conflicting_parts': conflicts}


def print_flag_assembly(result):
    data = result.get('flag_assembly')
    if not data:
        return
    print('[FLAG PARTS]')
    for item in data['parts']:
        print(f"  [USED] part {item['part']}: {Path(item['document']).name}")
    for item in data['excluded']:
        print(f"  [EXCLUDED] part {item['part']}: {Path(item['document']).name} ({item['status']})")
    if data['conflicting_parts']:
        print('  Not assembled: conflicting verified values for part', ', '.join(map(str, data['conflicting_parts'])))
    elif data['candidate'] is not None:
        print('[FLAG CANDIDATE]', data['candidate'])
        if any(x['status'] != 'INVALID' for x in data['excluded']):
            print('  Warning: some parts could not be checked; the candidate may be incomplete.')
