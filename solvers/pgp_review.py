"""Summarize local OpenPGP evidence; a certification path is not ownertrust."""
from collections import defaultdict, deque
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
import tempfile


def recipient_ids(packet_text):
    return sorted({x.upper() for x in re.findall(r'(?im)^:pubkey enc packet:.*?\bkeyid\s+([0-9a-f]{16})\b', packet_text)})


def review(rows):
    keys = {}; secret = defaultdict(set); subids = defaultdict(set); primary = {}; roots = set(); edges = set(); messages = {}
    for r in rows:
        v, source, kind = r['value'], r['source'], r['category']
        if kind == 'OpenPGP key' and isinstance(v, dict):
            fp = v.get('fingerprint'); typ = v.get('type')
            if not fp: continue
            if typ in ('pub', 'sec'):
                primary[source] = fp
                keys.setdefault(fp, {'fingerprint':fp,'uids':set(),'files':set()})['files'].add(source)
                if typ == 'sec': secret[fp].add(source)
                if typ == 'pub' and Path(source).name.lower() == 'root.asc': roots.add(fp)
            elif typ in ('sub','ssb') and source in primary:
                if typ == 'ssb': subids[(primary[source],source)].add(v['key_id'].upper())
        elif kind == 'user ID' and source in primary:
            keys[primary[source]]['uids'].add(v)
        elif kind == 'checked certification' and isinstance(v,dict):
            edges.add((v['signer'],v['target']))
        elif kind == 'OpenPGP object' and v == 'encrypted message': messages.setdefault(source,[])
        elif kind == 'recipient key IDs': messages[source] = v
    adj=defaultdict(set)
    for a,b in edges: adj[a].add(b)
    paths={}
    if len(roots)==1:
        root=next(iter(roots)); paths[root]=[root]; q=deque([root])
        while q:
            a=q.popleft()
            for b in sorted(adj[a]):
                if b not in paths: paths[b]=paths[a]+[b]; q.append(b)
    message_rows=[]
    for source,ids in sorted(messages.items()):
        matches=[]
        for fp,files in sorted(secret.items()):
            for f in sorted(files):
                keyids={fp[-16:].upper()}|subids[(fp,f)]
                for kid in sorted(set(ids)&keyids-{'0000000000000000'}):
                    matches.append({'key_id':kid,'fingerprint':fp,'file':f,'path':paths.get(fp,[])})
        message_rows.append({'file':source,'recipient_ids':ids,'matches':matches})
    return {'keys':{fp:{'fingerprint':fp,'uids':sorted(k['uids']),'files':sorted(k['files'])} for fp,k in sorted(keys.items())},'secret_files':sorted({f for fs in secret.values() for f in fs}),'edges':[list(e) for e in sorted(edges)],'root_candidates':sorted(roots),'paths':paths,'messages':message_rows}


def decrypt_command(message,key):
    message,key=(shlex.quote(os.path.relpath(p)) for p in (message,key))
    return f'python main.py pgp-decrypt {message} --key {key}'


def print_review(result):
    d=result['pgp_review']; keys=d['keys']
    def label(fp):
        u=keys.get(fp,{}).get('uids',[])
        return (u[0]+' ['+fp[-16:]+']') if u else fp
    print('OPENPGP — EVIDENCE SUMMARY')
    signatures=[r['value'] for r in result.get('summary',[]) if r['category']=='document signature']
    if signatures:
        print('[DOCUMENT SIGNATURES]')
        for item in signatures:
            print(f"  [{item['status']}] {item['document']}")
            print('    Signature:', item['signature'])
            for fp in item['signer_fingerprints']: print('    Signer fingerprint:',fp)
            if item.get('detail'): print('    Detail:',item['detail'])
        print('Valid:',sum(x['status']=='VALID' for x in signatures),'| Invalid:',sum(x['status']=='INVALID' for x in signatures),'| Other:',sum(x['status'] not in ('VALID','INVALID') for x in signatures))
        print('Signature validity does not establish signer identity or trust.')
    # Display an existing candidate; no additional solver operation.
    from solvers import pgp_signatures
    flag_renderer = getattr(pgp_signatures, 'print_flag_assembly', None)
    if callable(flag_renderer):
        flag_renderer(result)
    print(f"Unique primary keys: {len(keys)} | Secret-key files: {len(d['secret_files'])} | Valid certifications: {len(d['edges'])}")
    roots=d['root_candidates']
    if len(roots)==1:
        print('[ROOT CANDIDATE]',label(roots[0]),'(from root.asc; confirm in challenge instructions)')
        print('[CERTIFICATION PATHS]')
        for fp,path in sorted(d['paths'].items(),key=lambda x:(len(x[1]),x[0])):
            if len(path)>1: print('  '+' -> '.join(label(x) for x in path))
        print('Keys not reached from root candidate:',len(set(keys)-set(d['paths'])))
    elif not signatures or d['messages'] or d['edges']: print('[ROOT] No unique root.asc anchor; consult challenge instructions.')
    if d['messages']: print('[MESSAGES]')
    for m in d['messages']:
        print('  File:',m['file'])
        print('  Recipient key IDs:',', '.join(m['recipient_ids']) or 'unknown / unavailable')
        for match in m['matches']:
            print('  [MATCHING SECRET KEY]',match['file'])
            print('    Identity:',label(match['fingerprint']))
            print('    Certification path:', ' -> '.join(label(x) for x in match['path']) or 'not reached from root candidate')
        if not m['matches']: print('  No explicit recipient match; inspect packet metadata.')
    print('Valid certifications do not by themselves establish ownertrust, identity or authorization.')
    if result.get('explicit_decryption'):
        print('[DECRYPTION] Selected message decrypted; plaintext displayed only in terminal.')
    elif d['messages']:
        print('No message decrypted. Use pgp-decrypt with an explicitly chosen supplied key.')
        commands=[decrypt_command(m['file'],x['file']) for m in d['messages'] for x in m['matches']]
        for command in dict.fromkeys(commands): print('  '+command)
        if not commands: print('Syntax: python main.py pgp-decrypt MESSAGE --key KEY')
    elif not signatures:
        print('No encrypted message detected.')
    print('Use --verbose for original rows; JSON retains full metadata.')
    for msg in result.get('diagnostics',[]): print('[DIAGNOSTIC]',msg)
    print('Status:',result.get('status','unknown'))
    from core.outcome import print_outcome
    print_outcome(result)


def decrypt_local(message,key,timeout=30):
    """Explicitly selected exercise files only; no key search or passphrase guessing."""
    from solvers.advanced import gpg_inventory, MAX_FILE
    message,key=Path(message).resolve(strict=True),Path(key).resolve(strict=True)
    if not shutil.which('gpg'): raise ValueError('GnuPG unavailable')
    if not all(p.is_file() and p.stat().st_size<=MAX_FILE for p in (message,key)):
        raise ValueError('Choose two local files, each at most 5 MB')
    data=review(gpg_inventory([message,key],timeout))
    if not any(m['file']==str(message) and any(x['file']==str(key) for x in m['matches']) for m in data['messages']):
        raise ValueError('No explicit recipient key ID match for the selected secret key')
    with tempfile.TemporaryDirectory(prefix='ctf-decrypt-') as home:
        base=['gpg','--no-options','--homedir',home,'--batch','--no-tty','--no-auto-key-retrieve','--pinentry-mode','loopback','--passphrase','']
        cp=subprocess.run(base+['--import',str(key)],capture_output=True,timeout=timeout)
        if cp.returncode: raise ValueError('Selected secret key import failed')
        cp=subprocess.run(base+['--status-fd','2','--decrypt',str(message)],capture_output=True,timeout=timeout)
        if cp.returncode or b'[GNUPG:] DECRYPTION_OKAY' not in cp.stderr:
            raise ValueError('Decryption failed (key may require passphrase or integrity check failed); no plaintext released')
        return cp.stdout
