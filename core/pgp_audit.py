"""Bounded, offline OpenPGP format and public identity audit. Never decrypts/imports private keys."""
import base64
import binascii
from collections import defaultdict
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath

MAX_BYTES = 5_000_000
MAX_FILES = 200
MAX_PACKETS = 4096
TAGS = {1:'public-key encrypted session key',2:'signature',3:'symmetric-key encrypted session key',4:'one-pass signature',5:'secret key',6:'public key',7:'secret subkey',8:'compressed data',9:'encrypted data',10:'marker',11:'literal data',12:'trust',13:'user ID',14:'public subkey',17:'user attribute',18:'integrity-protected encrypted data',19:'modification detection',20:'AEAD encrypted data',21:'padding'}
ARMOR = re.compile(rb'^-----BEGIN PGP (MESSAGE|PUBLIC KEY BLOCK|PRIVATE KEY BLOCK|SIGNATURE|SIGNED MESSAGE)-----$')


def crc24(data):
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def armor_info(data):
    lines = data.splitlines()
    if not lines or not ARMOR.fullmatch(lines[0]):
        return None
    label = ARMOR.fullmatch(lines[0]).group(1).decode('ascii')
    result = {'label':label, 'headers':[], 'integrity':'not checked'}
    i = 1
    while i < len(lines) and lines[i]:
        name, sep, value = lines[i].partition(b':')
        if not sep or not re.fullmatch(rb'[A-Za-z][A-Za-z0-9-]*',name):
            raise ValueError('Malformed armor header')
        result['headers'].append({'name':name.decode('ascii'), 'value':value.strip().decode('utf-8','replace')[:1024]})
        if i > 50: raise ValueError('Too many armor headers')
        i += 1
    if i == len(lines): raise ValueError('Missing armor header separator')
    if label == 'SIGNED MESSAGE':
        result['integrity'] = 'clear-signed; use signature verification'
        return result, None
    end = ('-----END PGP '+label+'-----').encode('ascii')
    body = []; checksum = None
    for line in lines[i+1:]:
        if line == end: break
        if line.startswith(b'='):
            if checksum is not None: raise ValueError('Repeated armor checksum')
            checksum = line[1:]
        else:
            if checksum is not None: raise ValueError('Data after armor checksum')
            body.append(line)
    else: raise ValueError('Missing matching armor footer')
    try:
        raw = base64.b64decode(b''.join(body),validate=True)
        if checksum is not None:
            expected = base64.b64decode(checksum,validate=True)
            if len(expected)!=3: raise ValueError('Invalid armor checksum length')
            result['integrity'] = 'CRC24 matches (not authentication)' if crc24(raw)==int.from_bytes(expected,'big') else 'CRC24 mismatch'
        else: result['integrity'] = 'CRC24 absent; not authentication'
    except binascii.Error as exc: raise ValueError('Malformed armor base64') from exc
    return result,raw


def packets(data):
    """Return bounded outer packet metadata, including streaming lengths."""
    out=[]; pos=0
    def take(n):
        nonlocal pos
        if pos+n>len(data): raise ValueError('Truncated packet header')
        x=data[pos:pos+n]; pos+=n; return int.from_bytes(x,'big')
    def length(n):
        if n<192: return n,False
        if n<224: return ((n-192)<<8)+take(1)+192,False
        if n==255: return take(4),False
        return 1<<(n&31),True
    while pos<len(data):
        if len(out)>=MAX_PACKETS: raise ValueError('Packet count limit exceeded')
        start=pos; c=take(1)
        if not c&128: raise ValueError('Invalid packet header')
        partial=False
        if c&64:
            tag=c&63; size,partial=length(take(1))
        else:
            tag=(c>>2)&15; t=c&3
            size=take(1<<t) if t!=3 else len(data)-pos
        entry={'offset':start,'tag':tag,'name':TAGS.get(tag,'unknown'),'length':size}
        if partial:
            total=0; chunks=0
            entry['partial']=True
            while True:
                chunks+=1
                if chunks>MAX_PACKETS: raise ValueError('Partial segment count limit exceeded')
                if pos+size>len(data):
                    entry.update(length=None,note='Truncated partial-body segment'); break
                pos+=size; total+=size
                if not partial:
                    entry.update(length=total,segments=chunks); break
                if pos==len(data):
                    entry.update(length=None,note='Partial-body stream missing final length'); break
                try: size,partial=length(take(1))
                except ValueError:
                    entry.update(length=None,note='Truncated partial-body length'); break
            out.append(entry)
            if entry['length'] is None: return out
        else:
            if pos+size>len(data): raise ValueError('Truncated packet body')
            out.append(entry); pos+=size
    if not out: raise ValueError('No packets')
    return out


def lifecycle(code, expires, now=None):
    """Do not interpret GnuPG trust codes as independent identity verification."""
    if code == 'r': return 'revoked'
    if code == 'd': return 'disabled'
    if code == 'e': return 'expired'
    if code == 'i': return 'invalid'
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if expires and expires.isdigit() and int(expires)>0 and int(expires)<=now:
        return 'expired'
    return 'no lifecycle issue reported; identity not established'


def packet_features(tags):
    features=[]
    for subset,label in [({1},'public-key encrypted session key'),({3},'passphrase-encrypted session key'),({5,7},'secret-key material (not exported)'),({6,14},'public-key material'),({2,4},'signature material'),({8},'compressed layer'),({11},'literal data packet'),({18,20},'integrity-protected encryption format'),({9},'legacy encrypted-data packet')]:
        if tags & subset: features.append(label)
    return features


def archive_member(info):
    name=info.filename
    normalized=name.replace('\\','/')
    path=PurePosixPath(normalized)
    mode=(info.external_attr>>16)&0o170000
    issues=[]
    if path.is_absolute() or '..' in path.parts or re.match(r'^[A-Za-z]:',normalized): issues.append('unsafe extraction path')
    if mode==0o120000: issues.append('symbolic link')
    if info.flag_bits&1: issues.append('encrypted member')
    if info.file_size>MAX_BYTES: issues.append('large member')
    return {'name':name,'size':info.file_size,'compressed_size':info.compress_size,'issues':issues}


def public_metadata(path,home,timeout):
    if not shutil.which('gpg'): return [],'GnuPG unavailable'
    base=['gpg','--no-options','--homedir',home,'--batch','--no-tty','--no-auto-key-retrieve','--with-colons','--with-fingerprint','--show-keys',str(path)]
    cp=subprocess.run(base,capture_output=True,text=True,errors='replace',timeout=timeout)
    if cp.returncode: return [],'GnuPG could not parse public key'
    keys=[]; current=None; record=None
    for line in cp.stdout.splitlines():
        parts=line.split(':')
        if len(parts)<10: continue
        kind=parts[0]
        if kind in ('pub','sub'):
            record={'fingerprint':None,'algorithm':parts[3],'bits':parts[2],
                    'key_id':parts[4],'created':parts[5],'validity_code':parts[1],
                    'expires':parts[6],'capabilities':parts[11] if len(parts)>11 else '',
                    'lifecycle':lifecycle(parts[1],parts[6])}
            if kind=='pub':
                current=record; current.update(uids=[],uid_records=[],subkeys=[]); keys.append(current)
            elif current: current['subkeys'].append(record)
        elif kind=='fpr' and record is not None and record['fingerprint'] is None:
            record['fingerprint']=parts[9]
        elif kind=='uid' and current:
            current['uids'].append(parts[9])
            current['uid_records'].append({'uid':parts[9],'validity_code':parts[1],
                                           'lifecycle':lifecycle(parts[1],parts[6])})
    return [k for k in keys if k['fingerprint']],None


def audit(paths,expected=None,timeout=10):
    if not 1<=timeout<=60: raise ValueError('Timeout must be 1–60 seconds')
    if expected is not None:
        expected=expected.replace(' ','').upper()
        if not re.fullmatch(r'(?:[0-9A-F]{40}|[0-9A-F]{64})',expected): raise ValueError('Expected fingerprint must be a full 40- or 64-digit fingerprint')
    files=set()
    for raw in paths:
        p=Path(raw).expanduser()
        if p.is_symlink(): raise ValueError('Symlink inputs are not accepted')
        if not p.exists(): raise ValueError(f'Input not found: {p}')
        for f in (p.rglob('*') if p.is_dir() else [p]):
            if f.is_symlink() or not f.is_file() or any(x in ('.git','.venv','reports','__pycache__') for x in f.parts): continue
            files.add(f.resolve())
            if len(files)>MAX_FILES: raise ValueError('Maximum 200 files')
    result={'mode':'pgp-audit','files':[],'uid_conflicts':[],'expected_fingerprint':expected,'notes':['Armor headers and packet structure are not authentication.','Only public-key metadata is inspected; no private key material or decrypted data is exported.','Archives are inventoried, not extracted.']}
    identities=defaultdict(set)
    with tempfile.TemporaryDirectory(prefix='pgp-audit-') as home:
        for p in sorted(files):
            item={'file':str(p),'type':'other','size':p.stat().st_size}; result['files'].append(item)
            if item['size']>MAX_BYTES: item['note']='Skipped: file exceeds 5 MB'; continue
            data=p.read_bytes()
            try:
                if data.startswith(b'PK\x03\x04') or data.startswith(b'PK\x05\x06'):
                    item['type']='zip archive'
                    with zipfile.ZipFile(p) as z:
                        info=z.infolist(); item['members']=[archive_member(x) for x in info[:200]]; item['member_count']=len(info)
                        item['members_omitted']=max(0,len(info)-200)
                    continue
                raw=data; arm=armor_info(data)
                if arm is not None:
                    item['armor'],raw=arm; item['type']='OpenPGP armor'
                    if raw is None:
                        item['features']=['clear-signed message']; continue
                elif not data or not data[0]&128 or p.suffix.lower() not in ('.pgp','.gpg','.sig','.asc','.key','.bin'):
                    continue
                item['packets']=packets(raw)
                item['type']='OpenPGP packet structure'
                tags={x['tag'] for x in item['packets']}
                item['features']=packet_features(tags)
                if any(x['tag']==9 for x in item['packets']): item['warning']='Legacy encrypted data does not establish integrity'
                if 6 in tags and not tags & {5,7}:
                    keys,error=public_metadata(p,home,timeout); item['public_keys']=keys
                    if error: item['note']=error
                    for key in keys:
                        fp=key['fingerprint']
                        if expected: key['expected_fingerprint_match']=fp.upper()==expected
                        for uid in key['uids']: identities[uid].add(fp)
                        if key['algorithm'] in ('1','2','3') and key['bits'].isdigit() and int(key['bits'])<2048: key['warning']='RSA key below 2048 bits; unsuitable for modern use'
                if tags & {5,7}: item['note']='Secret-key packet present; body not displayed or imported'
            except (ValueError,OSError,zipfile.BadZipFile,subprocess.TimeoutExpired) as exc:
                item['note']=str(exc)
    result['uid_conflicts']=[{'uid':uid,'fingerprints':sorted(fps)} for uid,fps in sorted(identities.items()) if len(fps)>1]
    result['summary']={
        'pgp_files':sum('armor' in f or 'packets' in f for f in result['files']),
        'public_fingerprints':sorted({k['fingerprint'] for f in result['files'] for k in f.get('public_keys',[])}),
        'features':sorted({v for f in result['files'] for v in f.get('features',[])}),
        'files_with_notes':sum('note' in f for f in result['files']),
        'uid_conflicts':len(result['uid_conflicts']),
        'expected_fingerprint_present':None if expected is None else any(k.get('expected_fingerprint_match') for f in result['files'] for k in f.get('public_keys',[])),
    }
    return result


def print_summary(result):
    summary=result['summary']
    print('OPENPGP — FORMAT AND IDENTITY AUDIT')
    print('Recognized PGP files:',summary['pgp_files'])
    print('Unique public fingerprints:',len(summary['public_fingerprints']))
    for feature in summary['features']: print('  [FORMAT]',feature)
    print('Conflicting UIDs:',summary['uid_conflicts'])
    if summary['expected_fingerprint_present'] is not None:
        print('Expected public fingerprint present:',summary['expected_fingerprint_present'])
    for conflict in result['uid_conflicts']:
        print('[DUPLICATE UID]',repr(conflict['uid']),'; '.join(conflict['fingerprints']))
    for item in result['files']:
        for key in item.get('public_keys',[]):
            for record in [key,*key.get('subkeys',[])]:
                if record['lifecycle'] in ('expired','revoked','invalid','disabled'):
                    print('[KEY STATUS]',record['fingerprint'],record['lifecycle'])
        if 'warning' in item: print('[WARNING]',item['file'],item['warning'])
    print('Format and key metadata only; not signature verification or authorization.')


def print_audit(result):
    print('MODE: PGP AUDIT — read-only format and public identity checks')
    print_summary(result)
    print('Files:',len(result['files']))
    for item in result['files']:
        print(f"\n[{item['type'].upper()}] {item['file']}")
        if 'armor' in item:
            for h in item['armor']['headers']: print('  Armor header (untrusted):',h['name'],repr(h['value']))
            print('  Armor integrity:',item['armor']['integrity'])
        for packet in item.get('packets',[]):
            print('  Packet:',packet['tag'],packet['name'],'length:',packet['length'],packet.get('note',''))
        for k in item.get('public_keys',[]):
            print('  Fingerprint:',k['fingerprint'],'| validity code:',k['validity_code'],'| bits:',k['bits'])
            print('  Lifecycle:',k['lifecycle'],'| capabilities:',k['capabilities'])
            for sub in k['subkeys']: print('  Subkey:',sub['fingerprint'],'| lifecycle:',sub['lifecycle'],'| capabilities:',sub['capabilities'])
            for uid in k['uids']: print('  UID (unverified):',repr(uid))
            if 'expected_fingerprint_match' in k: print('  Expected fingerprint:', 'MATCH' if k['expected_fingerprint_match'] else 'MISMATCH')
            if 'warning' in k: print('  Warning:',k['warning'])
        for member in item.get('members',[]): print('  Archive member:',repr(member['name']),member['size'],'bytes', '; '.join(member['issues']))
        if item.get('members_omitted'): print('  Additional archive members omitted:',item['members_omitted'])
        if 'note' in item: print('  Note:',item['note'])
    for conflict in result['uid_conflicts']: print('[DUPLICATE UID]',repr(conflict['uid']),'; '.join(conflict['fingerprints']))
    for note in result['notes']: print('[INFO]',note)
    print('For document signature verification: python main.py solve PATH --method pgp')
