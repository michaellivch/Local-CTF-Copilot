"""Offline, explicitly parameterized cryptographic calculations and format inspection."""
import hashlib
import hmac
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

METHODS = ('hash', 'mac', 'kdf', 'dh', 'aes', 'pgp', 'cert', 'ssh', 'pcap')
HASHES = {'md5','sha1','sha224','sha256','sha384','sha512','sha3_256','sha3_512'}
MAX_FILE = 5_000_000


def files_for(paths):
    found = set()
    for raw in paths:
        p = Path(raw).expanduser().resolve(strict=True)
        for f in (p.rglob('*') if p.is_dir() else [p]):
            if f.is_file() and not f.is_symlink() and not any(x in ('.git','.venv','reports','__pycache__') for x in f.parts):
                found.add(f.resolve())
                if len(found)>200: raise ValueError('Maximum 200 input files')
    return sorted(found)


def kind(path):
    with path.open('rb') as f: b=f.read(4096)
    from solvers.pgp_signatures import signature_type
    if b'-----BEGIN PGP ' in b or signature_type(path,b) or path.suffix.lower() in ('.pgp','.gpg'): return 'pgp'
    if b'-----BEGIN CERTIFICATE-----' in b or path.suffix.lower() in ('.cer','.crt','.der'): return 'cert'
    if b.startswith((b'ssh-rsa ',b'ssh-ed25519 ',b'ecdsa-sha2-')) or b'-----BEGIN OPENSSH ' in b: return 'ssh'
    if b[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x0a\x0d\x0d\x0a',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'): return 'pcap'
    return None


def read_json(path):
    if path.suffix.lower()!='.json' or path.stat().st_size>MAX_FILE: return None
    try: return json.loads(path.read_text(encoding='utf-8-sig'))
    except (ValueError, UnicodeError): return None


def detect_record(obj):
    if not isinstance(obj,dict): return None
    scheme=str(obj.get('scheme',obj.get('algorithm',''))).lower().replace('-','_')
    if scheme in METHODS: return scheme
    if scheme in HASHES and ('message_hex' in obj or 'message' in obj): return 'hash'
    if scheme.startswith('hmac') or scheme=='cmac': return 'mac'
    if scheme in ('pbkdf2','pbkdf2_hmac','scrypt'): return 'kdf'
    if scheme in ('diffie_hellman','diffiehellman'): return 'dh'
    if scheme.startswith('aes_'): return 'aes'
    return None


def detect(paths):
    out=set()
    for f in files_for(paths):
        if f.stat().st_size>MAX_FILE: continue
        k=kind(f) or detect_record(read_json(f))
        if k: out.add(k)
    return sorted(out)


def row(category,value,source,method,verification='not applicable'):
    return dict(category=category,value=value,source=str(source),method=method,verification=verification)


def bytefield(obj,name):
    if name+'_hex' in obj: return bytes.fromhex(obj[name+'_hex'])
    if name in obj and isinstance(obj[name],str): return obj[name].encode('utf-8')
    raise ValueError('Missing '+name+' or '+name+'_hex')


def hash_name(obj,default='sha256'):
    a=str(obj.get('hash_algorithm',obj.get('digest_algorithm',default))).lower().replace('-','_')
    a={'sha_1':'sha1','sha_256':'sha256','sha_512':'sha512'}.get(a,a)
    if a not in HASHES: raise ValueError('Unsupported hash algorithm: '+a)
    return a


def compare_digest(obj,name,value):
    expected=obj.get(name+'_hex')
    return 'matches supplied value' if expected is not None and hmac.compare_digest(bytes.fromhex(expected),value) else ('does not match supplied value' if expected is not None else 'computed; no expected value supplied')


def compute(method,obj,source):
    if method=='hash':
        name=hash_name(obj,str(obj.get('algorithm','sha256')).lower() if str(obj.get('algorithm','')).lower() in HASHES else 'sha256')
        v=hashlib.new(name,bytefield(obj,'message')).digest()
        return [row('digest',v.hex(),source,name,compare_digest(obj,'digest',v))]
    if method=='mac':
        scheme=str(obj.get('algorithm','')).lower().replace('-','_')
        default=scheme.removeprefix('hmac_') if scheme.startswith('hmac_') else 'sha256'
        name=hash_name(obj,default)
        if scheme=='cmac':
            from cryptography.hazmat.primitives import cmac
            from cryptography.hazmat.primitives.ciphers import algorithms
            c=cmac.CMAC(algorithms.AES(bytefield(obj,'key'))); c.update(bytefield(obj,'message')); v=c.finalize(); name='AES-CMAC'
        else:
            v=hmac.new(bytefield(obj,'key'),bytefield(obj,'message'),name).digest(); name='HMAC-'+name
        return [row('authentication tag',v.hex(),source,name,compare_digest(obj,'tag',v))]
    if method=='kdf':
        if str(obj.get('algorithm','pbkdf2')).lower()=='scrypt': raise ValueError('scrypt not implemented; PBKDF2 supported')
        n=obj['iterations']; length=obj.get('dklen',32)
        if type(n)!=int or not 1<=n<=2_000_000 or type(length)!=int or not 1<=length<=128: raise ValueError('PBKDF2 limits: 1–2M iterations, 1–128 bytes')
        v=hashlib.pbkdf2_hmac(hash_name(obj),bytefield(obj,'password'),bytefield(obj,'salt'),n,length)
        return [row('derived value',v.hex(),source,'PBKDF2-HMAC',compare_digest(obj,'derived',v))]
    if method=='dh':
        p=int(obj['p']); x=int(obj['private_exponent']); peer=int(obj['peer_public'])
        if not (3<p and p.bit_length()<=8192 and 0<x<p and 1<peer<p-1): raise ValueError('Invalid or out-of-range DH parameters')
        return [row('shared secret',pow(peer,x,p),source,'DH with explicitly supplied private exponent','computed; peer authentication not established')]
    if method=='aes':
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESCCM
        key=bytefield(obj,'key'); data=bytefield(obj,'ciphertext'); mode=str(obj.get('mode',str(obj.get('algorithm','')).removeprefix('aes_'))).lower()
        if mode in ('gcm','ccm'):
            tag=bytefield(obj,'tag'); aad=bytefield(obj,'aad') if 'aad' in obj or 'aad_hex' in obj else None
            c=AESGCM(key) if mode=='gcm' else AESCCM(key,tag_length=len(tag))
            plain=c.decrypt(bytefield(obj,'nonce'),data+tag,aad); verification='authentication tag verified'
        else:
            mode_cls={'cbc':modes.CBC,'ctr':modes.CTR,'cfb':modes.CFB,'ofb':modes.OFB,'ecb':modes.ECB}.get(mode)
            if mode_cls is None: raise ValueError('Specify mode: ecb/cbc/ctr/cfb/ofb/gcm/ccm')
            m=mode_cls() if mode=='ecb' else mode_cls(bytefield(obj,'iv'))
            d=Cipher(algorithms.AES(key),m).decryptor(); plain=d.update(data)+d.finalize(); verification='decrypted with supplied key; integrity not established'
            if obj.get('padding')=='pkcs7':
                from cryptography.hazmat.primitives.padding import PKCS7
                u=PKCS7(128).unpadder(); plain=u.update(plain)+u.finalize()
        try: text=plain.decode('utf-8'); value=repr(text) if text.isprintable() else plain.hex()
        except UnicodeError: value=plain.hex()
        return [row('plaintext',value,source,'AES-'+mode.upper(),verification),row('plaintext hex',plain.hex(),source,'AES-'+mode.upper(),verification)]
    raise ValueError('Unsupported calculation')


def gpg_inventory(paths,timeout,supplied_files=None):
    if not shutil.which('gpg'): raise ValueError('Install GnuPG (macOS: brew install gnupg)')
    results=[]
    with tempfile.TemporaryDirectory(prefix='ctf-gpg-') as home:
        base=['gpg','--no-options','--homedir',home,'--batch','--no-tty','--no-auto-key-retrieve','--with-colons','--with-fingerprint']
        public_paths=[]; signatures=[]
        from solvers.pgp_signatures import signature_type, verify_signatures
        for path in paths:
            with path.open('rb') as f: start=f.read(4096)
            typ=signature_type(path,start)
            if typ:
                signatures.append((path,typ))
                results.append(row('OpenPGP object',typ,path,'armor or signature packet header'))
                continue
            if b'PGP MESSAGE' in start:
                results.append(row('OpenPGP object','encrypted message' if b'PGP MESSAGE' in start else 'detached signature',path,'armor header'))
                if b'PGP MESSAGE' in start:
                    from solvers.pgp_review import recipient_ids
                    packets=subprocess.run(base+['--list-packets',str(path)],capture_output=True,text=True,errors='replace',timeout=timeout)
                    results.append(row('recipient key IDs',recipient_ids(packets.stdout),path,'GnuPG packet metadata; recipient ID is not proof of identity'))
                continue
            cp=subprocess.run(base+['--import-options','show-only','--dry-run','--import',str(path)],capture_output=True,text=True,errors='replace',timeout=timeout)
            if (cp.returncode==0 and b'-----BEGIN PGP PUBLIC KEY BLOCK-----' in start
                    and any(line.startswith('pub:') for line in cp.stdout.splitlines())
                    and not any(line.startswith(('sec:','ssb:')) for line in cp.stdout.splitlines())):
                public_paths.append(path)
            current=None
            for line in cp.stdout.splitlines():
                parts=line.split(':')
                if parts[0] in ('pub','sec','sub','ssb'):
                    current={'type':parts[0],'bits':parts[2],'key_id':parts[4],'created':parts[5],'expires':parts[6]}
                    results.append(row('OpenPGP key',current,path,'GnuPG key metadata'))
                elif parts[0]=='fpr' and current is not None and 'fingerprint' not in current: current['fingerprint']=parts[9]
                elif parts[0]=='uid': results.append(row('user ID',parts[9],path,'GnuPG metadata; identity not authenticated'))
            if not cp.stdout.strip(): results.append(row('diagnostic',cp.stderr.strip()[:500] or 'No key metadata found',path,'GnuPG'))
        # Import only public armor into this temporary home, never secret keys.
        for path in public_paths:
            cp=subprocess.run(base+['--import',str(path)],capture_output=True,text=True,errors='replace',timeout=timeout)
            if cp.returncode: results.append(row('diagnostic',cp.stderr[:500],path,'public key import'))
        if public_paths:
            cp=subprocess.run(base+['--check-sigs'],capture_output=True,text=True,errors='replace',timeout=timeout)
            target=None; uid=None; primary=False
            for line in cp.stdout.splitlines():
                f=line.split(':')
                if f[0]=='pub': target=None; uid=None; primary=True
                elif f[0]=='sub': primary=False; uid=None
                elif f[0]=='fpr' and primary and target is None: target=f[9]
                elif f[0]=='uid': uid=f[9]
                elif f[0]=='sig' and len(f)>10 and f[1]=='!' and target and uid and f[10][:2] in ('10','11','12','13'):
                    signer=f[4]
                    if not target.endswith(signer):
                        matches={r['value'].get('fingerprint') for r in results if r['category']=='OpenPGP key' and r['value'].get('type')=='pub' and r['value'].get('fingerprint','').endswith(signer)}
                        if len(matches)==1:
                            results.append(row('checked certification',{'signer':next(iter(matches)),'target':target,'user_id':uid},'temporary public keyring','GnuPG --check-sigs','signature valid; trust and identity not established'))
        for item in verify_signatures(base,signatures,paths if supplied_files is None else supplied_files,timeout,MAX_FILE):
            results.append(row('document signature',item,item['signature'],'GnuPG --verify',item['status']))
    return results


def inspect_file(method,path,timeout):
    if method=='cert':
        from cryptography import x509
        b=path.read_bytes(); c=x509.load_pem_x509_certificate(b) if b'-----BEGIN CERTIFICATE-----' in b else x509.load_der_x509_certificate(b)
        from cryptography.hazmat.primitives import hashes
        return [row('certificate',{'subject':c.subject.rfc4514_string(),'issuer':c.issuer.rfc4514_string(),'serial':str(c.serial_number),'sha256':c.fingerprint(hashes.SHA256()).hex(),'not_before':str(c.not_valid_before_utc),'not_after':str(c.not_valid_after_utc)},path,'X.509 parse; chain not validated')]
    if method=='ssh':
        from cryptography.hazmat.primitives.serialization import load_ssh_public_key, Encoding, PublicFormat
        import base64
        b=path.read_bytes().strip(); k=load_ssh_public_key(b); encoded=k.public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH).split()[1]
        fp=base64.b64encode(hashlib.sha256(base64.b64decode(encoded)).digest()).decode().rstrip('=')
        return [row('SSH fingerprint','SHA256:'+fp,path,'public key parse; host identity not validated')]
    if method=='pcap':
        if not shutil.which('tshark'): raise ValueError('TShark unavailable; install Wireshark CLI or open the capture in Wireshark')
        # Offline, bounded protocol inventory; no decryption or traffic generation.
        fields=['frame.number','_ws.col.Protocol','ip.src','ip.dst','wlan.sa','wlan.da','tcp.srcport','tcp.dstport','udp.srcport','udp.dstport']
        cmd=['tshark','-n','-r',str(path),'-c','1000','-T','fields','-E','separator=\t']
        for f in fields: cmd+=['-e',f]
        cp=subprocess.run(cmd,capture_output=True,text=True,errors='replace',timeout=timeout)
        if cp.returncode: raise ValueError(cp.stderr[:600])
        from collections import Counter
        counts=Counter(line.split('\t')[1] for line in cp.stdout.splitlines() if '\t' in line)
        return [row('protocol inventory',dict(counts),path,'TShark first 1000 frames'),row('packet fields',{'columns':fields,'preview':cp.stdout.splitlines()[:20]},path,'TShark offline preview')]
    raise ValueError('Unsupported file type')


def run(paths,method,timeout=30):
    files=files_for(paths); rows=[]; errors=[]
    selected=[]
    for f in files:
        if f.stat().st_size>MAX_FILE:
            errors.append(f'{f.name}: exceeds 5 MB limit'); continue
        k=kind(f); obj=read_json(f)
        if method in ('pgp','cert','ssh','pcap') and k==method: selected.append(f)
        elif isinstance(obj,dict) and (detect_record(obj)==method or (len(files)==1 and detect_record(obj) is None)) and method in ('hash','mac','kdf','dh','aes'):
            try: rows.extend(compute(method,obj,f))
            except Exception as e: errors.append(f'{f.name}: {type(e).__name__}: {e}')
    if method=='pgp' and selected:
        try: rows.extend(gpg_inventory(selected,timeout,files))
        except (OSError,ValueError,subprocess.TimeoutExpired) as e: errors.append(str(e))
    elif method in ('cert','ssh','pcap'):
        for f in selected:
            try: rows.extend(inspect_file(method,f,timeout))
            except Exception as e: errors.append(f'{f.name}: {type(e).__name__}: {e}')
    result = {'method':method,'inputs':[str(f) for f in files],'candidates':[method],'summary':rows,'status':'completed' if rows and not errors else 'partial' if rows else 'needs_input','diagnostics':errors or ([] if rows else ['No matching records; consult knowledge/ADVANCED_V08.md.']), 'note':'Offline computations and metadata inspection. No inference of key ownership or trust.'}

    if method=='pgp':
        from solvers.pgp_review import review
        result['pgp_review']=review(rows)
        from solvers.pgp_signatures import assemble_flag_parts
        assembly=assemble_flag_parts([r['value'] for r in rows if r['category']=='document signature'],files,MAX_FILE)
        if assembly: result['flag_assembly']=assembly
    return result
