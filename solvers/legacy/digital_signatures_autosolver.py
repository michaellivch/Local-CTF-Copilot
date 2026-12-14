#!/usr/bin/env python3
"""Offline educational signature calculator and weak-parameter analyser.
No network access; never executes supplied Python. See DIGITAL_SIGNATURES_INPUT_GUIDE.md.
"""
import argparse, ast, base64, hashlib, itertools, json, math, re, secrets, time, zipfile
from pathlib import Path
try:
    import sympy as sp
except ImportError:
    sp = None

ALIASES = {}
for key, names in {
    'scheme':'algorithm type signature_scheme', 'p':'prime modulus_p', 'q':'order subgroup_order',
    'g':'generator alpha base', 'y':'public_key public_value ya', 'x':'private_key private_exponent xa secret_key',
    'k':'nonce ephemeral_exponent', 'z':'hash digest message_hash hash_value h hm',
    'message':'msg text plaintext m_text', 'hash_algorithm':'hash_alg hash_name hash_function digest_algorithm',
    'r':'signature_r', 's':'signature_s', 'n':'modulus rsa_modulus', 'e':'public_exponent',
    'd':'rsa_private_exponent', 'signature':'sig signed', 'em':'encoded_message representative',
    'salt_length':'salt_len slen', 'mgf_hash':'mgf_algorithm', 'salt_hex':'salt',
    'qx':'public_x public_key_x', 'qy':'public_y public_key_y', 'curve':'curve_name',
    'k_min':'nonce_min', 'k_max':'nonce_max', 'x_min':'private_min', 'x_max':'private_max',
    'k_high':'nonce_high', 'k_unknown_bits':'nonce_unknown_bits', 'k_low':'nonce_low', 'k_low_bits':'nonce_low_bits',
    'nonce_a':'relation_a', 'nonce_b':'relation_b nonce_delta', 'faulty_signature':'bad_signature sig_faulty',
    'correct_signature':'good_signature sig_correct', 'phi':'totient', 'm':'message_integer', 'h_base':'generator_seed', 'mask_length':'mask_len', 'em_bits':'embits',
}.items():
    for name in (key+' '+names).split(): ALIASES[name]=key
SCHEMES={'dsa':'dsa','elgamal':'elgamal','elgamal_signature':'elgamal','rsa':'rsa','rsa_raw':'rsa','textbook_rsa':'rsa','rsa_pss':'rsa-pss','rsa-pss':'rsa-pss','pss':'rsa-pss','rsa_pkcs1':'rsa-pkcs1','rsa-pkcs1':'rsa-pkcs1','pkcs1v15':'rsa-pkcs1','rsa_pkcs1_v1_5':'rsa-pkcs1','ecdsa':'ecdsa'}
STRING={'scheme','message','hash_algorithm','mgf_hash','curve','salt_hex','message_hex','message_b64','message_base64','action','seed_hex'}

def integer(v):
    if isinstance(v,bool): raise ValueError('boolean is not an integer')
    if isinstance(v,int): return v
    if isinstance(v,bytes): return int.from_bytes(v,'big')
    if isinstance(v,str):
        s=v.strip().replace('_',''); return int(s,0) if s.lower().startswith(('0x','0b','0o','-0x')) else int(s,10)
    raise ValueError('expected integer or decimal/0x string')

def norm(obj,mapping):
    out={}
    for orig,v in obj.items():
        name=mapping.get(orig,orig).lower(); key=ALIASES.get(name,name)
        if key=='z' and isinstance(v,str) and v.lower().replace('-','') in ('sha1','sha224','sha256','sha384','sha512','md5'):
            key='hash_algorithm'
        if key in STRING: out[key]=v; continue
        if isinstance(v,(dict,list,tuple)): continue
        mode=None
        for suffix in ('_hex','_b64','_base64'):
            if name.endswith(suffix): key=ALIASES.get(name[:-len(suffix)],name[:-len(suffix)]); mode=suffix; break
        if key not in ALIASES.values(): continue
        try:
            if mode=='_hex': out[key]=int(str(v).removeprefix('0x'),16)
            elif mode: out[key]=int.from_bytes(base64.b64decode(v,validate=True),'big')
            else: out[key]=integer(v)
        except (ValueError,TypeError): raise ValueError(f'cannot parse {orig}: use integer, decimal string or explicit encoding')
    return out

def literal_assignments(text):
    tree=ast.parse(text); out={}
    for node in tree.body:
        if isinstance(node,ast.Assign):
            try: value=ast.literal_eval(node.value)
            except (ValueError,SyntaxError): continue
            for target in node.targets:
                if isinstance(target,ast.Name): out[target.id]=value
    return out

def rows(obj,mapping,source,context=None):
    if isinstance(obj,list):
        return [r for i,item in enumerate(obj) for r in rows(item,mapping,f'{source}:{i+1}',context)]
    if not isinstance(obj,dict): return []
    obj={mapping.get(k,k):v for k,v in obj.items()}; base={**(context or {}),**norm(obj,{})}
    # public/private key dictionaries share context, as do params.
    for name in ('params','parameters','public_key','private_key','key'):
        if isinstance(obj.get(name),dict): base.update(norm(obj[name],{}))
    if 'signatures' in obj: return rows(obj['signatures'],mapping,source+':signatures',base)
    if 'records' in obj: return rows(obj['records'],mapping,source+':records',base)
    for sk in ('signature','sig'):
        if isinstance(obj.get(sk),(list,tuple)) and len(obj[sk])==2: base.update(zip(('r','s'),map(integer,obj[sk])))
    # Recognize flat r1,s1,h1, z_2, message2 and sig1=(r,s), numbered keys.
    groups={}
    for name,v in obj.items():
        m=re.fullmatch(r'(r|s|z|h|hash|digest|message|msg|k|nonce|signature|sig)_?(\d+)',name.lower())
        if m: groups.setdefault(int(m[2]),{})[m[1]]=v
    if groups:
        return [r for i,group in sorted(groups.items()) for r in rows(group,{},f'{source}:{i}',base)]
    return [dict(base,_source=source)] if base else []

def load_bytes(data,name,mapping):
    suffix=Path(name).suffix.lower()
    if suffix in ('.pem','.key','.der') or b'-----BEGIN ' in data[:100]:
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric import rsa,dsa,ec
        loaders=(ser.load_pem_private_key,ser.load_pem_public_key,ser.load_der_private_key,ser.load_der_public_key)
        key=None
        for fn in loaders:
            try: key=fn(data,None) if 'private' in fn.__name__ else fn(data); break
            except (ValueError,TypeError): pass
        if key is None: raise ValueError('unsupported/encrypted key')
        private=hasattr(key,'private_numbers'); nums=key.private_numbers() if private else key.public_numbers(); pub=nums.public_numbers if private else nums
        if isinstance(pub,rsa.RSAPublicNumbers): r={'n':pub.n,'e':pub.e}; r.update({'d':nums.d,'p':nums.p,'q':nums.q} if private else {})
        elif isinstance(pub,dsa.DSAPublicNumbers): r={'p':pub.parameter_numbers.p,'q':pub.parameter_numbers.q,'g':pub.parameter_numbers.g,'y':pub.y,'scheme':'dsa'}; r.update({'x':nums.x} if private else {})
        elif isinstance(pub,ec.EllipticCurvePublicNumbers): r={'qx':pub.x,'qy':pub.y,'curve':pub.curve.name,'scheme':'ecdsa'}; r.update({'x':nums.private_value} if private else {})
        else: raise ValueError('key type unsupported')
        return [dict(r,_source=name)]
    text=data.decode('utf-8-sig')
    try: obj=json.loads(text)
    except json.JSONDecodeError:
        if suffix in ('.yaml','.yml'):
            import yaml
            obj=yaml.safe_load(text)
        else: obj=literal_assignments(text)
    return rows(obj,mapping,name)

def load(path,mapping):
    p=Path(path)
    if p.is_dir(): return [r for f in sorted(p.iterdir()) if f.is_file() and f.suffix.lower() in ('.json','.py','.txt','.pem','.key','.der','.yaml','.yml','.zip') for r in load(f,mapping)]
    if p.suffix.lower()=='.zip':
        with zipfile.ZipFile(p) as z:
            return [r for info in z.infolist() if not info.is_dir() and info.file_size<=2_000_000 and Path(info.filename).suffix.lower() in ('.json','.py','.txt','.pem','.key','.der','.yaml','.yml') for r in load_bytes(z.read(info),info.filename,mapping)]
    return load_bytes(p.read_bytes(),str(p),mapping)

def msg(r):
    if 'message_hex' in r: return bytes.fromhex(r['message_hex'])
    for k in ('message_b64','message_base64'):
        if k in r: return base64.b64decode(r[k],validate=True)
    if 'message' in r: return r['message'] if isinstance(r['message'],bytes) else str(r['message']).encode()
    raise ValueError('message missing')

def digest(data,alg): return hashlib.new(alg.lower().replace('-',''),data).digest()
def zvalue(r,order=None):
    if 'z' in r: return r['z'] # already integer, no second truncation
    if 'm' in r: return r['m']
    raw=digest(msg(r),r.get('hash_algorithm','sha256')); z=int.from_bytes(raw,'big')
    if order: z >>= max(0,len(raw)*8-order.bit_length())
    return z

def inv(a,n): return pow(a,-1,n)
def congruence(a,b,n,cap=4096):
    d=math.gcd(a,n)
    if b%d or d>cap: return []
    nn=n//d; x=(b//d*inv(a//d,nn))%nn if nn>1 else 0
    return [x+i*nn for i in range(d)]

# Two common educational ECDSA curves, with explicit group arithmetic.
CURVES={
 'secp256k1':(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,0,7,0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)),
 'secp256r1':(0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,-3,0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5))}
CURVES['p-256']=CURVES['secp256r1']; CURVES['prime256v1']=CURVES['secp256r1']
def ec_add(P,Q,C):
    p,a,_,_,_=C
    if P is None:return Q
    if Q is None:return P
    x,y=P; u,v=Q
    if x==u and (y+v)%p==0:return None
    m=((3*x*x+a)*inv(2*y,p) if P==Q else (v-y)*inv(u-x,p))%p
    t=(m*m-x-u)%p; return t,(m*(x-t)-y)%p

def ec_mul(k,P,C):
    k%=C[3]; R=None
    while k:
        if k&1:R=ec_add(R,P,C)
        P=ec_add(P,P,C); k>>=1
    return R

def ec_valid(P,C):
    p,a,b,_,_=C
    return P is not None and 0<=P[0]<p and 0<=P[1]<p and (P[1]**2-P[0]**3-a*P[0]-b)%p==0

def scheme(r):
    if 'scheme' in r:
        s=SCHEMES.get(str(r['scheme']).lower());
        if not s: raise ValueError('unknown scheme')
        return s
    if 'curve' in r:return 'ecdsa'
    if 'n' in r or ('e' in r and 'p' in r and 'q' in r and 'g' not in r):return 'rsa'
    if all(k in r for k in ('p','q','g')):return 'dsa'
    if 'p' in r and 'g' in r:return 'elgamal'
    raise ValueError('specify scheme explicitly')

def setup(r):
    t=scheme(r); r['scheme']=t
    if t.startswith('rsa'):return
    if t=='ecdsa':
        C=CURVES[r.get('curve','secp256k1').lower()]; r['_curve']=C; r['_order']=C[3]
        if 'x' in r:
            if not 0<r['x']<C[3]:raise ValueError('invalid x')
            P=ec_mul(r['x'],C[4],C)
            if 'qx' in r and 'qy' in r and P!=(r['qx'],r['qy']):raise ValueError('private/public mismatch')
            r['qx'],r['qy']=P
        if 'qx' in r and 'qy' in r and not ec_valid((r['qx'],r['qy']),C):raise ValueError('invalid EC public point')
        return
    p=r['p']; q=r['q'] if t=='dsa' else p-1; r['_order']=q
    if p<3 or q<2 or (p-1)%q or (sp and not sp.isprime(p)) or (t=='dsa' and sp and not sp.isprime(q)):raise ValueError('invalid prime/order')
    if 'g' not in r and 'h_base' in r:r['g']=pow(r['h_base'],(p-1)//q,p)
    g=r['g']
    if not 1<g<p or pow(g,q,p)!=1:raise ValueError('invalid generator')
    if 'x' in r:
        if not 0<r['x']<q:raise ValueError('invalid private exponent')
        y=pow(g,r['x'],p)
        if 'y' in r and r['y']!=y:raise ValueError('private/public mismatch')
        r['y']=y
    if 'y' in r and (not 0<r['y']<p or pow(r['y'],q,p)!=1):raise ValueError('invalid public key')

def nonce_r(r,k):
    t=r['scheme']
    if t=='ecdsa':
        P=ec_mul(k,r['_curve'][4],r['_curve']); return P[0]%r['_order'] if P else 0
    u=pow(r['g'],k,r['p']);return u%r['_order'] if t=='dsa' else u

def signature(r,k,x,z):
    n=r['_order'];
    if not 0<k<n or not 0<x<n:raise ValueError('nonce/private exponent outside range')
    R=nonce_r(r,k)
    S=((z-x*R) if r['scheme']=='elgamal' else (z+x*R))*inv(k,n)%n
    if not R or (not S and r['scheme']!='elgamal'):raise ValueError('zero signature component')
    return R,S

def public_matches(r,x):
    if r['scheme']=='ecdsa':return ('qx' not in r or 'qy' not in r or ec_mul(x,r['_curve'][4],r['_curve'])==(r['qx'],r['qy']))
    return 'y' not in r or pow(r['g'],x,r['p'])==r['y']

def verify(r,z):
    R,S,n=r['r'],r['s'],r['_order']; t=r['scheme']
    if t=='elgamal':
        if not (0<R<r['p'] and 0<=S<n):return False
        return pow(r['g'],z,r['p'])==pow(r['y'],R,r['p'])*pow(R,S,r['p'])%r['p'] if 'y' in r else None
    if not (0<R<n and 0<S<n):return False
    w=inv(S,n)
    if t=='ecdsa':
        if not all(k in r for k in ('qx','qy')):return None
        C=r['_curve']; P=ec_add(ec_mul(z*w,C[4],C),ec_mul(R*w,(r['qx'],r['qy']),C),C)
        return P is not None and P[0]%n==R
    if 'y' not in r:return None
    return pow(r['g'],z*w%n,r['p'])*pow(r['y'],R*w%n,r['p'])%r['p']%n==R

def mgf1(seed,length,alg='sha256'):
    if not 0<=length<=1_000_000:raise ValueError('mask length outside supported range')
    hlen=len(digest(b'',alg)); return b''.join(digest(seed+i.to_bytes(4,'big'),alg) for i in range((length+hlen-1)//hlen))[:length]

def pss_encode(message,em_bits,alg,mgf,salt):
    h=digest(message,alg); H=digest(b'\0'*8+h+salt,alg); emlen=(em_bits+7)//8; hlen=len(H)
    if emlen<hlen+len(salt)+2:raise ValueError('RSA modulus too small for PSS hash/salt')
    DB=b'\0'*(emlen-hlen-len(salt)-2)+b'\1'+salt
    masked=bytearray(a^b for a,b in zip(DB,mgf1(H,len(DB),mgf))); masked[0]&=255>>(8*emlen-em_bits)
    return bytes(masked)+H+b'\xbc'

def pss_verify(message,em,em_bits,alg,mgf,saltlen):
    hlen=len(digest(b'',alg)); emlen=(em_bits+7)//8
    if saltlen<0 or len(em)!=emlen or emlen<hlen+saltlen+2 or em[-1]!=188:return False
    unused=8*emlen-em_bits; masked=em[:emlen-hlen-1]; H=em[-hlen-1:-1]
    if masked[0] & (255^(255>>unused)):return False
    db=bytearray(a^b for a,b in zip(masked,mgf1(H,len(masked),mgf))); db[0]&=255>>unused
    sep=len(db)-saltlen-1
    if any(db[:sep]) or db[sep]!=1:return False
    salt=bytes(db[sep+1:]); return secrets.compare_digest(em,pss_encode(message,em_bits,alg,mgf,salt))

DER_PREFIX={'sha1':'3021300906052b0e03021a05000414','sha224':'302d300d06096086480165030402040500041c','sha256':'3031300d060960864801650304020105000420','sha384':'3041300d060960864801650304020205000430','sha512':'3051300d060960864801650304020305000440','md5':'3020300c06082a864886f70d020505000410'}
def pkcs1_encode(message,n,alg):
    h=alg.lower().replace('-',''); T=bytes.fromhex(DER_PREFIX[h])+digest(message,h); size=(n.bit_length()+7)//8
    if size<len(T)+11:raise ValueError('RSA modulus too small for PKCS#1 v1.5')
    return b'\0\1'+b'\xff'*(size-len(T)-3)+b'\0'+T

class Solver:
    def __init__(self,args):self.args=args; self.results=[]; self.logs=[]; self.seen=set(); self.deadline=time.monotonic()+args.seconds
    def emit(self,r,kind,val,method,status='result'):
        key=(r.get('_source'),kind,str(val),status)
        if key not in self.seen:self.seen.add(key); self.results.append(dict(source=r.get('_source'),kind=kind,value=val,method=method,status=status))
    def log(self,r,txt):self.logs.append(f"{r.get('_source','?')}: {txt}")
    def rsa(self,r):
        t=r['scheme']; n=r.get('n'); e=r.get('e'); d=r.get('d'); p=r.get('p'); q=r.get('q')
        if p and q:
            if p==q or (sp and (not sp.isprime(p) or not sp.isprime(q))):raise ValueError('RSA p,q must be distinct primes')
            if n and n!=p*q:raise ValueError('n != p*q')
            n=p*q; self.emit(r,'n',n,'p*q'); phi=(p-1)*(q-1); self.emit(r,'phi',phi,'Euler totient')
            if e and d is None:d=inv(e,phi)
        if n is None or n<2:raise ValueError('valid n or p,q required')
        if d is None and e and 'phi' in r:d=inv(e,r['phi'])
        if d is not None:self.emit(r,'d',d,'private exponent')
        alg=r.get('hash_algorithm','sha256'); mgf=r.get('mgf_hash',alg); size=(n.bit_length()+7)//8; em_bits=n.bit_length()-1
        hlen=len(digest(b'',alg)); slen=r.get('salt_length',hlen)
        if t=='rsa-pss' and (slen<0 or slen>size):raise ValueError('invalid salt length')
        has_msg=any(k in r for k in ('message','message_hex','message_b64','message_base64'))
        em=r.get('em')
        if t=='rsa' and em is None and (has_msg or 'z' in r or 'm' in r):em=zvalue(r)
        if t=='rsa-pkcs1' and has_msg:em=int.from_bytes(pkcs1_encode(msg(r),n,alg),'big')
        sig=r.get('signature',r.get('s'))
        if sig is not None and e:
            if not 0<=sig<n:raise ValueError('signature out of range')
            v=pow(sig,e,n); self.emit(r,'recovered_representative',v,'s^e mod n')
            if t=='rsa-pss' and has_msg:
                L=(em_bits+7)//8; ok=v.bit_length()<=L*8 and pss_verify(msg(r),v.to_bytes(L,'big'),em_bits,alg,mgf,slen); self.emit(r,'valid',ok,'RSA-PSS verification')
            elif em is not None:self.emit(r,'valid',v==em,'RSA verification')
        if d is not None and sig is None:
            if t=='rsa-pss' and has_msg:
                salt=bytes.fromhex(r['salt_hex']) if 'salt_hex' in r else secrets.token_bytes(slen)
                if len(salt)!=slen:raise ValueError('salt length mismatch')
                em=int.from_bytes(pss_encode(msg(r),em_bits,alg,mgf,salt),'big')
            if em is not None:
                if not 0<=em<n:raise ValueError('representative must be < n')
                s=pow(em,d,n); self.emit(r,'signature',s,'RSA signing'); self.emit(r,'signature_hex',s.to_bytes(size,'big').hex(),'RSA signing')
        # Offline CRT consistency analysis of supplied faulty samples.
        if 'faulty_signature' in r:
            bad=r['faulty_signature']; good=r.get('correct_signature',sig)
            diff=(good-bad) if good is not None else (pow(bad,e,n)-em) if e and em is not None else None
            if diff is not None:
                f=math.gcd(diff,n)
                if 1<f<n:self.emit(r,'factor',f,'CRT fault consistency'); self.emit(r,'factor',n//f,'CRT fault consistency')
        if 'signature' in r and e and em is None and t=='rsa':self.log(r,'No expected message/hash: representative recovered but signature validity unknown.')
    def recover(self,r,k,method):
        n=r['_order']; k%=n
        if not k or math.gcd(k,n)!=1 or nonce_r(r,k)!=r['r']:return
        z=r['_z']; R,S=r['r'],r['s']; rhs=z-k*S if r['scheme']=='elgamal' else k*S-z
        for x in congruence(R,rhs,n):
            if x and public_matches(r,x) and signature(r,k,x,z)==(R,S):
                has_public=('qx' in r and 'qy' in r) if r['scheme']=='ecdsa' else 'y' in r
                self.emit(r,'nonce',k,method,'verified' if has_public else 'candidate')
                self.emit(r,'private_key',x,method,'verified' if has_public else 'candidate')
    def finite(self,r):
        setup(r); n=r['_order']; t=r['scheme']
        if 'x' not in r and ('x_min' in r or 'x_max' in r):
            lo=max(1,r.get('x_min',1)); hi=min(n-1,r.get('x_max',self.args.small_bound))
            if ('y' in r or ('qx' in r and 'qy' in r)):
                for candidate in itertools.islice(range(lo,hi+1),self.args.small_bound):
                    if time.monotonic()>self.deadline:break
                    if public_matches(r,candidate):
                        r['x']=candidate;self.emit(r,'private_key',candidate,'bounded private exponent search','verified');break
        if 'x' in r:
            self.emit(r,'public_key',[r['qx'],r['qy']] if t=='ecdsa' else r['y'],'public key derivation')
        try:z=zvalue(r,n if t in ('dsa','ecdsa') else None)
        except ValueError:return
        r['_z']=z
        if 'r' not in r or 's' not in r:
            if 'x' in r and 'k' in r:
                R,S=signature(r,r['k'],r['x'],z); self.emit(r,'signature',[R,S],'signature generation')
            return
        ok=verify(r,z); self.emit(r,'valid',ok,'signature verification','result' if ok is not None else 'candidate')
        if ok is False:return
        if 'k' in r:self.recover(r,r['k'],'known nonce')
    def pair(self,a,b):
        if a['scheme']!=b['scheme'] or a['_order']!=b['_order']:return
        t=a['scheme']; n=a['_order']
        if any(a.get(k)!=b.get(k) for k in (('curve','qx','qy') if t=='ecdsa' else ('p','g','y'))):return
        R1,S1,Z1=a['r'],a['s'],a['_z'];R2,S2,Z2=b['r'],b['s'],b['_z']
        if (R1,S1,Z1)==(R2,S2,Z2):return
        # k2 = A*k1+B, eliminate x. ElGamal has opposite sign for x.
        relations=[]
        if R1==R2:relations.extend([(1,0),(-1,0)] if t=='ecdsa' else [(1,0)])
        if 'nonce_a' in b or 'nonce_b' in b:relations.append((b.get('nonce_a',1),b.get('nonce_b',0)))
        if t=='dsa' and 'y' in a and 'y' in b:
            # DSA verification exposes the full group element g^k, before reduction mod q.
            def elem(r):
                w=inv(r['s'],n); return pow(r['g'],r['_z']*w%n,r['p'])*pow(r['y'],r['r']*w%n,r['p'])%r['p']
            u,v=elem(a),elem(b)
        elif t=='elgamal':u,v=R1,R2
        else:u=v=None
        if u is not None:
            p,g=a['p'],a['g']; table={pow(g,j,p):j for j in range(-self.args.relation_b,self.args.relation_b+1)}
            for A in range(-self.args.relation_a,self.args.relation_a+1):
                B=table.get(v*inv(pow(u,A,p),p)%p)
                if B is not None:relations.append((A,B))
        for A,B in set(relations):
            if time.monotonic()>self.deadline:return
            # R2*(S1*k-Z1)=R1*(S2*(A*k+B)-Z2) (sign cancels).
            for k in congruence(R2*S1-R1*S2*A,R2*Z1+R1*(S2*B-Z2),n):
                k2=(A*k+B)%n
                if not k2 or math.gcd(k2,n)!=1 or nonce_r(b,k2)!=R2:continue
                rhs=Z1-S1*k if t=='elgamal' else S1*k-Z1
                for x in congruence(R1,rhs,n):
                    if x and public_matches(b,x) and signature(b,k2,x,Z2)==(R2,S2):
                        method=f'related nonce A={A}, B={B}'; self.recover(a,k,method); self.recover(b,k2,method)
    def dlog(self,r,target,lo,hi):
        # Bounded baby-step giant-step in a finite field; table sizes are capped.
        if hi<lo:return None
        p,g=r['p'],r['g']; width=math.isqrt(hi-lo)+1
        if width>self.args.small_bound:return None
        table={}; z=1
        for j in range(width):
            if j%256==0 and time.monotonic()>self.deadline:return None
            table.setdefault(z,j);z=z*g%p
        v=target*inv(pow(g,lo,p),p)%p; jump=inv(pow(g,width,p),p)
        for i in range(width+1):
            if i%256==0 and time.monotonic()>self.deadline:return None
            if v in table:
                k=lo+i*width+table[v]
                if k<=hi and pow(g,k,p)==target:return k
            v=v*jump%p
        return None
    def search(self,r):
        if 'k' in r or any(v['kind']=='private_key' and v['source']==r.get('_source') for v in self.results):return
        n=r['_order']; lo=r.get('k_min',1); hi=r.get('k_max',min(n-1,self.args.small_bound)); step=1
        if 'k_high' in r and 'k_unknown_bits' in r:
            bits=r['k_unknown_bits'];
            if not 0<=bits<=4096:raise ValueError('invalid unknown bits')
            lo=r['k_high']<<bits;hi=lo+(1<<bits)-1
        if 'k_low' in r and 'k_low_bits' in r:
            bits=r['k_low_bits'];
            if not 0<=bits<=4096:raise ValueError('invalid low bits')
            step=1<<bits; lo=r['k_low'];hi=r.get('k_max',min(n-1,lo+step*(self.args.small_bound-1)))
        lo=max(1,lo); hi=min(n-1,hi)
        if hi<lo:return
        if step==1 and r['scheme']!='ecdsa':
            target=r['r'] if r['scheme']=='elgamal' else None
            if r['scheme']=='dsa' and 'y' in r:
                w=inv(r['s'],n);target=pow(r['g'],r['_z']*w%n,r['p'])*pow(r['y'],r['r']*w%n,r['p'])%r['p']
            if target is not None:
                found=self.dlog(r,target,lo,hi)
                if found is not None:
                    self.recover(r,found,'bounded BSGS nonce search');return
        for k in itertools.islice(range(lo,hi+1,step),self.args.small_bound):
            if time.monotonic()>self.deadline:return
            if nonce_r(r,k)==r['r']:
                self.recover(r,k,'bounded nonce search')
                if any(v['kind']=='private_key' and v['source']==r.get('_source') for v in self.results):return
        self.log(r,'No further key recovered within nonce-search limits.')
    def solve(self,records):
        sigs=[]
        for r in records:
            try:
                if r.get('action')=='mgf1':
                    result=mgf1(bytes.fromhex(r['seed_hex']),r['mask_length'],r.get('hash_algorithm','sha256'));self.emit(r,'mask_hex',result.hex(),'MGF1');continue
                if r.get('action')=='pss_encode':
                    alg=r.get('hash_algorithm','sha256');result=pss_encode(msg(r),r['em_bits'],alg,r.get('mgf_hash',alg),bytes.fromhex(r['salt_hex']));self.emit(r,'encoded_message_hex',result.hex(),'EMSA-PSS encoding');continue
                t=scheme(r);r['scheme']=t
                if t.startswith('rsa'):self.rsa(r);continue
                self.finite(r)
                if all(k in r for k in ('r','s','_z')) and verify(r,r['_z']) is not False:sigs.append(r)
            except (ValueError,KeyError,TypeError,ZeroDivisionError) as exc:self.log(r,f'skipped: {exc}')
        for a,b in itertools.islice(itertools.combinations(sigs,2),10000):
            if time.monotonic()>self.deadline:break
            try:self.pair(a,b)
            except (ValueError,KeyError,TypeError,ZeroDivisionError) as exc:self.log(a,f'pair skipped: {exc}')
        for r in sigs:
            if time.monotonic()>self.deadline:break
            try:self.search(r)
            except (ValueError,KeyError,TypeError) as exc:self.log(r,f'search skipped: {exc}')
        return self

def args_parser():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('files',nargs='*'); p.add_argument('--map',action='append',default=[]); p.add_argument('--scheme'); p.add_argument('--profile',choices=['fast','balanced','deep'],default='balanced'); p.add_argument('--small-bound',type=int); p.add_argument('--seconds',type=float);p.add_argument('--relation-a',type=int);p.add_argument('--relation-b',type=int);p.add_argument('--verbose',action='store_true');p.add_argument('--save');p.add_argument('--self-test',action='store_true');return p

def settings(a):
    vals={'fast':(1000,3,3,32),'balanced':(20000,15,16,256),'deep':(200000,60,100,2000)}[a.profile]
    for k,v in zip(('small_bound','seconds','relation_a','relation_b'),vals):
        if getattr(a,k) is None:setattr(a,k,v)
        if getattr(a,k)<0:raise ValueError(f'{k} must be nonnegative')
    return a

def merge(records):
    # Only combine unambiguous parameter-only file with records; conflicts never overwritten.
    if len(records)<2:return records
    keys=[r for r in records if not any(k in r for k in ('r','s','signature','message','message_hex','message_b64','z','m','em','faulty_signature','correct_signature'))]
    if len(keys)!=1:return records
    shared=keys[0]; others=[r for r in records if r is not shared]
    if any(any(k in r and r[k]!=v for k,v in shared.items() if k!='_source') for r in others):return records
    return [{**{k:v for k,v in shared.items() if k!='_source'},**r} for r in others]

def main(argv=None):
    p=args_parser(); a=settings(p.parse_args(argv))
    if a.self_test:return self_test()
    if not a.files:p.error('supply a file or --self-test')
    mapping=dict(item.split('=',1) for item in a.map); records=[]; errors=[]
    for f in a.files:
        try:records.extend(load(f,mapping))
        except Exception as e:errors.append(f'{f}: {e}')
    records=merge(records)
    if a.scheme:
        for r in records:r.setdefault('scheme',a.scheme)
    solver=Solver(a).solve(records)
    print('DIGITAL SIGNATURES AUTOSOLVER — RESULTS\n'+'='*68)
    print(f'Records: {len(records)} | Results: {len(solver.results)}')
    for v in solver.results:print(f"[{v['kind']}] {v['value']} | {v['method']} | {v['status']} | {v['source']}")
    print('\nFLAG SUMMARY — POSSIBLE SUBMISSION VALUES\n'+'='*68)
    candidates=[v for v in solver.results if v['kind'] in ('private_key','nonce','signature','signature_hex','d','factor','phi','n','public_key','recovered_representative','valid','mask_hex','encoded_message_hex') and v['value'] is not None]
    if not candidates:print('No submission candidate recovered.')
    for v in candidates:
        print(f"FLAG CANDIDATE ({v['kind']}, {v['status']}): {v['value']}")
        if v['kind'] in ('private_key','d','recovered_representative') and type(v['value']) is int and v['value']>=0:
            raw=v['value'].to_bytes(max(1,(v['value'].bit_length()+7)//8),'big')
            try:
                t=raw.decode('utf-8')
                if t.isprintable():print('    UTF-8 candidate:',repr(t))
            except UnicodeDecodeError:pass
            for flag in re.findall(rb'[A-Za-z0-9_]{2,24}\{[^{}\r\n]{1,256}\}',raw):print('    TEXT FLAG:',flag.decode('ascii',errors='replace'))
    print('Candidates are mathematical results, not proof of the expected challenge answer.')
    if a.verbose or not candidates:
        for log in errors+solver.logs:print('-',log)
    else:
        for log in errors:print('-',log)
    if a.save:Path(a.save).write_text(json.dumps({'results':solver.results,'diagnostics':errors+solver.logs},indent=2))
    return 0 if records else 1

def self_test():
    a=settings(args_parser().parse_args(['--profile','fast'])); tests=[]
    def check(name,func):
        try:assert func();tests.append((name,True));print('PASS',name)
        except Exception as e:tests.append((name,False));print('FAIL',name,repr(e))
    def run(obj):return Solver(a).solve(rows(obj,{},'test')).results
    def got(results,kind,value):return any(v['kind']==kind and v['value']==value for v in results)
    p,q,g,x,k=607,101,pow(2,6,607),37,29
    params={'scheme':'dsa','p':p,'q':q,'g':g,'y':pow(g,x,p)}
    r=dict(params,x=x);setup(r)
    R1,S1=signature(r,k,x,17);R2,S2=signature(r,k,x,42);R3,S3=signature(r,2*k+5,x,42)
    one={'r':R1,'s':S1,'z':17}; two={'r':R2,'s':S2,'z':42};three={'r':R3,'s':S3,'z':42}
    check('DSA public key',lambda:got(run({'scheme':'dsa','p':p,'q':q,'g':g,'x':x}),'public_key',params['y']))
    check('DSA sign',lambda:got(run({**params,'x':x,'k':k,'z':17}),'signature',[R1,S1]))
    check('DSA verify',lambda:got(run({**params,**one}),'valid',True))
    check('DSA invalid',lambda:got(run({**params,**one,'s':0}),'valid',False))
    check('DSA known nonce',lambda:got(run({**params,**one,'k':k}),'private_key',x))
    check('DSA repeated nonce',lambda:got(run({**params,'signatures':[one,two]}),'private_key',x))
    check('DSA affine nonce',lambda:got(run({**params,'signatures':[one,three]}),'private_key',x))
    check('DSA flat numbered fields',lambda:got(run({**params,'r1':R1,'s1':S1,'h1':17,'r2':R2,'s2':S2,'h2':42}),'private_key',x))
    check('DSA no public key candidates',lambda:any(v['kind']=='private_key' and v['value']==x and v['status']=='candidate' for v in run({**{a:b for a,b in params.items() if a!='y'},**one,'k':k})))
    check('DSA bounded BSGS',lambda:got(run({**params,**one,'k_min':20,'k_max':40}),'private_key',x))
    check('DSA partial nonce',lambda:got(run({**params,**one,'k_high':k>>2,'k_unknown_bits':2}),'private_key',x))
    check('DSA bounded private exponent',lambda:got(run({**params,'x_min':30,'x_max':40}),'private_key',x))
    eg={'scheme':'elgamal','p':467,'g':2,'x':127};setup(eg);y=eg['y']; r1,s1=signature(eg,53,127,123);r2,s2=signature(eg,53,127,456)
    ep={'scheme':'elgamal','p':467,'g':2,'y':y}
    check('ElGamal verify',lambda:got(run({**ep,'z':123,'r':r1,'s':s1}),'valid',True))
    check('ElGamal reuse',lambda:got(run({**ep,'signatures':[{'z':123,'r':r1,'s':s1},{'z':456,'r':r2,'s':s2}]}),'private_key',127))
    check('RSA raw sign',lambda:got(run({'scheme':'rsa','p':61,'q':53,'e':17,'z':65}),'signature',pow(65,2753,3233)))
    check('RSA raw verify',lambda:got(run({'n':3233,'e':17,'z':65,'signature':pow(65,2753,3233)}),'valid',True))
    check('RSA faulty CRT sample',lambda:got(run({'scheme':'rsa','n':3233,'correct_signature':100,'faulty_signature':161}),'factor',61))
    check('MGF1 known construction',lambda:mgf1(b'abc',40)==(hashlib.sha256(b'abc'+b'\0'*4).digest()+hashlib.sha256(b'abc'+b'\0\0\0\1').digest())[:40])
    check('MGF1 CLI record',lambda:got(run({'action':'mgf1','seed_hex':'616263','mask_length':40}),'mask_hex',mgf1(b'abc',40).hex()))
    em=pss_encode(b'hello',1023,'sha256','sha256',b'\0'*32)
    check('PSS encode CLI record',lambda:got(run({'action':'pss_encode','message':'hello','em_bits':1023,'salt_hex':'00'*32}),'encoded_message_hex',em.hex()))
    check('PSS encode verify',lambda:pss_verify(b'hello',em,1023,'sha256','sha256',32))
    check('PSS wrong message',lambda:not pss_verify(b'bad',em,1023,'sha256','sha256',32))
    check('PSS zero salt',lambda:pss_verify(b'hello',pss_encode(b'hello',1023,'sha256','sha256',b''),1023,'sha256','sha256',0))
    for curve in ('secp256k1','secp256r1'):
        ec={'scheme':'ecdsa','curve':curve,'x':127};setup(ec); R,S=signature(ec,53,127,123); R2,S2=signature(ec,53,127,456); ecp={k:v for k,v in ec.items() if k in ('scheme','curve','qx','qy')}
        check(curve+' verify',lambda:got(run({**ecp,'z':123,'r':R,'s':S}),'valid',True))
        check(curve+' known nonce',lambda:got(run({**ecp,'z':123,'r':R,'s':S,'k':53}),'private_key',127))
        check(curve+' reuse',lambda:got(run({**ecp,'signatures':[{'z':123,'r':R,'s':S},{'z':456,'r':R2,'s':S2}]}),'private_key',127))
        check(curve+' sign-normalized reuse',lambda:got(run({**ecp,'signatures':[{'z':123,'r':R,'s':S},{'z':456,'r':R2,'s':ec['_order']-S2}]}),'private_key',127))
    check('literal Python bytes and tuples',lambda:literal_assignments("message=b'abc'\nsig1=(1,2)\n")=={'message':b'abc','sig1':(1,2)})
    check('alias hash and flat signatures',lambda:len(rows({'p':607,'q':101,'generator':g,'public_key':params['y'],'sig1':[R1,S1],'h1':17,'sig2':[R2,S2],'h2':42},{},'test'))==2)
    check('explicit encoding',lambda:norm({'z_hex':'10','message_hex':'6162'},{})=={'z':16,'message_hex':'6162'})
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa,padding
        from cryptography.hazmat.primitives import hashes,serialization
        key=rsa.generate_private_key(public_exponent=65537,key_size=1024);nums=key.private_numbers(); pub=nums.public_numbers
        for label,pa in [('rsa-pss',padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32)),('rsa-pkcs1',padding.PKCS1v15())]:
            obj={'scheme':label,'n':pub.n,'e':pub.e,'message':'abc','hash_algorithm':'sha256'}
            real=key.sign(b'abc',pa,hashes.SHA256()); check(label+' library interoperability verify',lambda:got(run({**obj,'signature':int.from_bytes(real,'big')}),'valid',True))
            ours=next(v['value'] for v in run({**obj,'d':nums.d}) if v['kind']=='signature');
            def verify_library():key.public_key().verify(ours.to_bytes(128,'big'),b'abc',pa,hashes.SHA256());return True
            check(label+' library interoperability sign',verify_library)
        pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        check('PEM private key parse',lambda:load_bytes(pem,'key.pem',{})[0]['d']==nums.d)
    except ImportError:print('SKIP cryptography interoperability tests (optional dependency missing)')
    passed=sum(ok for _,ok in tests);print(f'{passed}/{len(tests)} tests passed');return int(passed!=len(tests))

if __name__=='__main__':raise SystemExit(main())
