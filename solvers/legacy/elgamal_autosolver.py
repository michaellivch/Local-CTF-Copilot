#!/usr/bin/env python3
"""Offline finite-field ElGamal exercise solver. Python 3.10+, SymPy.
Course: q=prime, alpha=generator, XA=x, YA=y, k=nonce, K=shared mask.
Canonical fields: p,g,y,x,k,K,c1,c2. Does not execute input code or use network.
"""
import argparse, ast, base64, csv, io, itertools, json, math, random, re, time, zipfile
from collections import defaultdict
from pathlib import Path
import sympy as sp
from sympy.ntheory.modular import crt

PROFILES={'fast':(10000,100000,1000,5),'balanced':(100000,1000000,10000,20),'deep':(500000,100000000,100000,60)}
def inv(a,p): return pow(int(a),-1,int(p))
def encrypt(m,p,g,y,k): return pow(g,k,p),m*pow(y,k,p)%p
def decrypt(c1,c2,p,x): return c2*inv(pow(c1,x,p),p)%p
def unmask(c2,K,p): return c2*inv(K,p)%p
def as_bytes(m): return int(m).to_bytes(max(1,(int(m).bit_length()+7)//8),'big')
def congruence(a,b,n,cap=10000):
    """Solve a*x=b mod n; the coefficient may not be invertible."""
    d=math.gcd(a,n)
    if b%d or d>cap: return []
    t=n//d; z=(b//d)*inv(a//d,t)%t if t>1 else 0
    return [z+i*t for i in range(d)]

def bsgs(g,h,p,lo,hi,steps,deadline):
    """Baby-step giant-step in [lo,hi], using O(sqrt(hi-lo+1)) storage."""
    if hi<lo or math.gcd(g,p)!=1 or math.gcd(h,p)!=1: return None
    m=math.isqrt(hi-lo)+1
    if m>steps: return None
    table={}; v=1
    for j in range(m):
        if j%256==0 and time.monotonic()>deadline: return None
        table.setdefault(v,j); v=v*g%p
    gamma=h*inv(pow(g,lo,p),p)%p; factor=inv(pow(g,m,p),p)
    for i in range(m):
        if i%256==0 and time.monotonic()>deadline: return None
        if gamma in table:
            x=lo+i*m+table[gamma]
            if x<=hi and pow(g,x,p)==h: return x
        gamma=gamma*factor%p
    return None

def group_order(p,g,hint,limit):
    """Derive the exact generator order if full factorization is available."""
    n=hint or p-1
    if n<1 or pow(g,n,p)!=1: return None,{}
    if n.bit_length()<=384:
        f={int(r):int(e) for r,e in sp.factorint(n,limit=limit).items()}
    else:
        # Large smooth group orders: trial division only, avoid unbounded general factoring.
        remainder=n; f={}
        for r in sp.primerange(2,min(limit,100000)+1):
            r=int(r)
            while remainder%r==0:
                f[r]=f.get(r,0)+1; remainder//=r
            if remainder==1: break
        if remainder>1: f[remainder]=f.get(remainder,0)+1
    if not all(sp.isprime(r) for r in f): return None,f
    for r in f:
        while f[r] and pow(g,n//r,p)==1: n//=r; f[r]-=1
    return n,{r:e for r,e in f.items() if e}

def pollard_rho_log(g,h,p,n,steps,deadline):
    """Memory-light DLP search in a certified prime-order subgroup."""
    if n<2 or not sp.isprime(n) or pow(g,n,p)!=1 or pow(h,n,p)!=1 or g==1: return None
    rng=random.Random(314159)
    def step(v):
        X,a,b=v
        if X%3==0: return X*X%p,2*a%n,2*b%n
        if X%3==1: return X*g%p,(a+1)%n,b
        return X*h%p,a,(b+1)%n
    for _ in range(4):
        a,b=rng.randrange(n),rng.randrange(n); start=(pow(g,a,p)*pow(h,b,p)%p,a,b)
        slow=fast=start
        for i in range(steps):
            if i%256==0 and time.monotonic()>deadline: return None
            slow=step(slow); fast=step(step(fast))
            if slow[0]==fast[0]:
                den=(fast[2]-slow[2])%n
                if den:
                    z=(slow[1]-fast[1])*inv(den,n)%n
                    if pow(g,z,p)==h: return z
                break
    return None

def pohlig_hellman(g,h,p,order,factors,steps,deadline):
    """Solve one discrete log per prime-power factor; combine via CRT."""
    if not order or pow(h,order,p)!=1: return None
    if order==1: return 0 if h==1 else None
    residues=[]; moduli=[]
    for r,e in factors.items():
        if math.isqrt(r-1)+1>steps*4: return None
        z=0; base=pow(g,order//r,p)
        for j in range(e):
            if time.monotonic()>deadline: return None
            w=pow(h*inv(pow(g,z,p),p)%p,order//r**(j+1),p)
            d=bsgs(base,w,p,0,r-1,steps,deadline)
            if d is None and math.isqrt(r-1)+1<=steps*4: d=pollard_rho_log(base,w,p,r,steps*4,deadline)
            if d is None: return None
            z+=d*r**j
        residues.append(z); moduli.append(r**e)
    z=int(crt(moduli,residues)[0]); return z if pow(g,z,p)==h else None

class Solver:
    def __init__(self,args):
        self.args=args; steps,small,limit,seconds=PROFILES[args.profile]
        self.steps=args.max_steps or steps; self.small=args.small_bound or small
        self.limit=args.factor_limit or limit; self.deadline=time.monotonic()+(args.seconds or seconds)
        self.results=[]; self.seen=set(); self.groups={}; self.logs={}; self.messages=[]; self.events=set()
    def log(self,msg):
        if msg not in self.events:
            self.events.add(msg)
            if self.args.verbose: print('[INFO]',msg)
    def dlog(self,p,g,h,order=None,lo=None,hi=None):
        g%=p; h%=p; key=(p,g,h,order,lo,hi)
        if key in self.logs: return self.logs[key]
        z=None; method=None
        if lo is not None or hi is not None:
            low=0 if lo is None else lo; high=low+self.small if hi is None else hi
        else: low=0; high=min(self.small,p-2)
        if time.monotonic()<self.deadline:
            z=bsgs(g,h,p,low,high,self.steps,self.deadline); method='interval/small exponent BSGS'
        if z is None and lo is None and hi is None and time.monotonic()<self.deadline:
            n=order or p-1
            if n>self.small and pow(g,n,p)==1 and math.gcd(h,p)==1:
                t=bsgs(g,inv(h,p),p,1,min(self.small,n-1),self.steps,self.deadline)
                if t is not None: z=n-t; method='near group order / inverse BSGS'
        if z is None and time.monotonic()<self.deadline:
            group=(p,g,order)
            if group not in self.groups: self.groups[group]=group_order(p,g,order,self.limit)
            n,f=self.groups[group]
            if n:
                z=pohlig_hellman(g,h,p,n,f,self.steps,self.deadline); method='Pohlig–Hellman'
            if z is None:
                z=bsgs(g,h,p,0,(n or order or p-1)-1,self.steps,self.deadline); method='full BSGS'
            if z is None and n and sp.isprime(n) and math.isqrt(n)<=self.steps*4:
                z=pollard_rho_log(g,h,p,n,self.steps*4,self.deadline); method='Pollard rho DLP'
        ans=(z,method if z is not None else None); self.logs[key]=ans
        if z is None: self.log('Discrete log not found within search/memory limits (BSGS / PH / bounded rho).')
        else: self.log(f'Discrete log recovered by {method}.')
        return ans
    def emit(self,kind,method,r,value,**extra):
        key=(kind,r.get('p'),r.get('g'),r.get('y'),r.get('c1'),r.get('c2'),value,extra.get('exponent'),extra.get('modulus'))
        if key in self.seen: return
        self.seen.add(key); self.results.append(dict(kind=kind,method=method,source=r.get('_source',''),value=value,**extra))
        if kind=='plaintext': self.messages.append((r,value))
    def plain(self,r,K,method):
        p=r['p']; c2=r.get('c2')
        if c2 is None or not K%p: return
        m=unmask(c2,K,p)
        if 'm' in r and r['m']%p!=m: self.log('Known plaintext contradicts candidate mask.'); return
        self.emit('plaintext',method,r,m,K=K%p)
    def private(self,r,x,method):
        p=r['p']; g=r.get('g'); y=r.get('y')
        if x<0 or (g is not None and y is not None and pow(g,x,p)!=y%p): return
        if 'c1' in r and r.get('order',0)>0 and pow(r['c1'],r['order'],p)!=1:
            self.log('C1 outside supplied subgroup; private decryption skipped.'); return
        self.emit('private_exponent',method,r,x)
        if 'c1' in r: self.plain(r,pow(r['c1'],x,p),method)
    def nonce(self,r,k,method):
        p=r['p']; g=r.get('g'); y=r.get('y')
        if k<0 or (g is not None and 'c1' in r and pow(g,k,p)!=r['c1']%p): return
        self.emit('nonce',method,r,k)
        if y is not None: self.plain(r,pow(y,k,p),method)

# -------------------- Input: literals only, never exec/eval --------------------
ALIASES={}
for canonical,aliases in {
 'p':'p modulus prime prime_modulus mod', 'q':'q', 'g':'g alpha α generator base',
 'x':'x xa x_a private_key private_exponent secret_exponent secret_key priv',
 'y':'y ya y_a h beta β public_key public_value pub', 'k':'k nonce ephemeral_exponent ephemeral_key randomness',
 'K':'shared_secret shared_key mask session_key', 'c1':'c1 c_1 gamma γ u a', 'c2':'c2 c_2 delta δ v b',
 'm':'m plaintext message known_plaintext knownplaintext known_message knownmessage m_known', 'order':'order group_order subgroup_order',
 'x_min':'x_min', 'x_max':'x_max', 'k_min':'k_min', 'k_max':'k_max',
 'x_low':'x_low x_known_low', 'x_low_bits':'x_low_bits', 'k_low':'k_low k_known_low', 'k_low_bits':'k_low_bits',
 'x_high':'x_high', 'x_unknown_bits':'x_unknown_bits', 'k_high':'k_high', 'k_unknown_bits':'k_unknown_bits',
 'nonce_delta':'nonce_delta k_delta', 'seed_min':'seed_min', 'seed_max':'seed_max', 'prng':'prng', 'r':'r', 's':'s', 'hash':'hash digest message_hash z',
 'scheme':'scheme algorithm', 'recipient':'recipient', 'id':'id label', 'prefix':'prefix known_prefix',
 'suffix':'suffix known_suffix', 'unknown_bytes':'unknown_bytes', 'alphabet':'alphabet', 'block_size':'block_size',
 'mask_order':'mask_order public_key_order', 'split_bound':'split_bound',
 }.items():
    ALIASES.update({a:canonical for a in aliases.split()})
GLOBAL={'p','q','g','y','x','order','scheme','recipient','x_min','x_max','k_min','k_max','x_low','x_low_bits','k_low','k_low_bits','x_high','x_unknown_bits','k_high','k_unknown_bits','block_size'}
STRING={'scheme','recipient','id','prefix','suffix','alphabet','prng'}
def canon(k,mapping):
    k=mapping.get(str(k),str(k)); low=k.lower(); mode=None
    for suffix,typ in [('_base64','b64'),('_b64','b64'),('_hex','hex'),('_text','text')]:
        if low.endswith(suffix): low=low[:-len(suffix)]; mode=typ; break
    return ('K' if k.split('_')[0]=='K' else ALIASES.get(low)),mode

def number(v,mode=None):
    if isinstance(v,bool): return None
    if isinstance(v,int): return v
    if isinstance(v,bytes): return int.from_bytes(v,'big')
    if not isinstance(v,str): return None
    s=v.strip()
    try:
        if mode=='text': return int.from_bytes(v.encode(),'big')
        if mode=='b64': return int.from_bytes(base64.b64decode(''.join(s.split()),validate=True),'big')
        if mode=='hex': return int(s.removeprefix('0x'),16)
        s=s.replace('_','')
        if re.fullmatch(r'[+-]?\d+',s): return int(s)
        if re.fullmatch(r'0[xX][0-9a-fA-F]+|0[bB][01]+',s): return int(s,0)
        if re.fullmatch(r'[0-9a-fA-F]+',s) and re.search('[a-fA-F]',s): return int(s,16)
    except (ValueError,TypeError): pass
    return None

def normalize(d,mapping):
    out={}
    for key,v in d.items():
        k,mode=canon(key,mapping)
        if not k or isinstance(v,(list,tuple,dict)): continue
        if k in STRING: out[k]=str(v); continue
        z=number(v,mode)
        if k=='m' and isinstance(v,str) and (z is None or (mode is None and not re.fullmatch(r'[+-]?\d+|0[xX][0-9a-fA-F]+|0[bB][01]+',v.strip()))): z=number(v,'text')
        if z is not None: out[k]=z
    return out

def named_cipher_records(obj, mapping, source, ctx):
    """Recognize explicitly labelled known/target ciphertexts without guessing order.
    Accept c1_known, known_c1, C1Known, ciphertext_known=(c1,c2), etc.
    Only combine components with the same label; never copy known M onto target.
    """
    groups = defaultdict(dict)
    labels = {'known':'known','knownplaintext':'known','knownmessage':'known',
              'flag':'target','target':'target','secret':'target','unknown':'target'}
    fields = {'c1':'c1','gamma':'c1','c2':'c2','delta':'c2','m':'m',
              'plaintext':'m','message':'m','ciphertext':'pair','cipher':'pair',
              'ct':'pair','encrypted':'pair'}
    conflicts = set()
    def put(label, field, value):
        if field in groups[label] and groups[label][field] != value:
            conflicts.add(label)
        groups[label][field] = value
    def add(label, field, value, mode=None):
        if field == 'pair':
            if isinstance(value, dict):
                for f,z in normalize(value,mapping).items():
                    if f in ('c1','c2','m','k','K','nonce_delta'): put(label,f,z)
            elif isinstance(value,(list,tuple)) and len(value)==2:
                a,b = (number(v,mode) for v in value)
                if a is not None and b is not None:
                    put(label,'c1',a); put(label,'c2',b)
        else:
            z=number(value,mode)
            if field=='m' and isinstance(value,str) and mode is None:
                # Labelled plaintext strings are text unless explicitly numeric.
                if not re.fullmatch(r'[+-]?\d+|0[xX][0-9a-fA-F]+|0[bB][01]+',value.strip()):
                    z=number(value,'text')
            if z is not None: put(label,field,z)
    consumed=set()
    for key,value in obj.items():
        name=mapping.get(str(key),str(key)).lower(); mode=None
        for suffix,typ in (('_base64','b64'),('_b64','b64'),('_hex','hex'),('_text','text')):
            if name.endswith(suffix): name=name[:-len(suffix)]; mode=typ; break
        name=re.sub(r'[^a-z0-9]','',name)
        if name in ('knownplaintext','knownmessage','mknown','plaintextknown','knownm'):
            add('known','m',value,mode); consumed.add(key); continue
        if name in labels and isinstance(value,(dict,list,tuple)):
            add(labels[name],'pair',value,mode); consumed.add(key); continue
        found=False
        for tag,label in labels.items():
            for alias,field in fields.items():
                if name in (tag+alias,alias+tag):
                    add(label,field,value,mode); consumed.add(key); found=True; break
            if found: break
    # In ambiguous layouts do not manufacture an association.
    if conflicts:
        raise ValueError('Conflicting labelled ElGamal fields: '+', '.join(sorted(conflicts)))
    if not any('c1' in v or 'c2' in v for v in groups.values()): return [],set()
    out=[dict(ctx,**v,_source=f'{source}:{label}') for label,v in groups.items() if v]
    return out,consumed

def records(obj,mapping,source,context=None,kind='cipher'):
    """Flatten nested JSON and pair arrays by index. Inherit shared parameters."""
    ctx=dict(context or {}); out=[]
    if isinstance(obj,(list,tuple)):
        if len(obj)==2 and all(number(v) is not None for v in obj):
            a,b=('r','s') if kind=='sig' else ('c1','c2')
            return [dict(ctx,**{a:number(obj[0]),b:number(obj[1])},_source=source)]
        for i,v in enumerate(obj): out.extend(records(v,mapping,f'{source}:{i}',ctx,kind))
        return out
    if not isinstance(obj,dict): return []
    local=normalize(obj,mapping); ctx.update({k:v for k,v in local.items() if k in GLOBAL})
    for key,v in obj.items():
        if str(key).lower() in ('public_key','pubkey','public','parameters','params'):
            if isinstance(v,dict): ctx.update({k:z for k,z in normalize(v,mapping).items() if k in GLOBAL})
            elif isinstance(v,(tuple,list)) and len(v)==3 and all(number(z) is not None for z in v): ctx.update(dict(zip(('p','g','y'),map(number,v))))
        if str(key).lower() in ('private_key','private') and isinstance(v,dict): ctx.update({k:z for k,z in normalize(v,mapping).items() if k in GLOBAL})
    row=dict(ctx,**local,_source=source)
    labelled,consumed=named_cipher_records(obj,mapping,source,ctx)
    out.extend(labelled)
    arrays={}
    for key,v in obj.items():
        if key in consumed: continue
        k,mode=canon(key,mapping)
        if k and k not in ('y','x') and isinstance(v,(list,tuple)) and all(number(z,mode) is not None for z in v): arrays[k]=[number(z,mode) for z in v]
    if arrays and len({len(v) for v in arrays.values()})==1:
        for i in range(len(next(iter(arrays.values())))): out.append(dict(row,**{k:v[i] for k,v in arrays.items()},_source=f'{source}:{i}'))
    indexed=defaultdict(dict)
    for key,v in obj.items():
        if key in consumed: continue
        # c1_1,c2_1 etc; also C1A is not guessed (use --map).
        match=re.fullmatch(r'(.+?)[_\[]([0-9]+)\]?',str(key))
        if match and canon(key,mapping)[0] is None: indexed[match[2]].update(normalize({match[1]:v},mapping))
    for i,z in indexed.items():
        if z: out.append(dict(row,**z,_source=f'{source}:{i}'))
    for key,v in obj.items():
        if key in consumed: continue
        lk=str(key).lower()
        if lk in ('public_key','pubkey','public','parameters','params','private_key','private'): continue
        if isinstance(v,dict) or (isinstance(v,(tuple,list)) and canon(key,mapping)[0] not in arrays):
            if lk in ('ciphertext','cipher','ct','ciphertexts','encrypted','blocks','signatures','signature','sig'):
                out.extend(records(v,mapping,f'{source}:{key}',{k:z for k,z in row.items() if k!='m'} if labelled else row,'sig' if lk in ('signatures','signature','sig') else 'cipher'))
            else: out.extend(records(v,mapping,f'{source}:{key}',ctx,kind))
    if local and (not out or any(k in local for k in ('c1','c2','r','s'))): out.insert(0,row)
    elif not out and ctx: out.append(row)
    return out

def literal(node,env,depth=0):
    if depth>20: raise ValueError('depth limit')
    get=lambda v:literal(v,env,depth+1)
    if isinstance(node,ast.Constant) and isinstance(node.value,(int,str,bytes,type(None))): return node.value
    if isinstance(node,ast.Name) and node.id in env: return env[node.id]
    if isinstance(node,(ast.List,ast.Tuple)): return [get(v) for v in node.elts]
    if isinstance(node,ast.Dict): return {get(k):get(v) for k,v in zip(node.keys,node.values)}
    if isinstance(node,ast.UnaryOp) and isinstance(node.op,(ast.UAdd,ast.USub)): return get(node.operand)*(-1 if isinstance(node.op,ast.USub) else 1)
    if isinstance(node,ast.BinOp):
        a,b=get(node.left),get(node.right)
        if not isinstance(a,int) or not isinstance(b,int): raise ValueError('not ints')
        if isinstance(node.op,(ast.Pow,ast.LShift,ast.RShift)) and (b<0 or b>100000 or a.bit_length()*max(1,b)>1000000): raise ValueError('expression too large')
        ops={ast.Add:lambda:a+b,ast.Sub:lambda:a-b,ast.Mult:lambda:a*b,ast.FloorDiv:lambda:a//b,ast.Mod:lambda:a%b,ast.Pow:lambda:a**b,ast.LShift:lambda:a<<b,ast.RShift:lambda:a>>b}
        if type(node.op) in ops: return ops[type(node.op)]()
    raise ValueError('not a supported literal')
def parse_python(text):
    env={}
    try: tree=ast.parse(text)
    except SyntaxError: return env
    for stmt in tree.body:
        if not isinstance(stmt,(ast.Assign,ast.AnnAssign)) or stmt.value is None: continue
        try: v=literal(stmt.value,env)
        except (ValueError,TypeError,ZeroDivisionError,OverflowError): continue
        for target in (stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]):
            if isinstance(target,ast.Name): env[target.id]=v
            elif isinstance(target,(ast.Tuple,ast.List)) and isinstance(v,(tuple,list)) and len(target.elts)==len(v):
                for a,b in zip(target.elts,v):
                    if isinstance(a,ast.Name): env[a.id]=b
    return env

MAX_FILE=8*1024*1024

def read_data(data,name,mapping,pair_width=None):
    if len(data)>MAX_FILE: raise ValueError('file too large')
    suffix=Path(name).suffix.lower(); text=None
    try: text=data.decode('utf-8-sig')
    except UnicodeDecodeError: pass
    if suffix in ('.bin','.b64','.hex','.dat') or text is None:
        blob=data
        try:
            if suffix=='.b64': blob=base64.b64decode(b''.join(data.split()),validate=True)
            if suffix=='.hex': blob=bytes.fromhex(text or '')
        except ValueError: return []
        # If decoded file contains JSON/TXT, parse it as text too.
        if suffix in ('.b64','.hex'):
            try:
                s=blob.decode('utf-8')
                if s.strip().startswith(('{','[')):
                    return records(json.loads(s),mapping,name)
            except (UnicodeDecodeError,ValueError): pass
        if pair_width and len(blob)==2*pair_width:
            return [dict(c1=int.from_bytes(blob[:pair_width],'big'),c2=int.from_bytes(blob[pair_width:],'big'),_source=name)]
        match=re.search(r'(?:^|[_-])(c1|c2|gamma|delta)$',Path(name).stem,re.I)
        if match: return [dict(**{ALIASES[match[1].lower()]:int.from_bytes(blob,'big')},_source=name)]
        if text is None or suffix in ('.b64','.hex','.bin'): return []
    if text is None: return []
    for loader in (json.loads,ast.literal_eval):
        try: obj=loader(text)
        except (ValueError,SyntaxError,TypeError): continue
        if isinstance(obj,(dict,list,tuple)): return records(obj,mapping,name)
    if suffix=='.csv': return [r for i,d in enumerate(csv.DictReader(io.StringIO(text))) for r in records(d,mapping,f'{name}:{i}')]
    if suffix in ('.yaml','.yml'):
        try:
            import yaml
            return records(yaml.safe_load(text),mapping,name)
        except ImportError: raise ValueError('YAML needs pip install pyyaml')
    obj=parse_python(text)
    if suffix!='.py':
        for line in text.splitlines():
            match=re.match(r'^\s*([\wαβγδ]+)\s*[:=]\s*(.*?)\s*[,;]?\s*(?:#.*)?$',line)
            if match:
                k,v=match.groups()
                try: obj.setdefault(k,ast.literal_eval(v))
                except (ValueError,SyntaxError): obj.setdefault(k,v)
    return records(obj,mapping,name)

def load_path(path,mapping,pair_width=None):
    path=Path(path)
    if path.is_dir():
        return [r for f in sorted(path.iterdir())[:200] if f.is_file() and f.suffix.lower() in ('.txt','.json','.py','.csv','.yaml','.yml','.b64','.hex','.bin','.dat','.zip') for r in load_path(f,mapping,pair_width)]
    if path.suffix.lower()=='.zip':
        out=[]; total=0
        with zipfile.ZipFile(path) as z:
            for member in z.infolist()[:200]:
                if member.is_dir() or member.file_size>MAX_FILE: continue
                total+=member.file_size
                if total>32*1024*1024: break
                out.extend(read_data(z.read(member),member.filename,mapping,pair_width))
        return out
    if path.stat().st_size>MAX_FILE: raise ValueError('file too large')
    return read_data(path.read_bytes(),path.name,mapping,pair_width)

def combine(rows,overrides):
    rows=[dict(r,**overrides) for r in rows] or [dict(overrides,_source='CLI')]
    for r in rows:
        if 'p' not in r and 'q' in r: r['p']=r.pop('q')
        elif 'p' in r and 'q' in r and r['q']!=r['p']: r.setdefault('order',r['q'])
    # Shared p/g only if unique. y/x only if compatible and unambiguous.
    for r in rows:
        for k in GLOBAL:
            if k in r: continue
            options={s[k] for s in rows if k in s and all(a not in r or a not in s or r[a]==s[a] for a in ('p','g','y','recipient') if a!=k)}
            if len(options)==1: r[k]=next(iter(options))
    unique={k:{r[k] for r in rows if k in r} for k in ('c1','c2','k','K')}
    if len(unique['c1'])==len(unique['c2'])==1:
        for r in rows:
            if 'c1' in r or 'c2' in r:
                for k in unique:
                    if k not in r and len(unique[k])==1: r[k]=next(iter(unique[k]))
    out=[]; seen=set()
    for r in rows:
        if r.get('p',0)>1 and 'g' in r and r.get('x',-1)>=0: r.setdefault('y',pow(r['g'],r['x'],r['p']))
        key=tuple(sorted((k,v) for k,v in r.items() if k!='_source'))
        if key not in seen: seen.add(key); out.append(r)
    return out

# -------------------- Attack dispatch --------------------
def valid(r):
    p=r.get('p',0)
    if p<3 or not sp.isprime(p): return False
    return all(0<v<p for k,v in r.items() if k in ('g','y','c1')) and all(0<=v<p for k,v in r.items() if k=='c2')

def recover_partial(s,r,target,which):
    p,g=r['p'],r['g']; bound=p-2
    low=r.get(which+'_low'); bits=r.get(which+'_low_bits')
    if low is not None and bits is not None and 0<=bits<=p.bit_length() and 0<=low<2**bits:
        # x = low + 2^bits*t; solve for t, not x directly.
        scale=2**bits; h=target*inv(pow(g,low,p),p)%p
        z,method=s.dlog(p,pow(g,scale,p),h,lo=0,hi=(bound-low)//scale)
        if z is not None:
            x=low+scale*z
            if pow(g,x,p)==target: return x,'known low bits / '+method
    high=r.get(which+'_high'); bits=r.get(which+'_unknown_bits')
    if high is not None and bits is not None and 0<=bits<=p.bit_length() and high>=0:
        lo=high<<bits; hi=min(bound,lo+(1<<bits)-1)
        z=bsgs(g,target,p,lo,hi,s.steps,s.deadline)
        if z is not None: return z,'known high bits / BSGS'
    return None,None

def order_mask(s,r):
    """Small-order C1: derive x modulo its order by projection, without full x."""
    p,g,y,c1=[r[k] for k in ('p','g','y','c1')]; n=r.get('order') or p-1
    if n<=0 or pow(g,n,p)!=1 or pow(c1,n,p)!=1: return
    v=1; d=None
    for i in range(1,min(s.steps,4096)+1):
        v=v*c1%p
        if v==1: d=i; break
    if d is None or n%d: return
    # If n is not exact order of g, projection might have lower order; check.
    base=pow(g,n//d,p); h=pow(y,n//d,p)
    if pow(base,d,p)!=1 or any(pow(base,d//int(f),p)==1 for f in sp.factorint(d)): return
    z=bsgs(base,h,p,0,d-1,s.steps,s.deadline)
    if z is not None: s.plain(r,pow(c1,z,p),'small-order C1 / subgroup projection')

def compatible(a,b):
    return a.get('p')==b.get('p') and all(k not in a or k not in b or a[k]==b[k] for k in ('g','y','recipient'))

def signature_verify(r):
    p,g,y,R,S,H=[r[k] for k in ('p','g','y','r','s','hash')]
    if str(r.get('scheme','elgamal')).lower()=='dsa':
        q=r.get('order',0)
        if q<2 or not (0<R<q and 0<S<q): return False
        w=inv(S,q); return (pow(g,H*w%q,p)*pow(y,R*w%q,p)%p)%q==R
    if not(0<R<p and 0<=S<p-1): return False
    return pow(g,H,p)==pow(y,R,p)*pow(R,S,p)%p

def signature_nonce(s,r,k,method):
    p,g,y,R,S,H=[r[k] for k in ('p','g','y','r','s','hash')]
    dsa=str(r.get('scheme','elgamal')).lower()=='dsa'; n=r.get('order',0) if dsa else p-1
    if n<2 or not 0<k<n or math.gcd(k,n)!=1: return
    test=pow(g,k,p)%n if dsa else pow(g,k,p)
    if test!=R: return
    # ElGamal: H=x*r+k*s. DSA: k*s=H+x*r.
    rhs=(k*S-H if dsa else H-k*S)%n
    for x in congruence(R,rhs,n):
        if pow(g,x,p)==y:
            s.emit('signature_nonce',method,r,k); s.private(r,x,method)

def signature_attacks(s,rows):
    sigs=[]
    for r in rows:
        if not all(k in r for k in ('p','g','y','r','s','hash')): continue
        try: ok=signature_verify(r)
        except (ValueError,TypeError): ok=False
        s.log(f"{r['_source']}: signature {'valid' if ok else 'invalid'}.")
        if not ok: continue
        sigs.append(r)
        if 'k' in r: signature_nonce(s,r,r['k'],'signature known nonce')
    for a,b in itertools.islice(itertools.combinations(sigs,2),20000):
        if time.monotonic()>s.deadline: break
        if not compatible(a,b) or a['r']!=b['r'] or a['y']!=b['y'] or a.get('scheme','elgamal')!=b.get('scheme','elgamal'): continue
        dsa=str(a.get('scheme','elgamal')).lower()=='dsa'; n=a.get('order',0) if dsa else a['p']-1
        if n<2 or a['hash']==b['hash']: continue
        # (s1-s2)*k = H1-H2 (both schemes). Verify against public key.
        for k in congruence(a['s']-b['s'],a['hash']-b['hash'],n): signature_nonce(s,a,k,'signature reused nonce')

    related_signatures(s,sigs)
    for r in sigs:
        if 'k' in r or time.monotonic()>=s.deadline: continue
        if str(r.get('scheme','elgamal')).lower()=='dsa':
            dsa_small_nonce(s,r); continue
        k,method=recover_partial(s,r,r['r'],'k')
        if k is None: k,method=s.dlog(r['p'],r['g'],r['r'],None,r.get('k_min'),r.get('k_max'))
        if k is not None: signature_nonce(s,r,k,'signature '+method)

def related_signatures(s,sigs):
    """Verified affine relations between ElGamal signature nonce group elements."""
    for a,b in itertools.islice(itertools.combinations(sigs,2),20000):
        if time.monotonic()>s.deadline: return
        if not compatible(a,b) or a['y']!=b['y'] or a.get('scheme','elgamal').lower()!='elgamal' or b.get('scheme','elgamal').lower()!='elgamal' or a['r']==b['r']: continue
        p,g=a['p'],a['g']; n=p-1
        rel=affine_relation(a['r'],b['r'],g,p,s.args.relation_a,s.args.relation_b,s.deadline)
        if rel is None: continue
        u,v=rel; R1,S1,H1=a['r'],a['s'],a['hash']; R2,S2,H2=b['r'],b['s'],b['hash']
        # Eliminate x from R1*x+S1*k=H1, R2*x+u*S2*k=H2-v*S2.
        for k in congruence(R1*u*S2-R2*S1,R1*(H2-v*S2)-R2*H1,n):
            k2=(u*k+v)%n
            if math.gcd(k2,n)!=1 or pow(g,k2,p)!=R2: continue
            signature_nonce(s,a,k,f'signature automatic affine nonce (a={u}, b={v})')


def dsa_small_nonce(s,r):
    """DSA r is truncated modulo q, so ordinary DLP of r is not valid."""
    p,g,q=r['p'],r['g'],r.get('order',0)
    if q<2: return
    lo=max(1,r.get('k_min',1)); hi=min(q-1,r.get('k_max',min(s.small,100000)))
    if hi<lo or hi-lo>min(s.small,100000): return
    v=pow(g,lo,p)
    for k in range(lo,hi+1):
        if k%256==0 and time.monotonic()>s.deadline: return
        if v%q==r['r']: signature_nonce(s,r,k,'DSA bounded nonce search')
        v=v*g%p
        if any(z['kind']=='signature_nonce' and z['source']==r.get('_source') for z in s.results): return


def dictionary_candidates(s,r):
    """Candidate plaintexts, not guaranteed decryptions. Membership is a necessary test only."""
    if not all(k in r for k in ('p','y','c2','unknown_bytes')): return
    p,y,c2=r['p'],r['y'],r['c2']; count=r['unknown_bytes']; alphabet=r.get('alphabet','0123456789abcdefghijklmnopqrstuvwxyz').encode()
    if count<0 or count>12 or not alphabet or len(alphabet)**count>min(s.small,100000):
        s.log('Dictionary skipped: candidate limit.'); return
    hint=r.get('mask_order') or r.get('order'); group=(p,y,hint)
    if group not in s.groups: s.groups[group]=group_order(p,y,hint,s.limit)
    n,_=s.groups[group]
    if not n or n==p-1: s.log('Dictionary skipped: no discriminating subgroup test.'); return
    prefix=r.get('prefix','').encode(); suffix=r.get('suffix','').encode(); hits=[]; total=0
    for t in itertools.product(alphabet,repeat=count):
        if time.monotonic()>s.deadline: break
        m=int.from_bytes(prefix+bytes(t)+suffix,'big')
        if 0<m<p and pow(c2*inv(m,p)%p,n,p)==1:
            total+=1
            if len(hits)<20: hits.append(m)
    for m in hits: s.emit('candidate_only','dictionary / subgroup membership (NOT proven)',r,m)
    s.log(f'Dictionary: {total} matching candidates, at most 20 shown.')

# -------------------- Automatic relationship discovery --------------------
def affine_relation(base,target,g,p,A,B,deadline,table=None):
    """Find target = base**a * g**b (mod p) for signed, bounded a,b.
    An equality is verified in the group; no actual discrete log is required.
    """
    if not all(math.gcd(v,p)==1 for v in (base,target,g)): return None
    if table is None:
        table={}; v=pow(g,-B,p)
        for b in range(-B,B+1):
            if b%256==0 and time.monotonic()>deadline: return None
            table.setdefault(v,b); v=v*g%p
    # Prefer ordinary nonce reuse and small absolute multipliers.
    for a in itertools.chain((1,), (0,-1), itertools.chain.from_iterable((i,-i) for i in range(2,A+1))):
        if time.monotonic()>deadline: return None
        v=target*pow(base,-a,p)%p
        if v in table: return a,table[v]
    return None

def automatic_relations(s,ciphers,masks):
    """Known masks + verified algebraic relations, including related public keys.
    Only transfer between records with explicit matching p,g,y where needed.
    """
    tables={}; A=s.args.relation_a; B=s.args.relation_b
    for a,K in masks:
        for b in ciphers:
            if time.monotonic()>s.deadline: return
            if a is b or not all(k in a and k in b for k in ('p','g','y','c1')): continue
            if a['p']!=b['p'] or a['g']!=b['g']: continue
            if any(r is b for r,_ in s.messages): continue
            p,g=a['p'],a['g']; key=(p,g)
            if key not in tables:
                table={}; v=pow(g,-B,p)
                for j in range(-B,B+1):
                    if j%256==0 and time.monotonic()>s.deadline: return
                    # Prefer the smallest offset for small-order generators.
                    if v not in table or abs(j)<abs(table[v]): table[v]=j
                    v=v*g%p
                tables[key]=table
            table=tables[key]
            # For same public key, a=1,b=0 is existing nonce-reuse path.
            if a['y']==b['y']: keyrel=(1,0)
            else:
                keyrel=affine_relation(a['y'],b['y'],g,p,A,B,s.deadline,table)
                if keyrel is None: continue
            rel=affine_relation(a['c1'],b['c1'],g,p,A,B,s.deadline,table)
            if rel is None: continue
            u,v=keyrel; f,d=rel
            # y_b = y_a**u*g**v, c1_b = c1_a**f*g**d
            # shared mask at original nonce for new key = K**u*c1_a**v.
            mask=pow(pow(K,u,p)*pow(a['c1'],v,p)%p,f,p)*pow(b['y'],d,p)%p
            s.plain(b,mask,f'automatic affine nonce relation (a={f}, b={d})'+(f' / related public key (a={u}, b={v})' if keyrel!=(1,0) else ''))
    # Two known masks: k_target = a*k1+b*k2+d, verified by C1.
    # Bound the extra combinatorial search independently of the single-anchor scan.
    for (a,Ka),(b,Kb) in itertools.islice(itertools.combinations(masks,2),64):
        if time.monotonic()>s.deadline: return
        if not all(k in a and k in b for k in ('p','g','y','c1')) or any(a[k]!=b[k] for k in ('p','g','y')): continue
        p,g,y=a['p'],a['g'],a['y']; table=tables.get((p,g))
        if table is None: continue
        for t in ciphers:
            if time.monotonic()>s.deadline: return
            if any(t.get(k)!=a[k] for k in ('p','g','y')) or any(r is t for r,_ in s.messages): continue
            found=False
            for u in range(-min(A,8),min(A,8)+1):
                if not u: continue
                for v in range(-min(A,8),min(A,8)+1):
                    if not v: continue
                    if time.monotonic()>s.deadline: return
                    d=table.get(t['c1']*pow(a['c1'],-u,p)*pow(b['c1'],-v,p)%p)
                    if d is not None:
                        s.plain(t,pow(Ka,u,p)*pow(Kb,v,p)*pow(y,d,p)%p,f'automatic two-anchor nonce relation ({u}, {v}, {d})')
                        found=True; break
                if found: break


def partial_log(s,p,g,h,n,factors):
    """Recover z mod the product of the tractable prime-power parts of ord(g).
    This is useful even when factoring the full order fails. n is a known
    multiple of ord(g), not necessarily the exact order.
    """
    if n<1 or pow(g,n,p)!=1 or pow(h,n,p)!=1: return 0,1
    residues=[]; moduli=[]
    for r,e in factors.items():
        if time.monotonic()>s.deadline: break
        if not sp.isprime(r) or n%(r**e): continue
        q=r**e; base=pow(g,n//q,p); target=pow(h,n//q,p)
        while q>1 and pow(base,q//r,p)==1: q//=r; e-=1
        if q==1 or pow(target,q,p)!=1: continue
        z=pohlig_hellman(base,target,p,q,{r:e},s.steps,s.deadline)
        if z is not None: residues.append(z); moduli.append(q)
    if not moduli: return 0,1
    z,R=crt(moduli,residues); return int(z),int(R)


def projected_masks(s,r):
    """Small-order public keys/C1, partial PH and explicit exponent bounds."""
    if not all(k in r for k in ('p','g','y','c1','c2')): return
    p,g,y,c1=(r[k] for k in ('p','g','y','c1')); n=r.get('order') or p-1
    if n<1 or pow(g,n,p)!=1: return
    key=(p,g,r.get('order'))
    if key not in s.groups: s.groups[key]=group_order(p,g,n,s.limit)
    order,factors=s.groups[key]
    # group_order returns reduced factors if exact order was found, so use it.
    n=order or n
    if pow(y,n,p)!=1 or pow(c1,n,p)!=1: return
    for which,h,base in (('x',y,c1),('k',c1,y)):
        if time.monotonic()>s.deadline: return
        z,R=partial_log(s,p,g,h,n,factors)
        if R<=1: continue
        s.emit('exponent_residue','partial Pohlig–Hellman / '+which,r,z,modulus=R,exponent=which)
        if pow(base,R,p)==1:
            s.plain(r,pow(base,z,p),'partial Pohlig–Hellman / small-order mask')
            return
        lo=r.get(which+'_min',0); hi=r.get(which+'_max',min(s.small,n-1))
        low=-((z-lo)//R); high=(hi-z)//R
        if low<=high:
            t=bsgs(pow(g,R,p),h*pow(g,-z,p)%p,p,low,high,s.steps,s.deadline)
            if t is not None:
                candidate=z+R*t
                if candidate>=0 and pow(g,candidate,p)==h:
                    (s.private if which=='x' else s.nonce)(r,candidate,'partial Pohlig–Hellman + bounded BSGS')
                    return


def ciphertext_diagnostics(s,ciphers):
    """Detect information leaks; don't label a ratio/character as plaintext."""
    for a,b in itertools.islice(itertools.combinations(ciphers,2),20000):
        if time.monotonic()>s.deadline: return
        if compatible(a,b) and a['c1']==b['c1'] and a['c2'] and b['c2']:
            s.emit('plaintext_ratio','reused mask / ratio M_target / M_reference',b,b['c2']*inv(a['c2'],a['p'])%a['p'],reference=a.get('_source'))
    for r in ciphers:
        if time.monotonic()>s.deadline: return
        if not all(k in r for k in ('p','g','y')) or not r['c2']: continue
        p,g,y,c1,c2=(r[k] for k in ('p','g','y','c1','c2'))
        # Legendre character: if g is nonresidue, parity of x,k is public.
        L=lambda v: 1 if pow(v,(p-1)//2,p)==1 else -1
        if L(g)==-1: mask_char=-1 if L(y)==L(c1)==-1 else 1
        elif L(y)==1: mask_char=1
        else: continue
        s.emit('plaintext_character','quadratic character leak (not plaintext)',r,L(c2)*mask_char)


def composite_examples(s,rows):
    """Non-prime toy moduli: direct known-key decryption and bounded DLP.
    Not a general composite-modulus ElGamal cryptanalysis implementation.
    """
    for r in rows:
        p=r.get('p',0)
        if p<4 or not all(k in r for k in ('c1','c2')) or sp.isprime(p): continue
        s.log(f"{r.get('_source')}: composite modulus detected; trying direct unit-group methods.")
        if not (0<r['c1']<p and 0<=r['c2']<p and math.gcd(r['c1'],p)==1): continue
        for field in ('x','k','K'):
            if field not in r: continue
            if field=='x' and r[field]>=0 and ('g' not in r or 'y' not in r or pow(r['g'],r[field],p)==r['y']): K=pow(r['c1'],r[field],p)
            elif field=='k' and r[field]>=0 and 'y' in r and ('g' not in r or pow(r['g'],r[field],p)==r['c1']): K=pow(r['y'],r[field],p)
            elif field=='K': K=r[field]%p
            else: continue
            if math.gcd(K,p)==1: s.plain(r,K,'composite modulus / known '+field)
        if all(k in r for k in ('g','y')) and math.gcd(r['g'],p)==math.gcd(r['y'],p)==1:
            for which,h in (('x',r['y']),('k',r['c1'])):
                if time.monotonic()>s.deadline or any(a is r for a,_ in s.messages): break
                z=bsgs(r['g'],h,p,r.get(which+'_min',0),r.get(which+'_max',s.small),s.steps,s.deadline)
                if z is not None:
                    # k recovered via g^k=c1 is safe if y belongs to <g>;
                    # x recovered may be ambiguous for malformed C1. Label candidates.
                    K=pow(r['c1'] if which=='x' else r['y'],z,p)
                    if math.gcd(K,p)==1: s.emit('candidate_only','composite modulus / bounded DLP (group membership unverified)',r,unmask(r['c2'],K,p))


def split_message_candidates(s,r):
    """Bounded textbook multiplicative split: M=a*b, with small a,b.
    If y**n=1, raising C2 to n removes the mask. Search for a,b
    with (a*b)**n=C2**n. This is a necessary test, not proof.
    """
    if not all(k in r for k in ('p','y','c2','split_bound')): return
    p,y,c2,B=(r[k] for k in ('p','y','c2','split_bound'))
    if not 1<=B<=min(s.steps,20000) or not c2: return
    n=r.get('mask_order') or r.get('order')
    if not n:
        key=(p,y,None)
        if key not in s.groups: s.groups[key]=group_order(p,y,None,s.limit)
        n,_=s.groups[key]
    if not n or n>=p-1 or pow(y,n,p)!=1: return
    target=pow(c2,n,p); table=defaultdict(list)
    for a in range(1,min(B,p-1)+1):
        if time.monotonic()>s.deadline: return
        val=pow(a,n,p)
        if len(table[val])<32: table[val].append(a)
    hits=set()
    for b in range(1,min(B,p-1)+1):
        if time.monotonic()>s.deadline: return
        v=target*inv(pow(b,n,p),p)%p
        for a in table.get(v,[]):
            m=a*b
            if 0<m<p and m not in hits:
                hits.add(m); s.emit('candidate_only','bounded textbook multiplicative split (NOT proven)',r,m)
                if len(hits)>=20: return

def solve(rows,args):
    s=Solver(args); original_rows=rows; rows=[r for r in rows if valid(r)]
    composite_examples(s,original_rows)
    s.log(f'{len(rows)} valid finite-field records. Invalid/missing prime records skipped.')
    # Phase 1: fast exact results and mask leaks; no expensive DLP yet.
    ciphers=[r for r in rows if 'c1' in r and 'c2' in r]; masks=[]
    for r in rows:
        if 'x' in r: s.private(r,r['x'],'known private exponent')
        if 'k' in r: s.nonce(r,r['k'],'known ephemeral exponent')
        if 'K' in r: s.plain(r,r['K'],'known shared mask')
        if 'c1' in r and 'c2' in r:
            if r['c2']==0: s.emit('plaintext','zero ciphertext component',r,0)
            if r['c1']==1 or r.get('y')==1: s.plain(r,1,'degenerate public value / C1')
            if r.get('m',0)%r['p']!=0:
                K=r['c2']*inv(r['m'],r['p'])%r['p']
                if K: masks.append((r,K)); s.emit('shared_mask','known plaintext',r,K)
            if r.get('K',0)%r['p']: masks.append((r,r['K']%r['p']))
            if 'k' in r and 'y' in r and r['k']>=0 and ('g' not in r or pow(r['g'],r['k'],r['p'])==r['c1']):
                masks.append((r,pow(r['y'],r['k'],r['p'])))
    # Reused nonce / related nonce: a known plaintext reveals K.
    # Require matching recipient y, or unambiguous group when y not supplied.
    for a,K in masks:
        for b in ciphers:
            if a is b or not compatible(a,b): continue
            if ('y' in a) != ('y' in b): continue
            if a.get('c1')==b['c1']: s.plain(b,K,'reused ephemeral mask / known plaintext')
            elif all(k in b for k in ('g','y','nonce_delta')) and 'c1' in a:
                delta=b['nonce_delta']; p=b['p']
                if a['c1']*pow(b['g'],delta,p)%p==b['c1']:
                    s.plain(b,K*pow(b['y'],delta,p)%p,'related nonce / known delta')
    for a,b in itertools.islice(itertools.combinations(ciphers,2),20000):
        if compatible(a,b) and a['c1']==b['c1'] and a['c2'] and b['c2']:
            s.log('Repeated C1 detected: same mask if same recipient; plaintext ratio is exposed.')
    automatic_relations(s,ciphers,masks)
    ciphertext_diagnostics(s,ciphers)
    signature_attacks(s,rows)
    # A known nonce can be reused with a different public key. Verify C1 first.
    for a in rows:
        if 'k' not in a or 'g' not in a or a['k']<0: continue
        for b in ciphers:
            if a['p']==b['p'] and a['g']==b.get('g') and pow(a['g'],a['k'],a['p'])==b['c1']:
                s.nonce(b,a['k'],'known nonce from another record')
    # Phase 2: recover private exponent or nonce; cache logs for many blocks.
    # If every unknown ciphertext was already decrypted by a reused mask, stop.
    targets=[r for r in ciphers if 'm' not in r]
    if targets and not any('r' in r and 's' in r for r in rows) and all(any(a is r for a,_ in s.messages) for r in targets) and any('reused ephemeral mask' in z['method'] or 'automatic ' in z['method'] for z in s.results):
        s.log('All unknown ciphertexts decrypted by mask relations; no discrete logarithm needed.')
        return s
    for r in rows:
        if time.monotonic()>s.deadline: s.log('Soft time budget reached.'); break
        if 'unknown_bytes' in r: dictionary_candidates(s,r)
        if 'split_bound' in r: split_message_candidates(s,r)
        p=r['p']; g=r.get('g'); y=r.get('y')
        if g is None: s.log('Missing generator: cannot solve discrete logs.'); continue
        if 'c1' in r and 'c2' in r and not any(a is r for a,_ in s.messages):
            projected_masks(s,r)
        if y is not None and 'x' not in r:
            x,method=recover_partial(s,r,y,'x')
            if x is None: x,method=s.dlog(p,g,y,r.get('order'),r.get('x_min'),r.get('x_max'))
            if x is not None: s.private(r,x,method+' / private exponent')
        if 'c1' in r and y is None: s.log('Missing public value y: nonce recovery alone cannot compute mask.')
        if 'c1' in r and y is not None and 'k' not in r:
            # Avoid repeating expensive work if a plaintext is already known for this row.
            if any(a is r for a,m in s.messages): continue
            k=None; method=None
            # Specific opt-in PRNG model, not a generic random generator cracker.
            if r.get('prng')=='python-random-randrange' and 'seed_min' in r and 'seed_max' in r:
                low,high=r['seed_min'],r['seed_max']
                if 0<=high-low<=min(s.small,100000):
                    for seed in range(low,high+1):
                        if time.monotonic()>s.deadline: break
                        candidate=random.Random(seed).randrange(1,p-1)
                        if pow(g,candidate,p)==r['c1']:
                            k,method=candidate,'explicit weak Python PRNG seed range'; break
            if k is None: k,method=recover_partial(s,r,r['c1'],'k')
            if k is None: k,method=s.dlog(p,g,r['c1'],r.get('order'),r.get('k_min'),r.get('k_max'))
            if k is not None: s.nonce(r,k,method+' / ephemeral exponent')
            elif 'c2' in r: order_mask(s,r)
    # Signature recovery can decrypt other ciphertexts for the same public key.
    for result in list(s.results):
        if result['kind']!='private_exponent': continue
        x=result['value']
        for r in ciphers:
            if 'g' in r and 'y' in r and pow(r['g'],x,r['p'])==r['y']:
                s.private(r,x,'verified recovered exponent')
    return s

# -------------------- Local educational helpers, no networking --------------------
def multiply_ciphertext(c1,c2,t,p):
    """Raw ElGamal is multiplicatively malleable: plaintext becomes t*m mod p."""
    return c1,c2*t%p

def rerandomize(c1,c2,p,g,y,t):
    return c1*pow(g,t,p)%p,c2*pow(y,t,p)%p

def raw_signature_example(p,g,y,a,b):
    """Local textbook signature example for a constructed integer hash, NOT a chosen message.
    Shows why a real collision-resistant hash and a safe signature scheme matter.
    """
    n=p-1
    if math.gcd(b,n)!=1: raise ValueError('b must be invertible modulo p-1')
    r=pow(g,a,p)*pow(y,b,p)%p; s=-r*inv(b,n)%n; H=a*s%n
    return H,r,s

def local_cca_demo(c1,c2,p,local_decrypt,t=2):
    """For a caller-supplied local toy oracle; no remote client or auto discovery."""
    if math.gcd(t,p)!=1: raise ValueError('noninvertible multiplier')
    a,b=multiply_ciphertext(c1,c2,t,p)
    if (a,b)==(c1,c2): raise ValueError('ciphertext did not change')
    return local_decrypt(a,b)*inv(t,p)%p

def arguments(argv=None):
    a=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('files',nargs='*'); a.add_argument('--profile',choices=PROFILES,default='balanced')
    a.add_argument('--map',action='append',default=[],metavar='NAME=FIELD'); a.add_argument('--set',action='append',default=[],metavar='FIELD=VALUE')
    a.add_argument('--pair-width',type=int,help='Width in bytes of EACH component in raw c1||c2 file')
    a.add_argument('--max-steps',type=int); a.add_argument('--small-bound',type=int); a.add_argument('--factor-limit',type=int)
    a.add_argument('--seconds',type=float,help='Soft search budget in seconds (factorint call may run longer)')
    a.add_argument('--relation-a',type=int,default=100,help='Max absolute multiplier in automatic nonce/key relation search')
    a.add_argument('--relation-b',type=int,default=1000,help='Max absolute offset in automatic nonce/key relation search')
    a.add_argument('--verbose',action='store_true'); a.add_argument('--json-out',type=Path); a.add_argument('--self-test',action='store_true')
    for k in ('p','q','g','alpha','x','y','k','K','c1','c2','m','order','x-min','x-max','k-min','k-max','scheme','hash','r','s'):
        a.add_argument('--'+k)
    args=a.parse_args(argv)
    if any(v is not None and v<=0 for v in (args.pair_width,args.max_steps,args.small_bound,args.factor_limit,args.seconds)): a.error('limits must be positive')
    if not 1<=args.relation_a<=10000 or not 0<=args.relation_b<=1000000: a.error('relation-a: 1..10000; relation-b: 0..1000000')
    if args.max_steps and args.max_steps>2000000: a.error('max-steps capped at 2 million for memory safety')
    return args

def self_test():
    from tempfile import TemporaryDirectory
    tests=[]
    def check(name,fn):
        try: assert fn(); tests.append(True); print('[PASS]',name)
        except Exception as exc: tests.append(False); print('[FAIL]',name,repr(exc))
    a=arguments(['--profile','fast']); p=1009; g=int(sp.primitive_root(p)); x=137; y=pow(g,x,p); k=83; m=321
    c1,c2=encrypt(m,p,g,y,k); base=dict(p=p,g=g,y=y,c1=c1,c2=c2,_source='test')
    def has(rows,kind,value,method=None):
        s=solve(combine(rows,{}),a)
        return any(r['kind']==kind and r['value']==value and (method is None or method in r['method']) for r in s.results)
    check('course example q=19 alpha=10 XA=5',lambda: decrypt(11,5,19,5)==17)
    check('known private exponent',lambda:has([dict(base,x=x)],'plaintext',m,'known private'))
    check('known nonce',lambda:has([dict(base,k=k)],'plaintext',m,'known ephemeral'))
    check('known shared mask',lambda:has([dict(base,K=pow(y,k,p))],'plaintext',m,'known shared'))
    check('small private exponent',lambda:has([base],'private_exponent',x))
    check('nonce reuse',lambda:has([dict(base,m=m),dict(base,c2=encrypt(99,p,g,y,k)[1])],'plaintext',99,'reused'))
    c3,c4=encrypt(99,p,g,y,k+2)
    check('separate recipients not mixed',lambda:not has([dict(base,m=m),dict(base,y=pow(g,9,p),c2=encrypt(99,p,g,pow(g,9,p),k)[1])],'plaintext',99,'reused'))
    check('related nonce',lambda:has([dict(base,m=m),dict(base,c1=c3,c2=c4,nonce_delta=2)],'plaintext',99,'related'))
    check('BSGS interval',lambda:bsgs(g,y,p,100,200,100,time.monotonic()+2)==x)
    check('Pohlig–Hellman prime powers',lambda:pohlig_hellman(g,y,p,p-1,{2:4,3:2,7:1},100,time.monotonic()+2)==x)
    check('Pollard rho discrete log',lambda:pollard_rho_log(4,pow(4,7,23),23,11,100,time.monotonic()+2)==7)
    check('non-primitive generator',lambda:group_order(23,4,None,100)[0]==11)
    check('partial low bits',lambda:has([dict(base,x_low=x%16,x_low_bits=4)],'private_exponent',x,'known low'))
    check('partial high bits',lambda:has([dict(base,x_high=x>>4,x_unknown_bits=4)],'private_exponent',x,'known high'))
    check('small order subgroup projection',lambda: (lambda sol: (order_mask(sol,dict(p=23,g=5,y=pow(5,7,23),c1=22,c2=9*22%23,_source='subgroup')), any(z['value']==9 and z['kind']=='plaintext' for z in sol.results))[1])(Solver(a)))
    check('degenerate C1',lambda:has([dict(base,c1=1,c2=m)],'plaintext',m,'degenerate'))
    check('local malleability demonstration',lambda:local_cca_demo(c1,c2,p,lambda a,b:decrypt(a,b,p,x))==m)
    check('rerandomization',lambda:decrypt(*rerandomize(c1,c2,p,g,y,5),p,x)==m)
    check('linear congruence non-coprime',lambda:congruence(4,8,12)==[2,5,8,11])
    def sig(H,k):
        R=pow(g,k,p); S=(H-x*R)*inv(k,p-1)%(p-1); return dict(p=p,g=g,y=y,r=R,s=S,hash=H,_source=str(H))
    ksig=5; sig1=sig(111,ksig); sig2=sig(222,ksig)
    check('raw signature constructed hash',lambda: (lambda t:signature_verify(dict(p=p,g=g,y=y,hash=t[0],r=t[1],s=t[2])))(raw_signature_example(p,g,y,3,5)))
    check('ElGamal signature validity',lambda:signature_verify(sig1))
    check('ElGamal signature known nonce',lambda:has([dict(sig1,k=ksig)],'signature_nonce',ksig,'known nonce'))
    # Reuse should run before DLP to prove the reuse result on these toy parameters.
    check('ElGamal signature nonce reuse',lambda:has([sig1,sig2],'signature_nonce',ksig,'reused'))
    pd,qd,gd,xd,kd=23,11,4,7,3; yd=pow(gd,xd,pd)
    def ds(H):
        R=pow(gd,kd,pd)%qd; S=inv(kd,qd)*(H+xd*R)%qd
        return dict(p=pd,g=gd,y=yd,order=qd,r=R,s=S,hash=H,scheme='dsa',_source='DSA')
    check('DSA reused nonce',lambda:has([ds(2),ds(4)],'signature_nonce',kd,'reused'))
    check('nested course-style JSON',lambda:has(records({'q':p,'alpha':g,'YA':y,'ciphertexts':[[c1,c2]]},{},'json'),'plaintext',m))
    check('indexed values',lambda:has(records({'p':p,'g':g,'y':y,'c1_1':c1,'c2_1':c2},{},'json'),'plaintext',m))
    check('arrays',lambda:has(records({'p':p,'g':g,'y':y,'c1':[c1],'c2':[c2]},{},'json'),'plaintext',m))
    check('aliases and arbitrary names',lambda:has(records({'primeX':p,'baseX':g,'pubX':y,'aX':c1,'bX':c2},{'primeX':'p','baseX':'g','pubX':'y','aX':'c1','bX':'c2'},'map'),'plaintext',m))
    check('uppercase K distinct from k',lambda:normalize({'k':3,'K':17},{})=={'k':3,'K':17})
    check('Python not executed',lambda:parse_python('q=1009\ng=11\nx=__import__("os").system("false")\nc1=2**3\n')=={'q':1009,'g':11,'c1':8})
    check('JSON base64 component',lambda:normalize({'c1_b64':base64.b64encode(as_bytes(c1)).decode()},{})['c1']==c1)
    with TemporaryDirectory() as d:
        d=Path(d); (d/'key.json').write_text(json.dumps({'q':p,'alpha':g,'YA':y})); (d/'c1.b64').write_bytes(base64.b64encode(as_bytes(c1))); (d/'c2.hex').write_text(as_bytes(c2).hex()); (d/'cipher.bin').write_bytes(c1.to_bytes(2,'big')+c2.to_bytes(2,'big'))
        check('separate key, Base64 and hex files',lambda:has(sum([load_path(d/f,{},None) for f in ('key.json','c1.b64','c2.hex')],[]),'plaintext',m))
        check('binary pair with explicit width',lambda:has(load_path(d/'key.json',{})+load_path(d/'cipher.bin',{},2),'plaintext',m))
        with zipfile.ZipFile(d/'example.zip','w') as z: z.writestr('data.json',json.dumps(base))
        check('ZIP',lambda:has(load_path(d/'example.zip',{}),'plaintext',m))
        check('CSV',lambda:has(read_data(f'p,g,y,c1,c2\n{p},{g},{y},{c1},{c2}\n'.encode(),'data.csv',{}),'plaintext',m))
    pf=int(sp.nextprime(2**127)); gf=3; xf=12345; yf=pow(gf,xf,pf); mf=int.from_bytes(b'CNS{EG_TEST}','big'); af,bf=encrypt(mf,pf,gf,yf,67890)
    kr=random.Random(42).randrange(1,pf-1); ar,br=encrypt(mf,pf,gf,pow(gf,2**95,pf),kr)
    check('known PRNG model / seed range',lambda:has([dict(p=pf,g=gf,y=pow(gf,2**95,pf),c1=ar,c2=br,prng='python-random-randrange',seed_min=40,seed_max=44,_source='seed')],'plaintext',mf,'PRNG'))
    check('128-bit modulus / actual flag',lambda:has([dict(p=pf,g=gf,y=yf,c1=af,c2=bf,_source='flag')],'plaintext',mf))
    # Large parameters: affine attacks must work without a discrete logarithm.
    P=2**127-1; G=3; X=2**101+187; Y=pow(G,X,P); K1=2**96+147; K2=2**89+231
    M=int.from_bytes(b'CNS{AFFINE}', 'big'); known=987654321
    def rec(k,message,y=Y,**kw):
        aa,bb=encrypt(message,P,G,y,k); return dict(p=P,g=G,y=y,c1=aa,c2=bb,_source=str(k),**kw)
    anchor=rec(K1,known,m=known)
    for aa,bb in ((1,1),(1,-19),(2,0),(-1,0),(3,17),(-4,-15),(0,73)):
        target=rec((aa*K1+bb)%(P-1),M)
        check(f'automatic affine relation a={aa}, b={bb}',lambda target=target:has([anchor,target],'plaintext',M,'automatic affine'))
    other=rec(K2,known+1,m=known+1)
    check('two-anchor relation',lambda:has([anchor,other,rec(2*K1+3*K2+7,M)],'plaintext',M,'two-anchor'))
    Y2=pow(Y,3,P)*pow(G,8,P)%P
    check('related public key AND related nonce',lambda:has([anchor,rec(2*K1+9,M,Y2)],'plaintext',M,'related public key'))
    check('different C1 without known relation not falsely labelled affine',lambda:not has([anchor,rec(K2,M)],'plaintext',M,'automatic affine'))
    check('partial PH residue',lambda: (lambda sol:partial_log(sol,p,g,y,p-1,{2:4,3:2})==(x%144,144))(Solver(a)))
    check('quadratic character leakage',lambda:has([base],'plaintext_character',1 if pow(m,(p-1)//2,p)==1 else -1))
    check('plaintext ratio without known message',lambda:has([base,dict(base,c2=encrypt(99,p,g,y,k)[1])],'plaintext_ratio',99*inv(m,p)%p))
    cp,cg,cx,ck,cm=77,2,7,9,15; cy=pow(cg,cx,cp); ca,cb=encrypt(cm,cp,cg,cy,ck)
    check('composite modulus known private exponent',lambda:has([dict(p=cp,g=cg,y=cy,x=cx,c1=ca,c2=cb)],'plaintext',cm,'composite'))
    def sigbig(H,k):
        R=pow(G,k,P); S=(H-X*R)*inv(k,P-1)%(P-1); return dict(p=P,g=G,y=Y,r=R,s=S,hash=H,_source=str(H))
    sk=K1
    while math.gcd(sk,P-1)!=1 or math.gcd(2*sk+1,P-1)!=1: sk+=1
    check('large affine signature nonces',lambda:has([sigbig(12345,sk),sigbig(67890,2*sk+1)],'private_exponent',X,'automatic affine'))
    check('DSA weak nonce',lambda:has([ds(2)],'signature_nonce',kd,'DSA bounded'))
    check('hex-like plaintext is decoded as text',lambda:normalize({'known_plaintext':'deadbeef'},{})['m']==int.from_bytes(b'deadbeef','big'))
    check('flat known/flag records',lambda:has(records({'p':P,'g':G,'y':Y,'known_plaintext':known,'cipher_known':list(encrypt(known,P,G,Y,K1)),'cipher_flag':list(encrypt(M,P,G,Y,K1))},{},'flat'),'plaintext',M,'reused'))
    near=P-1-1234; yn=pow(G,near,P)
    check('near group order exponent',lambda: (lambda sol: (lambda z: z[0] is not None and pow(G,z[0],P)==yn and 'near group order' in z[1])(sol.dlog(P,G,yn)))(Solver(a)))
    # Public key order 11, p=23; M=2*3 fits the bounded multiplicative split.
    sy=pow(4,7,23); sa,sb=encrypt(6,23,4,sy,3)
    check('bounded multiplicative split candidate',lambda:has([dict(p=23,g=4,y=sy,c1=sa,c2=sb,split_bound=3,mask_order=11)],'candidate_only',6,'multiplicative split'))
    print(f'{sum(tests)}/{len(tests)} tests passed'); return all(tests)

def main(argv=None):
    args=arguments(argv)
    if args.self_test: return 0 if self_test() else 1
    mapping={}; overrides={}
    for item in args.map:
        if '=' not in item: raise SystemExit('--map expects NAME=FIELD')
        k,v=item.split('=',1); mapping[k]=v
    for item in args.set:
        if '=' not in item: raise SystemExit('--set expects FIELD=VALUE')
        k,v=item.split('=',1); overrides.update(normalize({k:v},mapping))
    for k in ('p','q','g','alpha','x','y','k','K','c1','c2','m','order','x_min','x_max','k_min','k_max','scheme','hash','r','s'):
        v=getattr(args,k)
        if v is not None:
            z=normalize({k:v},mapping)
            if not z: raise SystemExit(f'Invalid --{k} value')
            overrides.update(z)
    rows=[]
    for file in args.files:
        try:
            r=load_path(file,mapping,args.pair_width); rows.extend(r)
            print(f'[INPUT] {file}: {len(r)} record(s)')
            if not r: print('  No recognized fields; use --map or --pair-width, or convert to JSON.')
        except (OSError,ValueError,TypeError,zipfile.BadZipFile) as exc: print(f'[INPUT ERROR] {file}: {exc}')
    rows=combine(rows,overrides); start=time.monotonic()
    if args.verbose:
        for r in rows: print('[RECORD]',r)
    s=solve(rows,args)
    print('='*72+'\n ELGAMAL AUTOSOLVER — RESULTS\n'+'='*72)
    print(f'Records: {len(rows)} | Results: {len(s.results)} | Time: {time.monotonic()-start:.3f}s')
    for z in s.results:
        print(f"\n[{z['kind']}] {z['method']} | {z['source']}")
        print('Value:',z['value'])
        if 'modulus' in z: print('Residue modulus:',z['modulus'])
        if 'reference' in z: print('Reference:',z['reference'])
        if z['kind'] in ('plaintext','candidate_only'):
            b=as_bytes(z['value']); print('Bytes:',repr(b)); print('Hex:',b.hex())
            try: print('UTF-8:',b.decode('utf-8'))
            except UnicodeDecodeError: pass
            for flag in re.findall(rb'[A-Za-z][A-Za-z0-9_]{0,24}\{[^{}\r\n]{1,512}\}',b): print('FLAG candidate:',flag.decode('utf-8','replace'))
    # Separate blocks may form a flag. Display as candidate, not a proven encoding.
    row_order={r.get('_source'):i for i,r in enumerate(rows)}
    ordered=sorted(s.messages,key=lambda pair:row_order.get(pair[0].get('_source'),0))
    for key,group in itertools.groupby(ordered,key=lambda pair:(pair[0].get('p'),pair[0].get('y'))):
        group=list(group)
        if len(group)>1:
            b=b''.join(as_bytes(m) if not r.get('block_size') else int(m).to_bytes(max(r['block_size'],len(as_bytes(m))),'big') for r,m in group)
            for flag in re.findall(rb'[A-Za-z][A-Za-z0-9_]{0,24}\{[^{}\r\n]{1,512}\}',b): print('Joined-block FLAG candidate:',flag.decode('utf-8','replace'))
    if not s.messages: print('\nNo plaintext recovered within the configured limits. A secure DLP may be infeasible.')
    if not args.verbose and s.events:
        print('\nDiagnostics:'); [print('-',z) for z in sorted(s.events)[:20]]
    if args.json_out: args.json_out.write_text(json.dumps(s.results,indent=2))
    return 0 if s.results else 1
if __name__=='__main__': raise SystemExit(main())
