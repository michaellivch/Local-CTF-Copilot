"""Read-only, heuristic security observations for local educational data."""
import re

ROLES = {
    'rsa': {'n':'RSA modulus','e':'Public exponent','c':'Ciphertext','p':'Prime factor','q':'Prime factor','d':'Private exponent'},
    'elgamal': {'p':'Prime modulus','g':'Generator','y':'Public key','c1':'First ciphertext component','c2':'Second ciphertext component','x':'Private key'},
    'dsa': {'p':'Prime modulus','q':'Subgroup order','g':'Generator','y':'Public key','r':'Signature component','s':'Signature component','x':'Private key'},
    'symmetric': {'ciphertext_hex':'Ciphertext bytes','keystream_hex':'Supplied keystream','iv':'Initialization vector','nonce':'Nonce','block_size':'Block size in bytes'},
    'hash': {'hash':'Digest','digest':'Digest','salt':'Salt','message':'Message'},
    'mac': {'mac':'Authentication tag','tag':'Authentication tag','message':'Message'},
    'dh': {'p':'Prime modulus','g':'Generator','A':'Public share','B':'Public share'},
}
ALIASES = {'digital_signatures':'dsa','digital-signatures':'dsa','aes':'symmetric','des':'symmetric','ctr':'symmetric','cbc':'symmetric','ecb':'symmetric','sha256':'hash','sha1':'hash','md5':'hash','hmac':'mac','diffie-hellman':'dh','diffie_hellman':'dh','tls':'network','wpa2':'network','ssh':'network','ipsec':'network','kerberos':'mutual_trust'}


def number(v):
    if type(v) is int: return v
    if isinstance(v,str) and len(v) <= 4096:
        try: return int(v,16) if v.lower().startswith('0x') else int(v,10)
        except ValueError: pass
    return None


def inspect_crypto(obj, parameters):
    result={'candidates':[], 'roles':[], 'observations':[], 'study_topics':[]}
    def note(level, message):
        result['observations'].append({'level':level,'message':message})
    if not isinstance(obj,(dict,list)):
        note('info','No structured JSON object: only data-format inspection is available.')
        return result
    fields={p['name'].split('.')[-1]:p['value'] for p in parameters}
    keys=set(fields)| (set(obj) if isinstance(obj,dict) else set())
    if not isinstance(obj,dict): obj={}
    explicit=str(obj.get('scheme',obj.get('algorithm',obj.get('protocol','')))).lower()
    explicit=ALIASES.get(explicit,explicit)
    candidates=[]
    if explicit in (*ROLES,'network','mutual_trust'): candidates.append(explicit)
    if (any(re.fullmatch(r'n\d*',k) for k in keys) and any(re.fullmatch(r'e\d*',k) for k in keys)): candidates.append('rsa')
    if {'p','g','y'} <= keys and 'q' not in keys: candidates.append('elgamal')
    if {'p','q','g'} <= keys and ({'r','s'} <= keys or 'signatures' in keys): candidates.append('dsa')
    if 'ciphertext_hex' in keys and {'keystream_hex','block_size','iv','nonce'} & keys: candidates.append('symmetric')
    if {'digest','hash'} & keys: candidates.append('hash')
    if {'mac','tag'} & keys and 'message' in keys: candidates.append('mac')
    if {'p','g','A','B'} <= keys: candidates.append('dh')
    result['candidates']=list(dict.fromkeys(candidates))
    if len(result['candidates']) != 1:
        note('info','Algorithm is unknown or ambiguous; consult the challenge description. No security conclusion inferred.')
        return result
    scheme=result['candidates'][0]
    result['basis']='explicit label' if explicit==scheme else 'field-name heuristic (not proof)'
    for param in parameters:
        name=param['name']; leaf=name.split('.')[-1]
        role=ROLES.get(scheme,{}).get(leaf)
        if scheme=='rsa' and not role and re.fullmatch(r'[nec]\d+',leaf): role=ROLES['rsa'][leaf[0]]
        if role: result['roles'].append({'name':name,'role':role})
        if scheme=='rsa' and re.fullmatch(r'n\d*',leaf):
            v=number(param['value'])
            if v is not None and v>0:
                bits=v.bit_length()
                note('fact',f'{name}: modulus has {bits} bits.')
                if bits<2048: note('warning',f'{name}: below the common 2048-bit RSA baseline; toy keys are not production-safe.')
        if scheme=='rsa' and re.fullmatch(r'e\d*',leaf):
            v=number(param['value'])
            if v is not None and (v<3 or v%2==0): note('warning',f'{name}: unusual or invalid public exponent.')
        if scheme=='hash' and leaf in ('hash','digest'):
            v=param['value']
            if isinstance(v,str) and re.fullmatch(r'[0-9a-fA-F]+',v) and len(v)%2==0:
                note('fact',f'{name}: {len(v)*4}-bit hex digest; length alone does not establish the algorithm.')
    topics={'rsa':['Public/private keys','Modulus size and key generation','RSA padding and verification'], 'elgamal':['Public key and ciphertext components','Fresh randomness'], 'dsa':['Signing and public verification','Nonce requirements'], 'symmetric':['Block versus stream ciphers','Mode-specific IV and nonce requirements','Authenticated encryption'], 'hash':['Digest length','Preimage and collision resistance','Password hashing'], 'mac':['Integrity and shared-secret authentication'], 'dh':['Shared secret derivation','Peer authentication'], 'network':['Protocol version and authenticated encryption'], 'mutual_trust':['Authentication and authorization','Freshness and replay protection']}
    result['study_topics']=topics[scheme]
    if scheme=='symmetric':
        raw=obj.get('ciphertext_hex'); block=obj.get('block_size',16)
        if isinstance(raw,str):
            try:
                data=bytes.fromhex(raw)
                note('fact',f'Ciphertext length: {len(data)} bytes.')
                if type(block) is int and 1<=block<=256:
                    note('fact',f'Block size used for length inspection: {block} bytes; {len(data)%block} trailing bytes.')
            except ValueError: note('warning','ciphertext_hex is not valid hexadecimal.')
        note('info','Ciphertext length alone cannot establish encryption mode or security.')
    if scheme in ('network','mutual_trust'): note('info','Label recognized only; no packet or protocol validation is performed.')
    if scheme=='rsa': note('info','A small exponent alone does not establish a vulnerability. Padding and implementation details matter.')
    return result
