"""Read-only help and presentation for existing results; no solver execution."""
from analyzers.course_topics import TOPICS

# Describes current interfaces, not an instruction to discover unknown secrets.
METHOD_GUIDES = {
    'auto': ('Heuristic method selection. Does not guarantee coverage.', 'A local file or folder; use inspect first if unsure.', 'None; default method.'),
    'all': ('Runs recognized methods only; not all imaginable operations.', 'Local files or folders with recognized formats.', 'None; individual outcomes remain separate.'),
    'rsa': ('RSA calculations and candidate reporting.', 'JSON/TXT records; distinguish public parameters n, e, ciphertext and supplied key material.', 'See knowledge/RSA_INPUT_GUIDE.md for existing record formats.'),
    'elgamal': ('ElGamal calculations and candidate reporting.', 'JSON/TXT records; public parameters, ciphertext components and supplied key material.', 'See knowledge/ELGAMAL_INPUT_GUIDE.md.'),
    'dsa': ('Digital-signature calculations.', 'JSON/TXT records; signed data, public verification parameters and signature.', 'See knowledge/DIGITAL_SIGNATURES_INPUT_GUIDE.md.'),
    'symmetric': ('Existing XOR and block inspection.', 'JSON/TXT; explicit byte encodings. XOR calculation uses supplied keystream.', 'Block inspection and plaintext candidates are distinct.'),
    'hash': ('Digest calculation / comparison.', 'Flat JSON: algorithm, message or message_hex.', 'Optional digest_hex for comparison; hash_algorithm override.'),
    'mac': ('HMAC or AES-CMAC calculation / comparison.', 'Flat JSON: algorithm, key or key_hex, message or message_hex.', 'Optional tag_hex; hash_algorithm for HMAC.'),
    'kdf': ('PBKDF2 with supplied inputs.', 'Flat JSON: algorithm, password or password_hex, salt or salt_hex, iterations.', 'Optional hash_algorithm, dklen (default 32), derived_hex.'),
    'dh': ('DH calculation with an explicitly supplied exponent.', 'Flat JSON: algorithm, p, private_exponent, peer_public.', 'Peer authentication is not established by this calculation.'),
    'aes': ('AES decryption with an explicitly supplied key.', 'Flat JSON: algorithm, mode, key/key_hex, ciphertext/ciphertext_hex. ECB: no IV; CBC/CTR/CFB/OFB: iv/iv_hex; GCM/CCM: nonce/nonce_hex and tag/tag_hex.', 'Optional aad/aad_hex for GCM/CCM; padding: pkcs7 for applicable non-AEAD modes. CTR IV is the complete initial counter block.'),
    'pgp': ('Key metadata, certifications and document signature verification; explicit local decryption is separate.', 'Local OpenPGP keys, signed data and signatures. Verification needs the original document and public key.', 'GnuPG required. solve and analyze include format and identity evidence; pgp-audit --help adds detailed packet and expected-fingerprint checks. Explicit decryption: see pgp-decrypt --help; solve --help documents the explicit arguments.'),
    'cert': ('X.509 certificate metadata, not full chain validation.', 'Local supported PEM/DER certificate.', 'cryptography dependency.'),
    'ssh': ('Public key fingerprint metadata, not host identity verification.', 'Local OpenSSH public key.', 'cryptography dependency.'),
    'pcap': ('Bounded packet metadata, not traffic decryption.', 'Local PCAP or PCAPNG.', 'TShark optional dependency; install separately.'),
}
TOPIC_ALIASES = {'pgp':'email / PGP','aes':'symmetric','dh':'key distribution','cert':'key distribution','kdf':'password storage'}


def print_method_guide(method):
    description, required, optional = METHOD_GUIDES[method]
    print(f'[{method.upper()}] {description}')
    print('  INPUT: '+required)
    print('  OPTIONS / LIMITS: '+optional)


def print_inputs(method=None):
    print('LOCAL CTF COPILOT — INPUT GUIDE')
    for name in ([method] if method else METHOD_GUIDES):
        print_method_guide(name)
    print('Byte fields: *_hex = explicit hexadecimal; unsuffixed byte strings = literal UTF-8 for advanced JSON modules.')
    print('Do not invent missing values or assume a key belongs to a message.')
    print('Command options: python main.py solve --help')


def explain_topic(topic):
    name=TOPIC_ALIASES.get(topic.lower(),topic)
    for title, _, _, pages, action in TOPICS:
        if title.lower()==name.lower():
            return {'topic':title,'reference':pages,'check':action,'basis':['explicit topic selection']}
    raise ValueError(f'Unknown study topic: {topic}. Run python main.py topics.')


def print_explanation(result):
    print('LOCAL CTF COPILOT — EXPLAIN (study guide, not a solver)')
    if 'file_count' in result: print('Files inventoried:',result['file_count'])
    if not result['topics']: print('No recognized topic. Check the original description; classification is heuristic.')
    for topic in result['topics']:
        print(f"\n[TOPIC] {topic['topic']}")
        print('  COURSE:',topic['reference'])
        print('  WHY:', ', '.join(topic.get('basis',[])) or 'not recorded')
        print('  WHAT TO UNDERSTAND:',topic['check'])
        methods=[m for m,t in TOPIC_ALIASES.items() if t==topic['topic']]
        if topic['topic'] in METHOD_GUIDES: methods.insert(0,topic['topic'])
        if methods: print('  INPUT HELP:', '; '.join('python main.py inputs '+m for m in methods))
        else: print('  COVERAGE: study guidance only; no dedicated method inferred.')
    print('\nCourse references inherited from COURSE_MAP_V07.md / course_topics.py; verify against slides.')
    print('Topic matches are clues, not confirmed algorithms or vulnerabilities.')


def result_overview(result):
    """Only use existing categorized results; never scan input files for flags."""
    rows=result.get('summary',[])
    candidates=[]
    for r in rows:
        if r.get('category') == 'pattern match' and isinstance(r.get('value'),str):
            # This is an existing label emitted by a module, not a new inference.
            if r['value'] not in candidates: candidates.append(r['value'])
    assembly=result.get('flag_assembly')
    if isinstance(assembly, dict) and not assembly.get('conflicting_parts'):
        candidate=assembly.get('candidate')
        if isinstance(candidate, str) and candidate and candidate not in candidates:
            candidates.append(candidate)
    sigs=[r.get('value') for r in rows if r.get('category')=='document signature' and isinstance(r.get('value'),dict)]
    return {'reported_flag_candidates':candidates, 'confirmed_flags':None,
            'plaintext_rows':sum(r.get('category') in ('plaintext','plaintext candidate') for r in rows),
            'signature_checks':{s:sum(r.get('status')==s for r in sigs) for s in ('VALID','INVALID')},
            'other_signature_checks':sum(r.get('status') not in ('VALID','INVALID') for r in sigs)}


def print_overview(result):
    data=result_overview(result)
    print('\nRESULT OVERVIEW')
    print('FLAGS FOUND (module-reported candidates):',len(data['reported_flag_candidates']))
    pgp_evidence = result.get('pgp_public_evidence')
    if pgp_evidence and 'error' not in pgp_evidence:
        print('PGP findings: format, supplied-reference and document evidence below.')
        print('Non-flag tasks: zero flags does not mean zero useful results.')
    else:
        print('CONFIRMED CHALLENGE ANSWER: not established by this reporter')
    for value in data['reported_flag_candidates']: print('  '+repr(value))
    print('Plaintext result rows:',data['plaintext_rows'])
    if sum(data['signature_checks'].values())+data['other_signature_checks']:
        print('Signature checks:',data['signature_checks']['VALID'],'valid,',data['signature_checks']['INVALID'],'invalid,',data['other_signature_checks'],'other')
        print('An invalid signature can be a valid audit finding.')
    print('A candidate, computed value or completed check is not a confirmed challenge answer.')
    method=result.get('method')
    if method in METHOD_GUIDES:
        print('INPUT / OPTION HELP: python main.py inputs '+method)
    else:
        print('INPUT / OPTION HELP: python main.py inputs')
    if result.get('status') in ('needs_method','needs_input','partial'):
        print('Review diagnostics and original task; missing values cannot be inferred safely.')
        if method in METHOD_GUIDES: print_method_guide(method)
    print('CLI help: python main.py solve --help')
