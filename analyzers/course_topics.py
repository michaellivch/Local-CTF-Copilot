"""Study references to the supplied CNS PDFs (PDF page numbers, not printed slide numbers)."""
TOPICS = [
 ('rsa', ('rsa','modulus','oaep'), ('n','e','c','d','phi'), 'Part 4: RSA; Part 4 homework: GCD, modular inverse, CRT', 'Check public-key ownership, modulus sizes, padding and public-operation consistency.'),
 ('elgamal', ('elgamal',), ('c1','c2','alpha','ya'), 'Part 4 pp. 49–57', 'Distinguish public parameters, ciphertext components and fresh randomness.'),
 ('dsa', ('dsa','signature','rsa-pss'), ('r','s','signature','signature_hex'), 'Part 4 pp. 58–74', 'Identify the signed message, public verification key and signature parameters; compare nonce-related observations only within a key.'),
 ('symmetric', ('aes','des','salsa20','chacha20','rc4','stream cipher','cbc','ctr','ecb','cfb','ofb','xts'), ('iv','nonce','ciphertext_hex','keystream_hex','block_size'), 'Part 2 pp. 28–59, 61–98, 100–125; finite-fields homework', 'Identify cipher, mode, byte lengths and IV/nonce rules. Repeated blocks alone do not prove ECB.'),
 ('hash', ('sha1','sha-1','sha256','sha-256','sha512','sha-512','sha3','sha-3','md5','digest','length extension'), ('hash','digest','hash_hex'), 'Part 3 pp. 3–44', 'Check digest encoding and length, input bytes, preimage versus collision requirements and hash construction.'),
 ('mac', ('hmac','cmac','gcm','ccm','authentication tag'), ('mac','tag','aad','mic'), 'Part 3 pp. 45–84', 'Distinguish integrity from encryption; identify authenticated bytes, associated data and tag length.'),
 ('password storage', ('password','salt','pbkdf2','bcrypt','scrypt','argon2'), ('salt','iterations','password_hash'), 'Part 3 pp. 85–94', 'Identify salt, KDF, iteration/work factor and encoding. Do not infer the KDF from digest length alone.'),
 ('key distribution', ('diffie-hellman','kerberos','kdc','certificate','x.509'), ('public_share','ticket','authenticator'), 'Part 5 pp. 3–41, 42–61', 'Separate long-term and session keys; check identities, freshness, trusted issuer and ticket lifetime.'),
 ('wifi', ('wpa2','wpa3','eapol','802.11','ccmp','krack','sae'), ('ssid','bssid','anonce','snonce','pmk','ptk','mac_ap','mac_sta'), 'Part 6 pp. 5–34', 'Identify AP/STA, security suite, handshake message numbers, nonces, MIC and replay counters.'),
 ('ipsec', ('ipsec','ikev2','encapsulating security payload','esp'), ('spi','sequence_number'), 'Part 6 pp. 35–56', 'Identify security association, SPI, mode, sequence number and anti-replay metadata.'),
 ('tls', ('tls','ssl','heartbleed','poodle','padding oracle'), ('client_random','server_random','cipher_suite','tls_version'), 'Part 6 pp. 58–82', 'Identify negotiated version, cipher suite, handshake, certificate validation and record protection.'),
 ('ssh', ('ssh','openssh'), ('host_key','ssh_version'), 'Part 6 pp. 83–98', 'Separate host authentication, user authentication, transport and connection protocol.'),
 ('email / PGP', ('openpgp','pgp','s/mime','web of trust','pgp public key block'), ('fingerprint','issuer','pgp_key_id'), 'Part 6 pp. 100–115', 'Identify fingerprints, signatures, trust anchors, certificates and message format; signatures alone do not establish trust.'),
 ('firewall', ('firewall','packet filtering','dmz','ddos'), ('src_ip','dst_ip','src_port','dst_port','action'), 'Part 6 pp. 116–134', 'Read ordered rules, direction, protocol, connection state and default action.'),
 ('web security', ('sql injection','xss','owasp','http','jwt'), ('cookie','authorization','content_type'), 'Part 6 pp. 135–152 (SQL injection and XSS; JWT is an additional recognition label)', 'Identify request/response data and trust boundaries; distinguish input validation from authorization and output encoding.'),
]

def suggestions(fields, text, candidates=()):
    import re
    names={f['name'].split('.')[-1].lower() for f in fields}
    low=text.lower()
    results=[]
    for name, words, keys, pages, action in TOPICS:
        matched=sorted(set(keys)&names)
        terms=[w for w in words if re.search(r'(?<![\w-])'+re.escape(w)+r'(?![\w-])',low)]
        if name in candidates or matched or terms:
            evidence=matched+terms+(['existing algorithm candidate'] if name in candidates else [])
            results.append({'topic':name,'basis':list(dict.fromkeys(evidence)),'reference':pages,'check':action})
    return results
