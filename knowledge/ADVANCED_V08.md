# v0.8.0 — Offline advanced modules

Install: `python -m pip install -r requirements.txt`. GnuPG is optional for OpenPGP (`brew install gnupg` on macOS). TShark is optional for capture inventory (install Wireshark CLI and make `tshark` available on PATH). No network requests are made by these modules. Only use data you are authorized to examine. Verify course/tool permissions separately.

## Commands

- `python main.py solve challenges/example/ --method all`: run recognized methods, not every conceivable technique. Results from each method remain in JSON. Timeout is per subprocess, not global.
- `python main.py solve challenges/advanced_topics/ --method pgp`: list recognized armored OpenPGP objects, key IDs, fingerprints, user IDs and checked public certifications. Does not select a trusted root, establish transitive identity trust, unlock keys, or automatically decrypt. GPG uses a temporary home. Original inputs remain unchanged. Binary key support is limited to .gpg/.pgp and successful GPG metadata parsing.
- `python main.py solve file.pcap --method pcap`: optional TShark protocol inventory and first 20 packet field lines (first 1000 frames, at most 5 MB input). No Wi-Fi/TLS/IPsec decryption, handshake reconstruction or traffic generation. TShark execution was not tested in the build environment.
- `python main.py solve cert.pem --method cert`: X.509 metadata, fingerprint and validity dates; no certificate chain validation.
- `python main.py solve key.pub --method ssh`: OpenSSH public key SHA256 fingerprint; no verification of host identity.
- `python main.py inspect <folder>` and `analyze <folder>`: previous inventory and report functionality unchanged.

## JSON schemas (local calculations)

Specify `algorithm` and exact bytes: `<field>_hex` is hexadecimal, `<field>` is literal UTF-8. Never guess encodings from contents. Each example is a separate JSON file. The methods do not recover unknown keys or passwords. A successful calculation does not prove authenticity unless an appropriate verification was actually performed.

Hash: `{"algorithm":"sha256","message":"hello","digest_hex":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}`. Supported MD5, SHA-1, SHA-224/256/384/512, SHA3-256/512 (use names sha1, sha256, sha3_256 etc.).

MAC: `{"algorithm":"hmac","hash_algorithm":"sha256","key_hex":"010203","message":"hello"}`. Optional `tag_hex` for full-length tag comparison. AES-CMAC uses `algorithm: cmac` and an AES key. Truncated tags not handled.

KDF: `{"algorithm":"pbkdf2","hash_algorithm":"sha256","password":"example","salt_hex":"00112233","iterations":1000,"dklen":32}`. Optional `derived_hex` comparison; bounded PBKDF2 only, no password search.

DH: `{"algorithm":"dh","p":23,"private_exponent":6,"peer_public":19}`. Modular exponentiation with supplied exponent; no primality/subgroup or peer authentication proof.

AES: `{"algorithm":"aes","mode":"cbc","key_hex":"00000000000000000000000000000000","iv_hex":"00000000000000000000000000000000","ciphertext_hex":"66e94bd4ef8a2c3b884cfa59ca342b2e"}`. Modes ECB/CBC/CTR/CFB/OFB with explicit key and IV where required; optional `padding: pkcs7`. GCM/CCM require `nonce_hex` and `tag_hex`, optional `aad_hex`. Authentication failures do not return plaintext. CBC etc. do not prove integrity. CTR IV means complete initial counter block. CFB is full-block CFB.

## Limits

The new modules do not solve arbitrary PGP, TLS, IPsec, WPA2, WPA3, Kerberos or web application challenges. They help identify and inspect the inputs and perform specified local operations. The existing RSA/ElGamal/DSA/symmetric engines are unchanged, including their verification limitations. Auto and all are heuristic. Mixed inputs may need explicit method and relevant individual file. Original JSON reports may contain sensitive local values; keep them private. 200 file and 5 MB per advanced file limits; timeout applies per external command. The new JSON schemas are flat, one operation per file. No AI or agent swarm runs inside this toolkit.
