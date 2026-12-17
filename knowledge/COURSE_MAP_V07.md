# CNS preparation map — v0.7.0

The course introduction (PDF pp. 14–16) says the final hacking session is cumulative, dated 17 December 2026 in the tentative lab calendar. It allows notes and prepared code but prohibits LLM/GenAI and specifies individual work on lab computers. Confirm whether an integrated local toolkit is permitted before using it. This map is a study prioritization, not knowledge of the actual exam.

## Priority A: newly taught topics (my inference, not an exam prediction)

| Topic | What input might look like | Questions to ask | Source (PDF pages) |
|---|---|---|---|
| WPA2/WPA3 | packet capture, SSID, MAC addresses, ANonce/SNonce, MIC, replay counter | What is AP/STA? What security suite and handshake stage are present? Which fields are captured versus derived? | Network Security 5–34 |
| IPsec | ESP/AH or IKE packet export, SPI, sequence number, policy table | Transport or tunnel? What is authenticated/encrypted? Is anti-replay enabled? | Network Security 35–56 |
| TLS | handshake/record export, version, certificate, cipher suite, client/server random | What was negotiated? Which endpoint authenticated? How do padding, confidentiality and integrity interact? | Network Security 58–82 |
| SSH | protocol banner, host fingerprint, handshake, connection logs | Separate server trust, user authentication and connection channels. | Network Security 83–98 |
| PGP and S/MIME | armored keys, certificate chain, signatures, mail | Identify full fingerprints, trust anchor, signer, expiration, and message type. | Network Security 100–115; Mutual Trust 31–41 |
| Firewalls | policy rules, IP addresses, ports, protocol and state | Rule order, direction, state, default action; distinguish filtering vs proxy. | Network Security 116–134 |
| Web and endpoint | requests, responses, form fields, SQL statements, HTML | Separate untrusted input, authentication, authorization and output encoding; review injection and XSS prevention. | Network Security 135–152 |
| User management | ticket, authenticator, client/server IDs, timestamp | Which entity issued the credential? Is it bound to the peer and fresh? | Mutual Trust 42–61 |

## Priority B: cumulative cryptography

| Topic | Typical fields | Review | Source |
|---|---|---|---|
| Stream ciphers | ciphertext, nonce, key length, known plaintext | OTP, PRG, XOR, unique randomness, malleability | Symmetric Encryption 28–59 |
| Block ciphers | block size, IV, ciphertext, mode | DES/AES, finite-field arithmetic, ECB/CBC/CFB/OFB/CTR/XTS, padding and integrity | Symmetric Encryption 61–125; Finite Fields homework |
| Hashes | digest, message, length, algorithm | Preimage vs collision, birthday bound, SHA construction and length extension concept | Hash Functions 3–44 |
| MAC/AE | tag, message, AAD, IV, nonce | CMAC/HMAC and AE, CCM, GCM; identify authenticated bytes | Hash Functions 45–84 |
| Password storage | salt, digest, KDF parameters | Salt uniqueness, work factor, password entropy | Hash Functions 85–94 |
| RSA | n,e,c; sometimes p,q,d; key ID | Modular arithmetic, key generation, mathematical checks, OAEP; public-operation verification | Asymmetric Encryption RSA section; Number Theory homework |
| ElGamal | q/alpha/YA or p/g/y; c1,c2 | Public key and ciphertext components, fresh randomness | Asymmetric Encryption 49–57 |
| DSA and RSA-PSS | p,q,g,y,r,s,message/digest, signature | Signing vs verification, nonce requirements, RSA-PSS encoding | Asymmetric Encryption 58–74 |
| DH and certificates | q,alpha, public shares, identities, certificate | Shared secret, authenticated peers, certificate validation | Mutual Trust 3–41 |

## Workflow

1. Read the challenge and audit notes. Establish which record and output format are requested.
2. Run `python main.py inspect <folder>` to generate an exact variable inventory and raw text/metadata report. The output is evidence, not an executable script. Check types and encodings before copying any assignments.
3. Run `python main.py analyze <folder>` for supported JSON/TXT/LOG files. Look at findings, explicit links and possible study topics.
4. Check whether an existing solver is relevant with `python main.py list-solvers`. A recognized topic does not imply a solver exists.
5. Independently validate a candidate against the original data. Preserve leading zeros and exact bytes. Do not equate `completed` with correct.

## Limits

The topic matcher is deterministic and keyword-based. It can miss relevant topics or propose irrelevant ones. Binary data (including packet captures), archives, structured protocols and armored cryptographic objects are not decoded by the inventory beyond stated metadata. CSV/TSV strings remain strings, text key/value extraction is heuristic. The tool does not read remote systems or execute input. The supplied course text archive is a convenience copy; formulas and diagrams may not survive extraction, so consult the PDF. No new cryptographic attack routines are added in this release.
