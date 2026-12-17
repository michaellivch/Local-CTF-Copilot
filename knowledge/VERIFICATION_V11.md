# v1.1.0: OpenPGP signature verification and coverage

Run `python main.py check` from the repository root. Tests use synthetic local data and known-answer vectors. GnuPG tests require GnuPG; unavailable optional tools are reported and some tests may be skipped. A test pass does not imply all possible exercises are supported.

## Document signatures

`python main.py solve challenges/example/ --method pgp`

A supplied `document.txt.sig` is checked against `document.txt` in the same directory if both are among the supplied inputs. The supplied public OpenPGP keys are imported into an isolated temporary keyring. The signature may be ASCII-armored or binary with a recognized signature packet header. Clear-signed messages are also verified. GnuPG's machine-readable status output is used, not trust warnings or localized human-readable output.

- VALID: GnuPG confirms a valid document signature with a supplied public key.
- INVALID: GnuPG reports a bad signature. It may be modified data or an incorrect pairing.
- MISSING_DOCUMENT: no exact matching document in input set.
- MISSING_PUBLIC_KEY: the signature could not be checked with supplied keys.
- EXPIRED / REVOKED_KEY / UNVERIFIED: do not treat as valid.

Results appear in terminal, TXT, and JSON. `--verbose` includes the original metadata rows. A valid signature does not establish a person's identity or authorization; compare the signer fingerprint to a trusted source. The tool does not guess alternate document pairings, fetch public keys, or automatically decrypt. It does not interpret challenge prose or assemble flags.

## What the regression suite covers

- OpenPGP key metadata, certifications, recipient metadata, explicit local decryption, armored/binary detached signatures, clear-signed messages, tampering, missing key/document, duplicate basenames in separate folders, input scope, status parsing and CLI report generation.
- Hash variants, HMAC positive/negative, AES-CMAC known-answer, PBKDF2 known-answer, known-key AES ECB/CBC/CTR/CFB/OFB and authenticated GCM/CCM with invalid-tag rejection.
- Previously supported RSA, ElGamal, DSA, encoding, input inventory, reports, certificates and SSH regressions.
- PCAP magic-byte identification only in the current test environment; no end-to-end TShark test here.

These are feature tests, not a measured success rate on unknown challenges. Other signatures formats, arbitrary binary keyrings, nonmatching document filenames, protocol-specific analyses, and new exercise objectives can require manual work. The PGP functionality is verification of supplied files and ordinary cryptographic operations; no automatic vulnerability exploitation is added.
