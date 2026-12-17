# v1.2.3 — Format and identity audit

Install over v1.2.2. No additional dependencies. This is a read-only audit update, not a new exploit engine. Existing solve operations are unchanged.

## Commands

- `python main.py analyze PATH`: automatically includes a compact PGP audit for recognized PGP input or .asc/.gpg/.pgp/.sig extensions. Also supports individual binary inputs through inventory rather than the text collector. TXT and JSON reports include audit results.
- `python main.py analyze PATH --verbose`: full audit details, including public key and subkey metadata.
- `python main.py pgp-audit PATH --expected-fingerprint FINGERPRINT`: independently supplied full primary public fingerprint comparison. Presence is not proof of identity or authorization.
- `python main.py inputs pgp`: input guide and command options.
- `python main.py check --suite pgp-audit`: 18 targeted audit tests on the reconstructed baseline; additional local tests may change the count.
- `python main.py check`: existing full regression suite; not rerun for this release.

## Coverage and limitations

- Armor headers, CRC24 and public packet headers: outer lengths including partial-body segments; truncated segments reported. No body recovery or hidden flag extraction. CRC24 is not authentication.
- Public identity: primary and subkey fingerprints, capabilities, lifecycle status (revoked, expired, disabled or invalid when reported by GnuPG). Does not imply trusted identity, verify a revocation independently, or change trust settings. Duplicate UIDs are a clue, not proof of impersonation.
- Archives: ZIP inventory including unsafe paths, symlink entries and encrypted-member metadata; no extraction or recursive decryption. Compressed OpenPGP packets are identified but not unpacked.
- Signature verification: existing detached, binary and clear-signed verification remains available. Ten existing signature tests were rerun successfully in the reconstructed baseline.
- Decryption: existing explicitly supplied key workflow unchanged. No new automatic key selection, password recovery, signature forgery, private-key reconstruction, oracle workflow, keyserver manipulation or session-key recovery is added.
- Input bounds remain; GnuPG is needed for public metadata. Do not share unreviewed reports: the pre-existing inventory can retain sensitive raw text.

Tests run under Python 3.13 on Linux with GnuPG. Changed Python files checked for Python 3.10 syntax, not executed on macOS/Python 3.10. Full repository regression suite and the user's original challenges were not rerun. No claim of universal challenge coverage.
