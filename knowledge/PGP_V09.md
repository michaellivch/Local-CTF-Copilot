# v0.9.0 — Offline OpenPGP review

## Quick workflow

```sh
python main.py --version
python main.py check
python main.py inspect challenges/advanced_topics/
python main.py solve challenges/advanced_topics/ --method pgp
python main.py solve challenges/advanced_topics/ --method all
```

The compact PGP report groups primary fingerprints, reports checked certification
edges, shows paths from a unique public `root.asc` candidate, and matches explicit
recipient key IDs to supplied secret-key metadata (including subkeys). It retains
all original rows in JSON. Use `--verbose` for them. The file name `root.asc` is
only a hint: the challenge instructions must establish the trust anchor and policy.
A certification path is not a general GnuPG ownertrust decision. Matching a key ID
is not proof of identity. Multiple matches are reported separately. Hidden
recipient IDs, unrecognized formats and missing/ambiguous roots are not guessed.
The current recipient inspection handles ASCII-armored PGP messages, not every
binary or anonymous-recipient variant.

## Explicit decrypt (local supplied exercise files)

```sh
python main.py pgp-decrypt challenges/advanced_topics/dist/message.asc \
  --key challenges/advanced_topics/dist/secrets/vault-03.asc
```

The command checks an explicit recipient match, imports only the selected supplied
secret key into an isolated temporary keyring, and emits exact plaintext bytes to
stdout only after GnuPG returns successful decryption. It does not search for keys,
guess passphrases, import into the personal keyring, or persist plaintext in reports.
It supports unprotected supplied exercise keys; a passphrase-protected key should
be handled manually with the known passphrase in GnuPG. Decryption success is not
sender authentication. Only use it on files you are authorized to decrypt.

## Check the tool

`python main.py check` prints optional GnuPG/TShark availability and runs all
regression tests using the active Python environment. A missing GnuPG skips its
integration tests; missing TShark means packet inspection is unavailable. Tests
cover generated fixtures, not every possible challenge. `--method all` only runs
recognized methods. Unknown input still needs human review. See ADVANCED_V08.md
for existing input formats. No new external dependencies.

The macOS path regression test now resolves both expected and actual paths.
