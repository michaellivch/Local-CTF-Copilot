# PGP public evidence review v1.2.4

## Install on v1.2.3

Extract the package in the Copilot root and run `python pgp-review-v1.2.4/install.py`. The installer validates the local source anchors, preserves unrelated changes, and backs up the files it patches. It does not replace the legacy solvers or exercise files. If the local code differs at a required anchor, installation stops. `--check-only` validates without editing.

## Use

`python main.py solve challenges/pgp_practice/01_armor_metadata`

The normal PGP solve report now includes read-only public format and document evidence. No new method or option is required for the six public practice cases. The full audit is in JSON; `--verbose` includes extra packet and raw module details. `analyze`, `inspect`, `explain`, `inputs` and existing key-handling behavior are otherwise unchanged.

### Evidence shown

- Armor headers, explicitly unauthenticated; CRC24 is not cryptographic authentication.
- Public fingerprints, duplicated user IDs and comparison to a uniquely labeled `Expected primary fingerprint:` or `Expected fingerprint:` in a small supplied text file. This is a comparison to a supplied reference, not independent trust. Conflicting references are not selected.
- Packet type, body length and partial segment information for packet-format tasks; detailed key/signature packets remain in JSON/verbose.
- Per-document signature verification, signer fingerprint and bounded UTF-8 previews of verified signed documents. For previews, small documents are verified from a snapshot and the original document must still match its snapshot digest. Invalid or missing documents are not previewed. Clear-signed text is subject to OpenPGP canonicalization. Secret-key armor, encrypted armor, nontext data and oversized previews are excluded. Supplied public-document previews are included in TXT/JSON reports; do not use the report for secret documents.
- Specific explanations for missing documents or public keys, invalid signatures and lifecycle checks.

Not all tasks have flags. `FLAGS FOUND` counts existing module-reported candidates only. A negative signature check can be the expected finding. These reports do not certify the answer to an arbitrary natural-language task.

## Acceptance testing

`python main.py check --suite pgp-practice` runs the new acceptance and boundary tests, including six public fixture directories bundled under `tests/fixtures/pgp_practice/` and an independently generated signed fixture. It requires GnuPG. `python main.py check` runs the whole existing suite plus those tests. The tests execute the actual CLI and check terminal output, TXT, and JSON. Python 3.10 syntax is checked during packaging; the available runtime for testing was Python 3.13 on Linux, not macOS.

This update is limited to format analysis, public-key comparison, existing signature verification and reporting. It does not add automated key recovery, password guessing, attack chaining or additional decryption behavior.
