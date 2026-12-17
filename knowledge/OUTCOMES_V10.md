# v1.0.0 — Outcome reporting and explicit local decryption

Install this incremental update over v0.9.0. No new dependencies.

## Quick checks

```sh
python main.py --version
python main.py check
python main.py solve --help
```

`check` uses the active Python environment. Missing optional tools may cause
integration tests to be skipped. The test suite is not a coverage guarantee for
arbitrary challenges.

## Explicit OpenPGP calculation

The existing one-command interface is still available:

```sh
python main.py pgp-decrypt MESSAGE --key KEY
```

To include the evidence analysis in the same execution, explicitly choose the
supplied exercise message and secret key:

```sh
python main.py solve CHALLENGE_FOLDER --method pgp --decrypt-message MESSAGE --key KEY
```

Both files must be part of the specified input. Only the chosen key is used;
recipient matching and successful GnuPG decryption are checked by the existing
isolated decrypt routine. Plaintext is printed as escaped UTF-8 or hex and not
stored in the new decryption report fields. The original `pgp-decrypt` interface
still emits exact plaintext bytes. Do not use the tool for data you are not
authorized to decrypt. The default analysis and `--method all` do not invoke
this explicit decryption option or try alternative keys.

## Outcome labels

`Status` retains the historical execution status for compatibility. `Outcome`
is a separate interpretation of the results, recorded in both JSON and TXT.

- ANALYSIS_ONLY: metadata/evidence, not a recovered answer.
- CANDIDATES: candidate answers still need validation.
- VERIFIED_RESULTS: all reported checks matched the supplied value or tag.
- CHECK_FAILED: at least one supplied expectation did not match.
- COMPUTED: calculated results without sufficient verification for a stronger label.
- DECRYPTED: explicitly selected message decrypted successfully; not proof of sender identity or challenge correctness.
- NEEDS_METHOD / NEEDS_INPUT / NO_RESULT / PARTIAL: further review required.
- REVIEW_RESULTS: multiple modules; examine each outcome separately.

No new attack routines, automated key selection, password searches or network
interactions are introduced. Existing modules are unchanged in their computation.
