# Local CTF Copilot v0.3.0

Local educational toolkit for authorized CTF practice. No AI or network actions are implemented in the central CLI. Only use challenge data you are authorized to analyze. Confirm course rules before using during assessments.

## Upgrade

Apply this update to a working v0.2.0 installation using unzip -o from the repository root. It updates main.py, core/reporter.py and README.md and adds analyzers/crypto.py and tests/test_crypto.py. Your .gitignore, .git, .venv and existing challenge files are not included or replaced. Activate your environment and install dependencies:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Python 3.10+; SymPy required by ElGamal, used by other solvers.

## Commands

```sh
python main.py analyze challenges/example.json
python main.py list-solvers
python main.py solve challenges/v02/rsa.json
python main.py solve challenges/v02/elgamal.json
python main.py solve challenges/v02/dsa.json
python main.py solve challenges/v02/symmetric.json
python main.py solve mychallenge.json --method rsa --profile fast --timeout 30
```

`solve` accepts one or more local JSON/TXT files (5 MB each). For TXT, specify the method explicitly. Automatic classification is heuristic, based on a top-level scheme or known field names. If uncertain, select `--method rsa|elgamal|dsa|symmetric`. Use only mutually related files in one run. Reports are written to `reports/`. `completed` means the solver ran, not that a flag was found. Verify any candidates. Default timeout is 30 seconds; profiles fast, balanced, deep control legacy search budgets. Unix process groups are terminated on timeout; Windows helper termination is not fully validated.

## Existing solvers

Original uploaded RSA, ElGamal and Digital Signatures Python scripts are preserved under `solvers/legacy/`, called as subprocesses. Their input guides are in `knowledge/`. The central CLI does not expose every original CLI option. See `python solvers/legacy/rsa_autosolver.py --help` (or equivalent) for original options. Existing scripts have not been comprehensively audited; only bundled examples and integration tests were run. No interactive challenge servers or network helper scripts included.

## Symmetric input

A JSON object with `scheme: symmetric`, `ciphertext_hex`, optional `keystream_hex` of equal byte length, and optional `block_size` (default 16). XOR with a supplied stream returns plaintext bytes; repeated aligned blocks are a diagnostic, not proof of ECB. No automatic AES/DES decryption or generic symmetric attack engine is implemented.

## Cryptographic analysis (v0.3.0)

`python main.py analyze challenge.json` now prints algorithm candidates, parameter roles, factual measurements, warnings and study topics. Use `--verbose` for all raw interpretations. Full JSON reports retain the original fields and add `crypto_analysis`. Detection uses labels and field patterns, not proof; ambiguous inputs remain ambiguous. This is a read-only educational security lint, not a vulnerability scanner or attack planner. No solver changes; network and mutual trust support is label-only.

## v0.4.0 — Project analyzer

`python main.py analyze challenges/example_folder/` includes a cross-file inventory,
heuristic algorithm candidates, parameter roles, repeated numeric field values with
source paths, and printable ASCII decoding of explicit log key/value lines.
`--verbose` retains raw interpretations. JSON errors identify the source file.
JSON, TXT and LOG are accepted by analyze. Solver behavior is unchanged: no
automatic file association, folder dispatch, all-method fallback or verification
upgrade. Repeated values do not prove key reuse; confirm context manually.

### v0.5.0 — solver input and reports

Run `python main.py solve path/to/challenge/` or pass individual local JSON/TXT files.
Directories are scanned recursively (JSON/TXT/LOG, maximum 100 files and 5 MB total).
LOG files are included in the analysis only. JSON/TXT files are forwarded unchanged
and separately to the existing solver. No automatic association of keys, messages,
or log values is inferred. Nested field names contribute to algorithm classification,
but the legacy solver still determines which input structures it supports.
Use its input guide and a manually prepared JSON file if needed.

Default solver output categorizes results rather than labeling arbitrary numeric
answers as flags. `solve --verbose` includes the original legacy output. The JSON
report retains original results and diagnostics; candidates are not independently
verified. `completed` means execution completed, not that a challenge was solved.
`--method all` is not implemented in this release.

## v0.6.0 — readable reports

`solve` prioritizes plaintext and groups repeated private exponent values for display only. `--verbose` shows additional mathematical results and methods; `--debug` additionally prints the raw legacy stdout. Original results and provenance remain in JSON. Both `analyze` and `solve` save a sibling `.txt` report. Multi-file analysis summarizes parameter roles and observations once; use `--verbose` for per-file details. Message IDs are displayed only for unambiguous matching JSON message paths. No automatic verification or interpretation of audit instructions is added. Existing solver algorithms are unchanged. Run `python -m unittest discover -s tests -v` to check the update.

## v0.7.0: input inventory and course topics

- `python main.py inspect challenges/example/`: inventory text, JSON, CSV/TSV/JSONL, log files and other local files. Produces JSON and `.inventory.txt` (exact values, source paths, raw text, alternative representations and possible study topics). Binary files show metadata and at most 64 bytes of hex; ZIPs list members, never extract. `inspect` is the preferred entry point for mixed formats or malformed JSON.
- `python main.py analyze challenges/example/`: as before for JSON/TXT/LOG, now also exports an input inventory. Public RSA GCD relationships and unambiguous explicit key_id references are shown; not inferred solver associations.
- `python main.py topics`: list study topics and PDF references. See `knowledge/COURSE_MAP_V07.md`.
- Existing solver methods are unchanged. Standard output includes method names and merges RSA display duplicates only when supported by matching discovery/source data. Candidates remain unverified.
- Inventory caps: 200 files, 2 MB per file, 20 MB overall, 5000 extracted fields; larger files are metadata only. Excludes `.git`, `.venv`, `node_modules`, `reports`, caches and symlinks in folder traversal. Reports may contain sensitive local data: review before sharing.

## v1.1.1: flag parts from verified files

`solve --method pgp` now joins `FLAG_PARTn=` lines in numeric order, using only
documents whose detached signatures all verify. Rejected parts are listed.
Clear-signed files are not used for assembly. Conflicting values for one part
number produce no candidate.

Apply updates from the repository root (the folder that contains `main.py`):
`unzip -d .` writes into whatever folder the terminal is currently in.
