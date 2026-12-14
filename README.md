# Local CTF Copilot v0.2.0

Local educational toolkit for authorized CTF practice. No AI or network actions are implemented in the central CLI. Only use challenge data you are authorized to analyze. Confirm course rules before using during assessments.

## Upgrade

Extract the update into the existing repository root, replacing main.py, requirements.txt and README.md. Your .gitignore, .git, .venv and existing challenge files are not included or replaced. Activate your environment and install dependencies:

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
