# v1.2.1: interactive PGP decryption handoff

`python main.py solve PATH` offers an interactive confirmation when the PGP analysis completes with exactly one message and exactly one matching supplied key file. The exact paths are displayed. Type `y` only if you are authorized to decrypt that message with that key. The existing explicit decryption routine rechecks the match and uses an isolated keyring. Plaintext is displayed only in the terminal.

No prompt for noninteractive sessions, multiple matches/messages, incomplete analysis, non-PGP or `--method all`. Existing explicit `pgp-decrypt MESSAGE --key KEY` remains available. `--no-prompt` disables the new prompt. No key search, passphrase guessing, or new cryptographic attack routines are added.
