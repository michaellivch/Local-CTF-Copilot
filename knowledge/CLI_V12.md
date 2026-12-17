# Local CTF Copilot 1.2.0 — commands and result interpretation

Install this incremental update over the full 1.1.2 installation. Extract in the repository root, not in a challenge folder. No new dependencies.

## What command should I use?

| Command | Purpose |
|---|---|
| `python main.py inspect PATH` | Read-only inventory of local files and values. |
| `python main.py analyze PATH` | Observations, relationships, and possible algorithms. |
| `python main.py explain PATH` | Relevant course topics and reasons for the matches. Does not run solvers. |
| `python main.py explain --topic pgp` | Study a specific topic without providing input files. |
| `python main.py inputs` | Show every existing method's input guide. |
| `python main.py inputs aes` | Show one method's inputs and conditional requirements. |
| `python main.py solve PATH` | Run an existing method, if uniquely recognized. |
| `python main.py solve PATH --help` | Explain command-line arguments. |
| `python main.py check` | Check optional tools and run regression tests. |
| `python main.py list-solvers` | Available method names. |
| `python main.py topics` | Topic names and existing course references. |

Use the input guide if a result is NEEDS_INPUT, NEEDS_METHOD or PARTIAL. The guides describe the current interface, not every possible exercise. Missing parameters must come from the original exercise or explicitly provided inputs. The previous legacy input guides remain available under knowledge/.

## Output labels

`FLAGS FOUND (module-reported candidates)` counts only unique existing `pattern match` rows already explicitly categorized by a module. It does not scan input text, infer flags from arbitrary plaintext, join fragments, or confirm an answer against a CTF server. Zero does not mean that no relevant plaintext was produced. `Plaintext result rows` counts rows, not distinct messages. `CONFIRMED CHALLENGE ANSWER` is deliberately not established by this reporter. Actual calculation and verification details are below the overview. No new solver, key search, exploitation or automatic decryption is added.

A successful signature check is a finding, not proof of identity. An invalid signature is also a finding; it can answer an integrity audit question. The historical Outcome and Status values remain unchanged for compatibility. The explanation command uses the existing course map and topic hints, not an LLM; references are inherited and not independently audited in this release.

The overview is printed and included in the existing TXT report. The JSON report preserves the original structured results. Explain writes its own JSON and TXT study report. Reports may contain sensitive local values; keep them private.

## Tests

`python main.py check` runs the full reconstructed repository test suite. New tests cover CLI help for each command, method guide coverage, explicit and inferred course topics, unknown/missing inputs, report generation, candidate labeling, mixed signature status and ordinary hash computation. A stale call to a nonexistent PGP presentation function in the supplied 1.1.2 patch has been removed. This fixes a reporter crash without changing cryptographic operations. Tests are not a guarantee of success on unseen challenges.
