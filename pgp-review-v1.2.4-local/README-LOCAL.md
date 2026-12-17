# v1.2.4 — local compatibility repair

This package corrects the v1.2.4 installer for the six source files supplied in copilot-source.zip. It preserves the existing FLAG_PART assembler, displays existing candidates in both report modes, and integrates public PGP audit evidence in solve.

From the repository root, extract the archive and run:

    python pgp-review-v1.2.4-local/install.py --check-only
    python pgp-review-v1.2.4-local/install.py
    python main.py --version
    python main.py check --suite pgp-practice
    python main.py check

The installer validates all text anchors before modifying source files and backs up the replaced files. It does not replace dispatch, outcome, legacy solver algorithms, challenge files or the virtual environment. Do not run the old v1.2.4 installer after applying this repair.

Validation: exact uploaded six files over the archived v1.2.3 baseline. Installation, repeat installation, Python 3.10 syntax parsing (8 Python files) and all 18 targeted acceptance/reporting tests passed on Python 3.13/Linux/GnuPG. The complete local repository was not supplied. In the archived dispatch/advanced/outcome code, the local flag_assembly integration is absent, so the three supplied flag-part integration tests produce KeyError in the reconstruction. The actual local terminal log showed that integration was present. The repair leaves that integration unchanged. The full regression run timed out; no full-suite pass is claimed. TShark is unavailable. No native macOS/Python 3.10 execution was performed.
