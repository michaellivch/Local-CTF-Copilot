# Local CTF Copilot v0.1.0

Local deterministic toolkit for educational challenge data. No AI or network access. Python 3.10+; no external dependencies.

## Usage

```bash
python main.py analyze challenges/example.json
python main.py analyze challenges/
python -m unittest discover -s tests -v
```

The CLI reads JSON and TXT, preserves named JSON values, reports possible hex/Base64/integer interpretations, and writes JSON reports under `reports/`. TXT is processed as a single string. Solvers and specialized analyzers are placeholders for future work. No automatic flag solving is implemented.

`core/` contains the pipeline, `utils/` conversions, `knowledge/` notes, and `tests/` tests. Use only supplied educational data and authorized environments. Check course rules before use in an assessed session.
