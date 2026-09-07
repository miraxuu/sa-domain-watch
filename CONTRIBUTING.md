# Contributing

1. Create a virtual environment.
2. Run `pip install -e '.[dev]'`.
3. Run `pytest -q` and `ruff check .` before opening a pull request.
4. Keep network behaviour read-only and conservative.
5. Do not add exploitation, credential collection, intrusive scanning, or bypass features.
