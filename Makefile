.PHONY: install dev test lint scan

install:
	python -m pip install .

dev:
	python -m pip install -e '.[dev]'

test:
	pytest -q

lint:
	ruff check .

scan:
	sa-domain-watch scan
