PYTHON ?= python

.PHONY: setup test lint demo docker-up

setup:
	$(PYTHON) -m pip install -e ".[dev,ml]"

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

demo:
	$(PYTHON) scripts/demo.py

docker-up:
	docker compose up --build
