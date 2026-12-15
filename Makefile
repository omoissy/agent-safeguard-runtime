PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
export PYTHONPATH := src
EVAL_FLAGS ?=

.PHONY: install lint test demo eval prove injection examples check clean

$(BIN)/asr: pyproject.toml
	$(PYTHON) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -e ".[dev]"

install: $(BIN)/asr

lint: $(BIN)/asr
	$(BIN)/ruff check src tests services
	$(BIN)/ruff format --check src tests services
	$(BIN)/mypy

test: $(BIN)/asr
	$(BIN)/pytest -q

demo: $(BIN)/asr
	$(BIN)/asr demo

eval: $(BIN)/asr
	$(BIN)/asr eval $(EVAL_FLAGS)

prove: $(BIN)/asr
	$(BIN)/asr prove $(EVAL_FLAGS)

injection: $(BIN)/asr
	$(BIN)/asr injection-eval

examples: $(BIN)/asr
	$(BIN)/asr demo --output examples/demo-run
	$(BIN)/asr eval --output examples/eval

check: lint test prove injection

clean:
	rm -rf .venv build dist *.egg-info .pytest_cache .ruff_cache traces
