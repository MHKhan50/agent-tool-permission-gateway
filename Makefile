.PHONY: install test lint format run docker

install:
	python -m pip install "pytest>=7"
	python -m pip install -e .

test:
	python -m pytest -q

lint:
	ruff check .
	ruff format --check .

format:
	ruff check --fix .
	ruff format .

run:
	toolgate --help

docker:
	docker build -t agent-tool-permission-gateway .
	docker run --rm agent-tool-permission-gateway
