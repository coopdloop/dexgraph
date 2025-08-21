# DexGraph Development Makefile

.PHONY: help install test lint format type-check clean build dev-setup

help:  ## Show this help message
	@echo "DexGraph Development Commands:"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

install:  ## Install dependencies
	uv sync

install-dev:  ## Install with development dependencies
	uv sync --group dev

test:  ## Run tests
	uv run pytest

test-unit:  ## Run unit tests only
	uv run pytest -m "unit" 

test-integration:  ## Run integration tests only
	uv run pytest -m "integration"

test-coverage:  ## Run tests with coverage report
	uv run pytest --cov=src/dexgraph --cov-report=html --cov-report=term

lint:  ## Run linting
	uv run ruff check src/
	uv run ruff check tests/

format:  ## Format code
	uv run black src/ tests/
	uv run ruff check --fix src/ tests/

type-check:  ## Run type checking
	uv run mypy src/dexgraph

quality:  ## Run all quality checks (lint, format, type-check)
	$(MAKE) format
	$(MAKE) lint
	$(MAKE) type-check

clean:  ## Clean build artifacts
	rm -rf build/
	rm -rf dist/
	rm -rf *.egg-info/
	rm -rf .pytest_cache/
	rm -rf .coverage
	rm -rf htmlcov/
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

build:  ## Build package
	uv build

build-frontend:  ## Build frontend only
	python scripts/build_frontend.py

dev-setup:  ## Setup development environment
	$(MAKE) install-dev
	$(MAKE) build-frontend
	uv run dexgraph init

dev-install:  ## Install in development mode
	python scripts/install_dev.py

cli-test:  ## Test CLI commands
	uv run dexgraph --help
	uv run dexgraph status
	uv run dexgraph project list

api-test:  ## Start API server for testing
	uv run dexgraph api --host 127.0.0.1 --port 9000

tui-test:  ## Start TUI for testing
	uv run dexgraph tui

# Docker targets (if needed)
docker-build:  ## Build Docker image
	docker build -t dexgraph:latest .

docker-run:  ## Run Docker container
	docker run -p 9000:9000 dexgraph:latest

# Documentation targets
docs-serve:  ## Serve documentation locally
	echo "Documentation server not yet implemented"

# Release targets
check-release:  ## Check if ready for release
	$(MAKE) quality
	$(MAKE) test
	$(MAKE) build
	@echo "✓ Release checks passed"

release-test:  ## Test release build
	$(MAKE) clean
	$(MAKE) build
	twine check dist/*

# Development shortcuts
quick-test:  ## Quick test run (unit tests only)
	uv run pytest tests/test_validation.py tests/test_exceptions.py -v

full-check:  ## Full check before commit
	$(MAKE) clean
	$(MAKE) quality
	$(MAKE) test
	@echo "✓ All checks passed - ready to commit"