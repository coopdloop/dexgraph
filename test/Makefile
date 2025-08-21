# DexGraph Splunk Test Environment Makefile

.PHONY: help start stop restart reset status logs test clean check-deps

# Default target
.DEFAULT_GOAL := help

# Colors for output
GREEN := \033[0;32m
YELLOW := \033[1;33m
RED := \033[0;31m
BLUE := \033[0;34m
NC := \033[0m # No Color

# Docker Compose command (supports both v1 and v2)
DOCKER_COMPOSE := $(shell command -v docker-compose 2> /dev/null || echo "docker compose")

help: ## Show this help message
	@echo "DexGraph Splunk Test Environment"
	@echo ""
	@echo "Usage: make <target>"
	@echo ""
	@echo "Targets:"
	@awk 'BEGIN {FS = ":.*?## "} /^[a-zA-Z_-]+:.*?## / {printf "  $(BLUE)%-12s$(NC) %s\n", $$1, $$2}' $(MAKEFILE_LIST)

check-deps: ## Check prerequisites
	@echo "$(BLUE)Checking prerequisites...$(NC)"
	@command -v docker >/dev/null 2>&1 || { echo "$(RED)Docker is not installed$(NC)"; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "$(RED)Docker is not running$(NC)"; exit 1; }
	@command -v docker-compose >/dev/null 2>&1 || command -v docker >/dev/null 2>&1 || { echo "$(RED)Docker Compose is not available$(NC)"; exit 1; }
	@echo "$(GREEN)✓ All prerequisites met$(NC)"

start: check-deps ## Start the Splunk test environment
	@echo "$(BLUE)Starting Splunk test environment...$(NC)"
	$(DOCKER_COMPOSE) up -d
	@echo "$(YELLOW)Waiting for Splunk to start (this may take 5-10 minutes)...$(NC)"
	@echo "$(YELLOW)You can monitor progress with: make logs$(NC)"
	@echo ""
	@echo "$(GREEN)Environment starting!$(NC)"
	@echo "Access Information:"
	@echo "  Splunk Web UI: http://localhost:8000"
	@echo "  Username: admin"
	@echo "  Password: dexgraph123"
	@echo "  Management Port: 8089"
	@echo ""
	@echo "Run 'make wait' to wait for full startup, or 'make status' to check progress"

wait: ## Wait for Splunk to be fully ready
	@echo "$(BLUE)Waiting for Splunk to be ready...$(NC)"
	@max_attempts=60; \
	attempt=0; \
	while [ $$attempt -lt $$max_attempts ]; do \
		if curl -s http://localhost:8000 >/dev/null 2>&1; then \
			echo "$(GREEN)✓ Splunk web interface is ready$(NC)"; \
			break; \
		fi; \
		attempt=$$((attempt + 1)); \
		printf "."; \
		sleep 10; \
	done; \
	if [ $$attempt -eq $$max_attempts ]; then \
		echo "$(RED)✗ Splunk failed to start within expected time$(NC)"; \
		exit 1; \
	fi
	@echo ""
	@echo "$(BLUE)Waiting for data generation to complete...$(NC)"
	@sleep 30
	@if $(DOCKER_COMPOSE) ps data-generator | grep -q "Exit 0"; then \
		echo "$(GREEN)✓ Test data generation completed$(NC)"; \
	else \
		echo "$(YELLOW)⚠ Data generation may still be running$(NC)"; \
	fi
	@echo "$(GREEN)✓ Environment is fully ready!$(NC)"

stop: ## Stop the Splunk test environment
	@echo "$(BLUE)Stopping Splunk test environment...$(NC)"
	$(DOCKER_COMPOSE) down
	@echo "$(GREEN)✓ Environment stopped$(NC)"

restart: stop start ## Restart the environment

reset: ## Reset environment (removes all data)
	@echo "$(BLUE)Resetting Splunk test environment (removing all data)...$(NC)"
	$(DOCKER_COMPOSE) down -v
	@echo "$(GREEN)✓ Environment reset$(NC)"

status: ## Show environment status
	@echo "$(BLUE)Environment Status:$(NC)"
	@echo ""
	@echo "Docker Containers:"
	@$(DOCKER_COMPOSE) ps
	@echo ""
	@if curl -s http://localhost:8000 >/dev/null 2>&1; then \
		echo "$(GREEN)✓ Splunk Web UI is accessible at http://localhost:8000$(NC)"; \
	else \
		echo "$(YELLOW)⚠ Splunk Web UI is not accessible$(NC)"; \
	fi
	@if nc -z localhost 8089 2>/dev/null; then \
		echo "$(GREEN)✓ Splunk management port is accessible$(NC)"; \
	else \
		echo "$(YELLOW)⚠ Splunk management port is not accessible$(NC)"; \
	fi
	@if [ -d "splunk/data" ] && [ "$$(ls -A splunk/data 2>/dev/null)" ]; then \
		echo "$(GREEN)✓ Test data files are present$(NC)"; \
		echo "  Data files:"; \
		ls -la splunk/data/ | grep "\.json$$" | awk '{print "    " $$9 " (" $$5 " bytes)"}'; \
	else \
		echo "$(YELLOW)⚠ Test data files are missing$(NC)"; \
	fi

logs: ## Show container logs (optional: make logs SERVICE=splunk)
	@if [ "$(SERVICE)" ]; then \
		echo "$(BLUE)Showing logs for $(SERVICE)...$(NC)"; \
		$(DOCKER_COMPOSE) logs --tail=50 -f $(SERVICE); \
	else \
		echo "$(BLUE)Showing logs for all services...$(NC)"; \
		$(DOCKER_COMPOSE) logs --tail=50 -f; \
	fi

test: ## Run the DexGraph discovery test suite
	@echo "$(BLUE)Running DexGraph Splunk discovery tests...$(NC)"
	@if ! curl -s http://localhost:8000 >/dev/null 2>&1; then \
		echo "$(RED)✗ Splunk is not running. Start environment first with: make start$(NC)"; \
		exit 1; \
	fi
	@if python test_splunk_discovery.py; then \
		echo "$(GREEN)✓ All tests passed!$(NC)"; \
		echo ""; \
		echo "Next steps:"; \
		echo "1. cd .. && uv run dexgraph project create --name 'Test Project'"; \
		echo "2. uv run dexgraph discover splunk --project 1"; \
		echo "3. uv run dexgraph discover status --project 1"; \
	else \
		echo "$(RED)✗ Some tests failed$(NC)"; \
		exit 1; \
	fi

clean: reset ## Clean up everything (alias for reset)

# Development targets
dev-start: start wait ## Start environment and wait for full readiness
	@echo "$(GREEN)✓ Development environment ready!$(NC)"

dev-restart: stop dev-start ## Quick restart for development

# Quick access targets
ui: ## Open Splunk Web UI in browser
	@echo "$(BLUE)Opening Splunk Web UI...$(NC)"
	@open http://localhost:8000 2>/dev/null || xdg-open http://localhost:8000 2>/dev/null || echo "Please open http://localhost:8000 in your browser"

cli-test: ## Quick CLI test of discovery
	@echo "$(BLUE)Running quick CLI test...$(NC)"
	@if ! curl -s http://localhost:8000 >/dev/null 2>&1; then \
		echo "$(RED)✗ Splunk is not running. Run 'make start' first$(NC)"; \
		exit 1; \
	fi
	@cd .. && uv run dexgraph project create --name "Test Project" --description "Makefile test project" || echo "Project may already exist"
	@cd .. && uv run dexgraph discover splunk --project 1 --max-sourcetypes 10 --sample-events 2

# Maintenance targets
update: ## Pull latest Splunk image
	@echo "$(BLUE)Pulling latest Splunk image...$(NC)"
	docker pull splunk/splunk:latest
	@echo "$(GREEN)✓ Image updated$(NC)"

backup-data: ## Backup generated test data
	@echo "$(BLUE)Backing up test data...$(NC)"
	@if [ -d "splunk/data" ]; then \
		tar -czf "test-data-backup-$$(date +%Y%m%d-%H%M%S).tar.gz" -C splunk data; \
		echo "$(GREEN)✓ Data backed up$(NC)"; \
	else \
		echo "$(YELLOW)⚠ No data to backup$(NC)"; \
	fi

# Aliases for convenience
up: start
down: stop
ps: status
restart-hard: reset start