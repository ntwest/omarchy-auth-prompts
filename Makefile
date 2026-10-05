.DEFAULT_GOAL := help

.PHONY: help gate test

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN{FS=":.*?## "}{printf "  %-10s %s\n",$$1,$$2}'

gate: ## Lint + typecheck (strict)
	uv sync --quiet
	uvx ruff check
	uvx basedpyright

test: ## Run all tests (pytest, the dialog model, pkexec-queued)
	uv run pytest -q
	cd polkit-dialog && node test-model.js
	tests/test-pkexec-queued.sh
