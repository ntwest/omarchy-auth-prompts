.DEFAULT_GOAL := help

.PHONY: help gate test test-py test-js test-shell test-serial build install uninstall

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN{FS=":.*?## "}{printf "  %-12s %s\n",$$1,$$2}'

gate: ## Lint + typecheck (strict)
	uv sync --python /usr/bin/python3 --quiet
	uvx ruff check
	uvx basedpyright

test: export OMARCHY_AUTH_PROMPTS_TEST := 1
test: test-py test-js test-shell ## All tests in test mode (`make -j test`: all three at once)

test-py: export OMARCHY_AUTH_PROMPTS_TEST := 1
PYTEST_WORKERS ?= 4

define run_pytest
	@tmp=$${AUTH_PROMPTS_TEST_SCRATCH:-}; \
	if [ -z "$$tmp" ]; then \
		tmp=$$(mktemp -d /tmp/x.XXXXXX) || exit; \
		trap 'rm -rf -- "$$tmp"' EXIT; \
		touch "$$tmp/.nobackup" || exit; \
	fi; \
	base=$$(mktemp -d -- "$$tmp/XXXXXX") || exit; \
	TMPDIR="$$tmp" uv run --python /usr/bin/python3 pytest -q $(1) --basetemp="$$base"
endef

test-py: ## pytest with four workers by default (timing tests share one worker)
	$(call run_pytest,-n $(PYTEST_WORKERS) --dist loadgroup)

test-js: ## The dialogs' JS model tests
	node tests/test-auth-presentation.js
	cd polkit-dialog && node test-model.js
	cd ssh-askpass/plugin && node test-model.js

test-shell: export OMARCHY_AUTH_PROMPTS_TEST := 1
test-shell: ## pkexec-queued against a fake pkexec
	tests/test-pkexec-queued.sh

test-serial: export OMARCHY_AUTH_PROMPTS_TEST := 1
test-serial: test-js test-shell ## Like test, but pytest in one process (for debugging)
	$(call run_pytest)

install: ## Install the committed tree as a release (ARGS="--session-env" etc.)
	/usr/bin/python3 -I install.py install $(ARGS)

build: ## Stage a committed inactive release (ARGS="--auth-card /mnt/work/projects/auth-cards/plugin/AuthCard.qml")
	/usr/bin/python3 -I install.py build $(ARGS)

uninstall: ## Remove the installed release and restore what it replaced
	/usr/bin/python3 -I install.py uninstall
