.DEFAULT_GOAL := help

.PHONY: help gate test test-py test-js test-shell test-serial build install uninstall gate-privilege test-privilege-native build-privilege-root-relay build-privilege-candidate

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN{FS=":.*?## "}{printf "  %-12s %s\n",$$1,$$2}'

gate: ## Lint + typecheck (strict)
	uv sync --python /usr/bin/python3 --quiet
	uvx ruff check
	uvx basedpyright

test: export OMARCHY_AUTH_PROMPTS_TEST := 1
test: test-py test-js test-shell test-ui ## All tests in test mode (`make -j test`: all three at once)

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
	cd ssh-askpass/plugin && node test-privilege-model.js
	cd ssh-askpass/privilege-plugin && node test-transport-model.js
	cd ssh-askpass/privilege-plugin && node test-verifier-gate.js

test-shell: export OMARCHY_AUTH_PROMPTS_TEST := 1
test-shell: ## pkexec-queued against a fake pkexec
	tests/test-pkexec-queued.sh

test-serial: export OMARCHY_AUTH_PROMPTS_TEST := 1
test-serial: test-js test-shell ## Like test, but pytest in one process (for debugging)
	$(call run_pytest)

install: ## Install the committed tree as a release (ARGS="--session-env" etc.)
	/usr/bin/python3 -I install.py install $(ARGS)

build: ## Stage a committed inactive release (ARGS="--seat-agent-bundle /absolute/bundle")
	/usr/bin/python3 -I install.py build $(ARGS)

uninstall: ## Remove the installed release and restore what it replaced
	/usr/bin/python3 -I install.py uninstall

.PHONY: test-seat-agent
test-seat-agent: ## Opt-in private agent proof; requires authenticated upstream source under .seat-agent-build/upstream/
	ssh/seat-agent/build.sh --mode proof --source "$(CURDIR)/.seat-agent-build/upstream/openssh-10.6p1" --output "$(CURDIR)/.seat-agent-build/agent"
	OMARCHY_SEAT_AGENT_LAB=1 OMARCHY_AUTH_PROMPTS_TEST=1 uv run pytest -q tests/test_seat_agent_*.py tests/test_seat_transfer.py

gate-privilege: ## Format, build, lint and test the unprivileged native privilege foundation
	privilege/native/gate.sh all

PRIVILEGE_ROOT_CANDIDATE ?= $(CURDIR)/.privilege-build/root-candidate

build-privilege-root-relay: ## Stage the isolated relay in an inactive root candidate
	install --directory --mode 0700 "$(PRIVILEGE_ROOT_CANDIDATE)/root"
	/usr/bin/python3 -I privilege/packaging/build-scoped-relay.py "$(PRIVILEGE_ROOT_CANDIDATE)/root/privilege-scoped-relay"
	/usr/bin/python3 -I privilege/packaging/build-scoped-relay-launch.py "$(PRIVILEGE_ROOT_CANDIDATE)/root/privilege-scoped-relay-launch"
	/usr/bin/python3 -I privilege/packaging/build-broker-relay.py "$(PRIVILEGE_ROOT_CANDIDATE)/root/privilege-broker-relay"
	/usr/bin/python3 -I privilege/packaging/build-popup-verifier.py "$(PRIVILEGE_ROOT_CANDIDATE)/root/privilege-popup-verify"
	/usr/bin/python3 -I privilege/packaging/build-popup-reply.py "$(PRIVILEGE_ROOT_CANDIDATE)/root/privilege-popup-reply"

PRIVILEGE_PRODUCTION_CANDIDATE ?= $(CURDIR)/.privilege-build/production-candidate

build-privilege-candidate: ## Build a factual inactive production payload inventory
	install --directory --mode 0700 "$(dir $(PRIVILEGE_PRODUCTION_CANDIDATE))"
	/usr/bin/python3 -I privilege/packaging/build-production-candidate.py "$(PRIVILEGE_PRODUCTION_CANDIDATE)"

test-privilege-native: ## Opt-in isolated QEMU bootstrap proof (OMARCHY_PRIVILEGE_LAB=1)
	@test "$(OMARCHY_PRIVILEGE_LAB)" = 1 || { echo "set OMARCHY_PRIVILEGE_LAB=1 to boot the disposable privilege lab" >&2; exit 2; }
	OMARCHY_PRIVILEGE_LAB=1 privilege/lab/run.sh "$(or $(SUITE),bootstrap)"

.PHONY: test-ui
QML_TEST_RUNNER ?= /usr/lib/qt6/bin/qmltestrunner
test-ui: ## Shared authentication card keyboard, masking and lifecycle tests
	QT_FORCE_STDERR_LOGGING=1 QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software $(QML_TEST_RUNNER) -input tests/fixtures/auth-card -import tests/fixtures/privilege-card-preview
