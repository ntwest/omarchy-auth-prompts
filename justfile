set shell := ["sh", "-eu", "-c"]
set positional-arguments
set dotenv-filename := ".env.just"

export BUILD_SCRATCH_ROOT := env("BUILD_SCRATCH_ROOT", "/mnt/scratch")

default:
    @just --list --unsorted

setup:
    tools/with-build-scratch.sh uv sync --locked --python /usr/bin/python3

lint-py:
    uv run --locked ruff check --no-fix .

format-check-py:
    uv run --locked ruff format --check .

typecheck-py:
    tools/with-build-scratch.sh uv run --locked basedpyright

# agent-practice-builds: pytest
[doc("Run every test suite, forwarding options to pytest. All suites run even after a failure.")]
test *args:
    #!/bin/sh
    set -u
    status=0
    just test-py "$@" || status=1
    just test-js || status=1
    just test-shell || status=1
    exit "$status"

# agent-practice-builds: pytest
[doc("Run pytest. Pass options or paths.")]
test-py *args:
    tools/with-build-scratch.sh sh -ec 'base=$(mktemp -d "$TMPDIR/p.XXXXXX"); OMARCHY_AUTH_PROMPTS_TEST=1 uv run --locked --python /usr/bin/python3 pytest -q -n 4 --dist loadgroup --basetemp="$base" "$@"' sh "$@"

test-js:
    #!/bin/sh
    set -u
    status=0
    node tests/test-auth-presentation.js || status=1
    (cd polkit-dialog && node test-model.js) || status=1
    (cd ssh-askpass/plugin && node test-model.js) || status=1
    exit "$status"

test-shell:
    OMARCHY_AUTH_PROMPTS_TEST=1 tools/with-build-scratch.sh tests/test-pkexec-queued.sh

lint-sh:
    #!/bin/sh
    set -euf
    files=$(git ls-files -z -- ':!:*/AuthUi' | xargs -0 -r shfmt -f)
    [ -n "$files" ] || { echo 'no shell files' >&2; exit 1; }
    printf '%s\n' "$files" | xargs -d '\n' shellcheck

format-check-sh:
    #!/bin/sh
    set -euf
    files=$(git ls-files -z -- ':!:*/AuthUi' | xargs -0 -r shfmt -f)
    [ -n "$files" ] || { echo 'no shell files' >&2; exit 1; }
    printf '%s\n' "$files" | xargs -d '\n' shfmt -d

lint-qml:
    tools/with-build-scratch.sh scripts/lint-qml

lint-js:
    npx --yes eslint@9.39.1 --max-warnings 0 polkit-dialog/*.js ssh-askpass/plugin/*.js

format-check-config:
    just --unstable --fmt --check
    git ls-files -z -- '*.toml' | xargs -0 mise exec taplo@0.10.0 -- taplo fmt --check

lint-config: lint-toml-config lint-yaml-config lint-md-config

lint-toml-config:
    git ls-files -z -- '*.toml' | xargs -0 -r mise exec taplo@0.10.0 -- taplo lint

lint-yaml-config:
    git ls-files -z -- '*.yaml' '*.yml' | xargs -0 -r uvx --from yamllint==1.37.1 yamllint --strict

lint-md-config:
    git ls-files -z -- '*.md' | xargs -0 -r npx --yes markdownlint-cli2@0.20.0

format-check: format-check-py format-check-sh format-check-config
lint: lint-py lint-sh lint-qml lint-js lint-config
typecheck: typecheck-py
gate: format-check lint typecheck

docs-check:
    agent-practice-docs check --strict --summary --repo .

agent-practice-sprawl *args:
    agent-practice-sprawl check --no-update "$@"

agent-practice-sprawl-verify:
    agent-practice-sprawl check --no-update --strict

check: gate docs-check agent-practice-sprawl-verify test
ci: check

build *args:
    tools/with-build-scratch.sh /usr/bin/python3 -I install.py build "$@"

with-scratch +command:
    tools/with-build-scratch.sh "$@"

clean:
    @scripts/clean-build-scratch

install-worktree-hook:
    git config --local hook.copy-build-scratch-env.event post-checkout
    git config --local hook.copy-build-scratch-env.command 'common=$(git rev-parse --path-format=absolute --git-common-dir); script=${common%/.git}/scripts/copy-build-scratch-env; test ! -x "$script" || "$script" "$@"'
