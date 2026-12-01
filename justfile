set dotenv-filename := ".env.just"

export BUILD_SCRATCH_ROOT := env("BUILD_SCRATCH_ROOT", env("TMPDIR", "/tmp"))

agent-practice-sprawl *ARGS:
    agent-practice-sprawl check {{ARGS}}

# Use BUILD_SCRATCH_ROOT, falling back to TMPDIR or /tmp.
[positional-arguments]
test *args:
    tools/with-build-scratch.sh make test "$@"

[positional-arguments]
build *args:
    tools/with-build-scratch.sh make build "$@"

[positional-arguments]
with-scratch +command:
    tools/with-build-scratch.sh "$@"

# Remove this project's unlocked, marked scratch runs.
clean:
    @scripts/clean-build-scratch

gate:
    tools/with-build-scratch.sh make gate

docs-check:
    agent-practice-docs check --strict --summary --repo .

check: gate test docs-check (agent-practice-sprawl "--no-update")

ci: check
