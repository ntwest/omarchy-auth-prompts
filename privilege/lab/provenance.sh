#!/usr/bin/env bash
# Fixed source, build, and seed closure for the disposable policy proof.

policy_input_paths=(
    "privilege/lab/guest-run.sh"
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/policy-transition"
    "privilege/lab/policy_suite.cpp"
    "privilege/lab/pending_auth_agent.cpp"
    "privilege/native/CMakeLists.txt"
    "privilege/native/CMakePresets.json"
    "privilege/native/gate.sh"
    "privilege/native/authority_instance.cpp"
    "privilege/native/authority_instance.hpp"
    "privilege/native/policy_image.cpp"
    "privilege/native/policy_image.hpp"
    "privilege/native/types.hpp"
    ".privilege-build/native/privilege_policy_suite"
    ".privilege-build/native/privilege_pending_auth_agent"
)
policy_seed_paths=(
    "guest-run.sh"
    "policy-suite"
    "pending-auth-agent"
    "policy-transition"
)

policy_record_inputs() (
    set -euo pipefail
    cd -- "$1"
    for path in "${policy_input_paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${policy_input_paths[@]}" >"$2"
)

policy_verify_inputs() (
    set -euo pipefail
    cd -- "$1"
    for path in "${policy_input_paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    cmp --silent -- "$2" <(sha256sum -- "${policy_input_paths[@]}")
)

policy_record_seed() (
    set -euo pipefail
    cd -- "$1"
    for path in "${policy_seed_paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${policy_seed_paths[@]}" >"$2"
)

policy_verify_seed() (
    set -euo pipefail
    cd -- "$1"
    cmp --silent -- "$2" <(sha256sum -- "${policy_seed_paths[@]}")
)

# Each proof closes over only the native components it actually stages. This
# keeps a later unrelated implementation edit from changing an earlier proof.
scope_input_paths=(
    privilege/lab/guest-run.sh privilege/lab/run.sh privilege/lab/prepare.sh
    privilege/lab/provenance.sh privilege/lab/image.lock
    privilege/lab/arch-boxes.asc privilege/lab/scope_suite.cpp
    privilege/native/scope.hpp privilege/native/scope.cpp
    privilege/native/outcomes.hpp privilege/native/outcomes.cpp
    privilege/native/types.hpp privilege/native/CMakeLists.txt
    privilege/native/CMakePresets.json privilege/native/gate.sh
    tests/native/privilege/outcomes_test.cpp
    tests/privilege_lab.py tests/test_privilege_scope.py
    .privilege-build/native/privilege_scope_suite
    .privilege-build/native/privilege_outcomes_test
)
authority_input_paths=(
    "${scope_input_paths[@]}"
    privilege/lab/authority_suite.cpp privilege/lab/policy_suite.cpp
    privilege/lab/policy-transition
    privilege/native/launcher.hpp privilege/native/launcher.cpp
    privilege/native/polkit_agent.hpp privilege/native/polkit_agent.cpp
    privilege/native/authority_instance.hpp privilege/native/authority_instance.cpp
    privilege/native/policy_image.hpp privilege/native/policy_image.cpp
    tests/test_privilege_authority.py
    .privilege-build/native/privilege_authority_suite
    .privilege-build/native/privilege_policy_suite
)
scope_seed_paths=(guest-run.sh scope-suite outcomes-test)
authority_seed_paths=(guest-run.sh scope-suite outcomes-test authority-suite policy-suite policy-transition)

lab_record_inputs() (
    set -euo pipefail
    local suite=$1 repo=$2 output=$3 path
    [[ $suite == scope || $suite == authority ]]
    local -n paths="${suite}_input_paths"
    cd -- "$repo"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${paths[@]}" >"$output"
)

lab_verify_inputs() (
    set -euo pipefail
    local suite=$1 repo=$2 manifest=$3 path
    [[ $suite == scope || $suite == authority ]]
    local -n paths="${suite}_input_paths"
    cd -- "$repo"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    cmp --silent -- "$manifest" <(sha256sum -- "${paths[@]}")
)

lab_record_seed() (
    set -euo pipefail
    local suite=$1 directory=$2 output=$3 path
    [[ $suite == scope || $suite == authority ]]
    local -n paths="${suite}_seed_paths"
    cd -- "$directory"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${paths[@]}" >"$output"
)

lab_verify_seed() (
    set -euo pipefail
    local suite=$1 directory=$2 manifest=$3 path
    [[ $suite == scope || $suite == authority ]]
    local -n paths="${suite}_seed_paths"
    cd -- "$directory"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    cmp --silent -- "$manifest" <(sha256sum -- "${paths[@]}")
)

marker_count() {
    LC_ALL=C awk -v marker="OMARCHY_PRIVILEGE_LAB $2" '
        { sub(/\r$/, "", $0); if (substr($0, length($0) - length(marker) + 1) == marker) count++ }
        END { print count + 0 }
    ' "$1"
}
