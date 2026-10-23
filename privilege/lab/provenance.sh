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
