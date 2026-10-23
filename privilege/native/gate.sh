#!/usr/bin/env bash

set -euo pipefail
umask 077

readonly source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_dir="$(cd -- "${source_dir}/../.." && pwd)"
readonly build_dir="${repository_dir}/.privilege-build/native"
readonly tidy_config="/home/ntw/.codex/plugins/cache/agent-plugins-local/writing-cpp/0.1.0+local.65f4a9fdaf870b4d/skills/writing-cpp/strict-tidy.yaml"
readonly types_test="${repository_dir}/tests/native/privilege/types_test.cpp"
readonly policy_test="${repository_dir}/tests/native/privilege/policy_image_test.cpp"
readonly policy_suite="${repository_dir}/privilege/lab/policy_suite.cpp"
readonly pending_auth_agent="${repository_dir}/privilege/lab/pending_auth_agent.cpp"
readonly policy_image="${source_dir}/policy_image.cpp"
readonly authority_instance="${source_dir}/authority_instance.cpp"
readonly protocol_test="${repository_dir}/tests/native/privilege/protocol_test.cpp"
readonly protocol="${source_dir}/protocol.cpp"

mkdir -p "${build_dir}"
chmod 700 "${build_dir}"
touch "${build_dir}/.nobackup"

run_format() {
    clang-format --dry-run -Werror --style="file:${source_dir}/.clang-format" \
        "${source_dir}/types.hpp" "${source_dir}/policy_image.hpp" \
        "${source_dir}/authority_instance.hpp" "${policy_image}" "${authority_instance}" \
        "${policy_suite}" "${pending_auth_agent}" \
        "${source_dir}/protocol.hpp" "${protocol}" "${types_test}" "${policy_test}" \
        "${protocol_test}"
}

run_lint() {
    cd "${source_dir}"
    cmake --preset gate
    cmake --build --preset gate
    run-clang-tidy -p "${build_dir}" -quiet -config-file "${tidy_config}" \
        -warnings-as-errors='*' "${policy_image}" "${authority_instance}" "${types_test}" \
        "${policy_test}" "${policy_suite}" "${pending_auth_agent}" "${protocol}" "${protocol_test}"
}

run_tests() {
    cd "${source_dir}"
    ctest --preset gate --no-tests=error
}

case "${1:-all}" in
    all)
        run_format
        run_lint
        run_tests
        ;;
    format)
        run_format
        ;;
    lint)
        run_lint
        ;;
    test)
        run_tests
        ;;
    *)
        printf 'usage: %s [all|format|lint|test]\n' "${0}" >&2
        exit 64
        ;;
esac
