#!/usr/bin/env bash
# Fixed source, build, and seed closure for the disposable policy proof.

policy_input_paths=(
    "privilege/lab/guest-run.sh"
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/reviewed-artifacts.lock.json"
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
    "tests/privilege_lab.py"
    ".privilege-build/native/privilege_policy_suite"
    ".privilege-build/native/privilege_pending_auth_agent"
)
policy_seed_paths=(
    "guest-run.sh"
    "policy-suite"
    "pending-auth-agent"
    "policy-transition"
)

# This acceptance run stages a frozen inactive candidate into the disposable
# guest.  Its candidate inventory, rather than a live installation, is the
# object under test.
install_prepare_input_paths=(
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/install-prepare-guest.sh"
    "privilege/lab/reviewed-artifacts.lock.json"
    "privilege/packaging/build-production-candidate.py"
    "privilege/packaging/build-scoped-relay.py"
    "privilege/packaging/build-scoped-relay-launch.py"
    "privilege/packaging/build-broker-relay.py"
    "privilege/packaging/build-popup-verifier.py"
    "privilege/packaging/build-popup-reply.py"
    "privilege/packaging/install-root.py"
    "privilege/packaging/prepare-identity.py"
    "privilege/packaging/prepare-policy.py"
    "lib/privilege_candidate_builder.py"
    "lib/privilege_install.py"
    "tests/privilege_lab.py"
    "tests/test_privilege_lab.py"
)
install_prepare_stage_pairs=(
    "privilege/lab/install-prepare-guest.sh|install-prepare-guest.sh"
)

install_image_input_paths=(
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/install-image-guest.sh"
    "privilege/lab/install-image-fixture.py"
    "privilege/lab/reviewed-artifacts.lock.json"
    "privilege/packaging/build-production-candidate.py"
    "privilege/packaging/install-root.py"
    "privilege/packaging/prepare-policy.py"
    "privilege/packaging/build-policy-image.py"
    "lib/privilege_candidate_builder.py"
    "lib/privilege_install.py"
    "privilege/native/CMakeLists.txt"
    "privilege/native/policy_image.cpp"
    "privilege/native/policy_image.hpp"
    "privilege/native/types.hpp"
    "tests/privilege_lab.py"
    "tests/test_privilege_lab.py"
)
install_image_stage_pairs=(
    "privilege/lab/install-image-guest.sh|install-image-guest.sh"
    "privilege/lab/install-image-fixture.py|install-image-fixture.py"
)

install_enroll_input_paths=(
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py"
    "privilege/lab/install-image-fixture.py"
    "privilege/lab/reviewed-artifacts.lock.json"
    "privilege/packaging/build-production-candidate.py"
    "privilege/packaging/install-root.py"
    "privilege/packaging/prepare-policy.py"
    "privilege/packaging/build-policy-image.py"
    "lib/privilege_candidate_builder.py"
    "lib/privilege_enrollment_builder.py"
    "lib/privilege_install.py"
    "privilege/native/CMakeLists.txt"
    "privilege/native/policy_check_main.cpp"
    "privilege/native/policy_check_entry.cpp"
    "privilege/native/policy_check.hpp"
    "tests/privilege_lab.py"
    "tests/test_privilege_lab.py"
)
install_enroll_stage_pairs=(
    "privilege/lab/install-enroll-guest.sh|install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py|install-enroll-fixture.py"
    "privilege/lab/install-image-fixture.py|install-image-fixture.py"
)

install_activate_input_paths=(
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/install-activate-guest.sh"
    "privilege/lab/install-activate-diagnostic-guest.sh"
    "privilege/lab/install-activate-fixture.py"
    "privilege/lab/install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py"
    "privilege/lab/install-image-fixture.py"
    "privilege/lab/reviewed-artifacts.lock.json"
    "privilege/packaging/build-production-candidate.py"
    "privilege/packaging/install-root.py"
    "privilege/packaging/lifecycle.py"
    "privilege/packaging/broker-control.py"
    "privilege/packaging/omarchy-privilege-broker.service"
    "privilege/packaging/omarchy-privilege-seat.service"
    "privilege/packaging/policy-transition"
    "privilege/packaging/build-policy-image.py"
    "privilege/packaging/prepare-policy.py"
    "lib/privilege_candidate_builder.py"
    "lib/privilege_install.py"
    "lib/privilege_enrollment_builder.py"
    "tests/privilege_lab.py"
    "tests/test_privilege_lab.py"
)
install_activate_stage_pairs=(
    "privilege/lab/install-activate-guest.sh|install-activate-guest.sh"
    "privilege/lab/install-activate-diagnostic-guest.sh|install-activate-diagnostic-guest.sh"
    "privilege/lab/install-activate-fixture.py|install-activate-fixture.py"
    "privilege/lab/install-enroll-guest.sh|install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py|install-enroll-fixture.py"
    "privilege/lab/install-enroll-fixture.py|install_enroll_fixture.py"
    "privilege/lab/install-image-fixture.py|install-image-fixture.py"
)

activation_handoff_input_paths=(
    "${install_activate_input_paths[@]}"
    "privilege/lab/guest-run.sh"
    "privilege/lab/activation-handoff-guest.sh"
    "privilege/lab/activation-handoff-observe.py"
    "privilege/lab/activation-handoff-log.py"
    "tests/test_activation_handoff_lab.py"
    "tests/test_activation_handoff_log.py"
    "privilege/native/CMakeLists.txt"
    "privilege/native/gate.sh"
)
# Capture every native compilation unit and header, including newly registered files.
for activation_handoff_source in "${BASH_SOURCE[0]%/*}"/../native/*.cpp "${BASH_SOURCE[0]%/*}"/../native/*.hpp; do
    activation_handoff_input_paths+=("privilege/native/${activation_handoff_source##*/}")
done
for activation_handoff_test_source in "${BASH_SOURCE[0]%/*}"/../../tests/native/privilege/*.cpp; do
    activation_handoff_input_paths+=("tests/native/privilege/${activation_handoff_test_source##*/}")
done
activation_handoff_stage_pairs=(
    "${install_activate_stage_pairs[@]}"
    "privilege/lab/activation-handoff-guest.sh|activation-handoff-guest.sh"
    "privilege/lab/activation-handoff-observe.py|activation-handoff-observe.py"
    "privilege/lab/activation-handoff-log.py|activation-handoff-log.py"
    "privilege/packaging/lifecycle.py|privilege/packaging/lifecycle.py"
)
activation_handoff_launcher_input_paths=(
	"${activation_handoff_input_paths[@]}"
	"privilege/lab/authority_suite.cpp"
	"tests/test_launcher_settlement_lab.py"
	"tests/test_launcher_signable_keys.py"
	".privilege-build/native/privilege_authority_suite"
	"privilege/lab/authority-one-sign"
	".privilege-build/crypto/review24-proof/privilege-sign"
	".privilege-build/crypto/review24-proof/source/ssh-sk-helper"
	".privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so"
)
activation_handoff_launcher_stage_pairs=(
	"${activation_handoff_stage_pairs[@]}"
	".privilege-build/native/privilege_authority_suite|authority-suite"
	"privilege/lab/authority-one-sign|authority-one-sign"
	".privilege-build/crypto/review24-proof/privilege-sign|proof-signer"
	".privilege-build/crypto/review24-proof/source/ssh-sk-helper|ssh-sk-helper"
	".privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so|sk-dummy.so"
)
activation_handoff_record_seed() (
    set -euo pipefail
    cd -- "$1"
    local path
    for path in activation-handoff-guest.sh activation-handoff-observe.py activation-handoff-log.py privilege/packaging/lifecycle.py meta-data user-data; do
        test -f "$path" && test ! -L "$path"
    done
    # Retain the complete candidate inventory and every reused enrollment driver.
    install_activate_record_seed "$1" "$2"
    sha256sum -- activation-handoff-guest.sh activation-handoff-observe.py activation-handoff-log.py privilege/packaging/lifecycle.py meta-data user-data >>"$2"
)
activation_handoff_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.activation-handoff-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    activation_handoff_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)
activation_handoff_launcher_record_seed() (
	set -euo pipefail
	cd -- "$1"
	activation_handoff_record_seed "$1" "$2"
	local path
	for path in authority-suite authority-one-sign proof-signer ssh-sk-helper sk-dummy.so; do
		test -f "$path" && test ! -L "$path"
	done
	sha256sum -- authority-suite authority-one-sign proof-signer ssh-sk-helper sk-dummy.so >>"$2"
)
activation_handoff_launcher_verify_seed() (
	set -euo pipefail
	local directory=$1 manifest=$2 actual
	actual=$(mktemp "$directory/.activation-handoff-launcher-seed.XXXXXXXX")
	trap 'rm -f -- "$actual"' EXIT
	activation_handoff_launcher_record_seed "$directory" "$actual"
	cmp --silent -- "$manifest" "$actual"
)

install_disable_input_paths=(
    "privilege/lab/run.sh"
    "privilege/lab/prepare.sh"
    "privilege/lab/provenance.sh"
    "privilege/lab/install-disable-guest.sh"
    "privilege/lab/install-activate-guest.sh"
    "privilege/lab/install-activate-fixture.py"
    "privilege/lab/install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py"
    "privilege/lab/install-image-fixture.py"
    "privilege/lab/reviewed-artifacts.lock.json"
    "privilege/packaging/build-production-candidate.py"
    "privilege/packaging/install-root.py"
    "privilege/packaging/lifecycle.py"
    "privilege/packaging/broker-control.py"
    "privilege/packaging/omarchy-privilege-broker.service"
    "privilege/packaging/omarchy-privilege-seat.service"
    "privilege/packaging/omarchy-privilege-boot-disable.service"
    "privilege/packaging/policy-transition"
    "privilege/packaging/build-policy-image.py"
    "privilege/packaging/prepare-policy.py"
    "lib/privilege_candidate_builder.py"
    "lib/privilege_install.py"
    "lib/privilege_enrollment_builder.py"
    "tests/privilege_lab.py"
    "tests/test_privilege_lab.py"
)

install_disable_wrapper_input_paths() {
    local repo=$1 path
    printf '%s\n' bin/pkexec-queued bin/auth-turn
    for path in "$repo"/lib/*.py; do
        test -f "$path" && test ! -L "$path"
        printf '%s\n' "${path#"$repo"/}"
    done
}
install_disable_stage_pairs=(
    "privilege/lab/install-disable-guest.sh|install-disable-guest.sh"
    "privilege/lab/install-activate-guest.sh|install-activate-guest.sh"
    "privilege/lab/install-activate-fixture.py|install-activate-fixture.py"
    "privilege/lab/install-enroll-guest.sh|install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py|install-enroll-fixture.py"
    "privilege/lab/install-enroll-fixture.py|install_enroll_fixture.py"
    "privilege/lab/install-image-fixture.py|install-image-fixture.py"
)
install_activate_diagnostic_input_paths=(
    "privilege/lab/run.sh" "privilege/lab/prepare.sh" "privilege/lab/provenance.sh"
    "privilege/lab/install-activate-diagnostic-guest.sh" "privilege/lab/install-activate-guest.sh"
    "privilege/lab/install-activate-fixture.py" "privilege/lab/install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py" "privilege/lab/install-image-fixture.py"
    "privilege/packaging/build-production-candidate.py" "privilege/packaging/install-root.py"
    "privilege/packaging/lifecycle.py" "privilege/packaging/policy-transition"
    "privilege/packaging/build-policy-image.py" "privilege/packaging/prepare-policy.py"
    "lib/privilege_candidate_builder.py" "lib/privilege_install.py" "lib/privilege_enrollment_builder.py"
)
install_activate_diagnostic_stage_pairs=(
    "privilege/lab/install-activate-diagnostic-guest.sh|install-activate-diagnostic-guest.sh"
    "privilege/lab/install-activate-guest.sh|install-activate-guest.sh"
    "privilege/lab/install-activate-fixture.py|install-activate-fixture.py"
    "privilege/lab/install-enroll-guest.sh|install-enroll-guest.sh"
    "privilege/lab/install-enroll-fixture.py|install-enroll-fixture.py"
    "privilege/lab/install-enroll-fixture.py|install_enroll_fixture.py"
    "privilege/lab/install-image-fixture.py|install-image-fixture.py"
)

install_image_record_seed() (
    set -euo pipefail
    cd -- "$1"
    test -f install-image-guest.sh && test ! -L install-image-guest.sh
    test -f install-image-fixture.py && test ! -L install-image-fixture.py
    test -f candidate-manifest.sha256 && test ! -L candidate-manifest.sha256
    test -d candidate && test ! -L candidate
    find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
        | { sha256sum -- install-image-guest.sh install-image-fixture.py candidate-manifest.sha256; cat; } >"$2"
)

install_image_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-image-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_image_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

install_enroll_record_seed() (
    set -euo pipefail
    cd -- "$1"
    test -f install-enroll-guest.sh && test ! -L install-enroll-guest.sh
    test -f install-enroll-fixture.py && test ! -L install-enroll-fixture.py
    test -f install-image-fixture.py && test ! -L install-image-fixture.py
    test -f candidate-manifest.sha256 && test ! -L candidate-manifest.sha256
    test -d candidate && test ! -L candidate
    find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
        | { sha256sum -- install-enroll-guest.sh install-enroll-fixture.py install-image-fixture.py candidate-manifest.sha256; cat; } >"$2"
)

install_enroll_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-enroll-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_enroll_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

install_activate_record_seed() (
    set -euo pipefail
    cd -- "$1"
    for path in install-activate-guest.sh install-activate-diagnostic-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; do
        test -f "$path" && test ! -L "$path"
    done
    test -d candidate && test ! -L candidate
    find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
        | { sha256sum -- install-activate-guest.sh install-activate-diagnostic-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; cat; } >"$2"
)

install_activate_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-activate-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_activate_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

install_disable_record_seed() (
    set -euo pipefail
    cd -- "$1"
    for path in install-disable-guest.sh install-disable-wrapper.sha256 install-activate-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; do
        test -f "$path" && test ! -L "$path"
    done
    test -d candidate && test ! -L candidate
    test -d wrapper && test ! -L wrapper
    sha256sum --check --status install-disable-wrapper.sha256
    { find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; find wrapper -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; } \
        | { sha256sum -- install-disable-guest.sh install-disable-wrapper.sha256 install-activate-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; cat; } >"$2"
)

install_disable_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-disable-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_disable_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

install_activate_diagnostic_record_seed() (
    set -euo pipefail
    cd -- "$1"
    for path in install-activate-diagnostic-guest.sh install-activate-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; do test -f "$path" && test ! -L "$path"; done
    test -d candidate && test ! -L candidate
    find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | { sha256sum -- install-activate-diagnostic-guest.sh install-activate-guest.sh install-activate-fixture.py install-enroll-guest.sh install-enroll-fixture.py install_enroll_fixture.py install-image-fixture.py candidate-manifest.sha256; cat; } >"$2"
)

install_activate_diagnostic_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-activate-diagnostic-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_activate_diagnostic_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

install_prepare_record_seed() (
    set -euo pipefail
    cd -- "$1"
    test -f install-prepare-guest.sh && test ! -L install-prepare-guest.sh
    test -f candidate-manifest.sha256 && test ! -L candidate-manifest.sha256
    test -d candidate && test ! -L candidate
    find candidate -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum \
        | { sha256sum -- install-prepare-guest.sh candidate-manifest.sha256; cat; } >"$2"
)

install_prepare_verify_seed() (
    set -euo pipefail
    local directory=$1 manifest=$2 actual
    actual=$(mktemp "$directory/.install-prepare-seed.XXXXXXXX")
    trap 'rm -f -- "$actual"' EXIT
    install_prepare_record_seed "$directory" "$actual"
    cmp --silent -- "$manifest" "$actual"
)

crypto_input_paths=()
crypto_seed_paths=()
crypto_stage_pairs=()

lab_init_crypto_paths() {
    local repo path relative staged source_root
    repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P) || return 1
    source_root="$repo/.seat-agent-build/upstream/openssh-10.6p1"
    test -d "$source_root" && test ! -L "$source_root" || return 1
    test -z "$(find "$source_root" "$repo/privilege/crypto" "$repo/tests/fixtures" -type l -print -quit)" || return 1
    local source_digest
    source_digest=$(cd "$source_root" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum) || return 1
    test "${source_digest%% *}" = 47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e || return 1
    crypto_input_paths=(
        privilege/lab/guest-run.sh privilege/lab/run.sh privilege/lab/prepare.sh
        privilege/lab/provenance.sh privilege/lab/reviewed-artifacts.lock.json
        privilege/lab/image.lock privilege/lab/arch-boxes.asc
        privilege/protocol-v1.json privilege/protocol-v2.json lib/privilege_protocol.py
        tests/test_privilege_protocol.py tests/test_privilege_crypto.py
        tests/privilege_lab.py tests/test_privilege_lab.py tests/test_privilege_composite.py
    )
    crypto_seed_paths=(
        guest-run.sh
        repository/privilege/protocol-v1.json
        repository/privilege/protocol-v2.json
        repository/lib/privilege_protocol.py
        repository/tests/test_privilege_protocol.py
        repository/tests/test_privilege_crypto.py
    )
    crypto_stage_pairs=(
        privilege/lab/guest-run.sh\|guest-run.sh
        privilege/protocol-v1.json\|repository/privilege/protocol-v1.json
        privilege/protocol-v2.json\|repository/privilege/protocol-v2.json
        lib/privilege_protocol.py\|repository/lib/privilege_protocol.py
        tests/test_privilege_protocol.py\|repository/tests/test_privilege_protocol.py
        tests/test_privilege_crypto.py\|repository/tests/test_privilege_crypto.py
    )
    local -a files=()
    mapfile -d '' -t files < <(
        find "$repo/privilege/crypto" "$repo/tests/fixtures" "$source_root" -type f -print0 | LC_ALL=C sort -z
    )
    for path in "${files[@]}"; do
        relative=${path#"$repo"/}
        case $relative in
            privilege/crypto/*) staged="repository/$relative" ;;
            tests/fixtures/*) staged="repository/$relative" ;;
            .seat-agent-build/upstream/openssh-10.6p1/*)
                staged="${relative#.seat-agent-build/upstream/}" ;;
            *) return 1 ;;
        esac
        crypto_input_paths+=("$relative")
        crypto_seed_paths+=("$staged")
        crypto_stage_pairs+=("$relative|$staged")
    done
    test "${#crypto_seed_paths[@]}" -gt 800
}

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
    privilege/lab/provenance.sh privilege/lab/reviewed-artifacts.lock.json privilege/lab/image.lock
    privilege/lab/arch-boxes.asc privilege/lab/scope_suite.cpp
    privilege/native/scope.hpp privilege/native/scope.cpp
    privilege/native/outcomes.hpp privilege/native/outcomes.cpp
    privilege/native/requester_submissions.hpp privilege/native/requester_submissions.cpp
    privilege/native/requester_status_proof.hpp privilege/native/requester_status_proof.cpp
    privilege/native/types.hpp privilege/native/CMakeLists.txt
    privilege/native/CMakePresets.json privilege/native/gate.sh
    tests/native/privilege/outcomes_test.cpp
    tests/native/privilege/requester_submissions_test.cpp
    tests/native/privilege/requester_status_proof_test.cpp
    tests/native/privilege/scope_outcome_marker_test.cpp
    tests/privilege_lab.py tests/test_privilege_scope.py
    .privilege-build/native/privilege_scope_suite
    .privilege-build/native/privilege_outcomes_test
    .privilege-build/native/privilege_requester_submissions_test
    .privilege-build/native/privilege_requester_status_proof_test
)
scope_attacks_input_paths=()
for scope_attack_path in "${scope_input_paths[@]}"; do
    case $scope_attack_path in
        tests/native/privilege/outcomes_test.cpp|.privilege-build/native/privilege_outcomes_test|tests/native/privilege/requester_submissions_test.cpp|.privilege-build/native/privilege_requester_submissions_test|tests/native/privilege/requester_status_proof_test.cpp|.privilege-build/native/privilege_requester_status_proof_test) ;;
        *) scope_attacks_input_paths+=("$scope_attack_path") ;;
    esac
done
unset scope_attack_path
authority_input_paths=(
    "${scope_input_paths[@]}"
    privilege/lab/authority_suite.cpp privilege/lab/policy_suite.cpp
    privilege/lab/policy-transition
    privilege/native/launcher.hpp privilege/native/launcher.cpp
    privilege/native/polkit_agent.hpp privilege/native/polkit_agent.cpp
    privilege/native/authority_instance.hpp privilege/native/authority_instance.cpp
    privilege/native/policy_image.hpp privilege/native/policy_image.cpp
    tests/test_privilege_authority.py
    tests/native/privilege/authority_marker_test.cpp
    .privilege-build/native/privilege_authority_suite
    .privilege-build/native/privilege_policy_suite
    privilege/native/offline_verifier.cpp
    privilege/lab/authority-one-sign privilege/lab/authority-one-askpass
    privilege/crypto/upstream.lock privilege/crypto/approval-helper.patch
    privilege/crypto/approval-helper.c privilege/crypto/build.sh
    privilege/crypto/build-reviewed.sh privilege/crypto/recipe.sh
    .privilege-build/crypto/review24-production/privilege-verify
    .privilege-build/crypto/review24-production/manifest.json
    .privilege-build/crypto/review24-production/artifacts.sha256
    .privilege-build/crypto/review24-proof/privilege-sign
    .privilege-build/crypto/review24-proof/manifest.json
    .privilege-build/crypto/review24-proof/artifacts.sha256
    .privilege-build/crypto/review24-proof/source/ssh-keygen
    .privilege-build/crypto/review24-proof/source/ssh-sk-helper
    .privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so
)
authority_one_input_paths=("${authority_input_paths[@]}")
interactive_scope_input_paths=(
    "${authority_input_paths[@]}"
    privilege/lab/interactive_scope_suite.cpp
    privilege/native/interactive_launch_wire.hpp privilege/native/interactive_launch_wire.cpp
    privilege/native/interactive_exit.hpp privilege/native/interactive_exit.cpp
    privilege/native/interactive_command_wire.hpp privilege/native/interactive_command_wire.cpp
    privilege/native/queued_command.hpp privilege/native/queued_command.cpp
    privilege/native/requester_origin_proof.hpp privilege/native/requester_origin_proof.cpp
    privilege/native/requester_submissions.hpp privilege/native/requester_submissions.cpp
    tests/native/privilege/interactive_launch_wire_test.cpp
    tests/native/privilege/interactive_exit_test.cpp
    tests/native/privilege/interactive_command_wire_test.cpp
    .privilege-build/native/privilege_interactive_scope_suite
    .privilege-build/crypto/review24-production/privilege-broker-sign
)
recovery_scope_input_paths=(
    privilege/lab/guest-run.sh privilege/lab/run.sh privilege/lab/prepare.sh
    privilege/lab/provenance.sh privilege/lab/reviewed-artifacts.lock.json privilege/lab/image.lock
    privilege/lab/arch-boxes.asc privilege/lab/recovery_scope_suite.cpp
    privilege/native/types.hpp privilege/native/scope.hpp privilege/native/scope.cpp
    privilege/native/offline_scope_admission.hpp privilege/native/offline_scope_admission.cpp
    privilege/native/recovery_admission.hpp privilege/native/recovery_admission.cpp
    privilege/native/CMakeLists.txt privilege/native/CMakePresets.json privilege/native/gate.sh
    tests/native/privilege/recovery_admission_test.cpp
    .privilege-build/native/privilege_recovery_scope_suite
)
callback_input_paths=(
    privilege/lab/guest-run.sh privilege/lab/run.sh privilege/lab/prepare.sh
    privilege/lab/provenance.sh privilege/lab/reviewed-artifacts.lock.json
    privilege/lab/image.lock privilege/lab/arch-boxes.asc
    privilege/lab/callback_suite.cpp privilege/lab/authority_suite.cpp
    privilege/native/CMakeLists.txt privilege/native/CMakePresets.json privilege/native/gate.sh
    privilege/native/types.hpp privilege/native/authority_instance.hpp
    privilege/native/authority_instance.cpp privilege/native/policy_image.hpp
    privilege/native/policy_image.cpp privilege/native/protocol.hpp
    privilege/native/protocol.cpp privilege/native/outcomes.hpp
    privilege/native/outcomes.cpp privilege/native/scope.hpp privilege/native/scope.cpp
    privilege/native/launcher.hpp privilege/native/launcher.cpp
    privilege/native/offline_verifier.cpp privilege/native/polkit_agent.hpp
    privilege/native/polkit_agent.cpp tests/native/privilege/polkit_agent_test.cpp
    tests/native/privilege/authority_marker_test.cpp
    tests/privilege_lab.py tests/test_privilege_authority.py
    .privilege-build/native/privilege_callback_suite
    .privilege-build/native/privilege_authority_suite
)
admission_input_paths=(
    privilege/lab/guest-run.sh privilege/lab/run.sh privilege/lab/prepare.sh
    privilege/lab/provenance.sh privilege/lab/reviewed-artifacts.lock.json
    privilege/lab/image.lock privilege/lab/arch-boxes.asc
    privilege/lab/admission-public-blob privilege/lab/authority_suite.cpp
    privilege/lab/policy_suite.cpp privilege/lab/policy-transition
    privilege/native/CMakeLists.txt privilege/native/CMakePresets.json privilege/native/gate.sh
    privilege/native/types.hpp privilege/native/authority_instance.hpp
    privilege/native/authority_instance.cpp privilege/native/policy_image.hpp
    privilege/native/policy_image.cpp privilege/native/protocol.hpp
    privilege/native/protocol.cpp privilege/native/outcomes.hpp
    privilege/native/outcomes.cpp privilege/native/scope.hpp privilege/native/scope.cpp
    privilege/native/broker.hpp privilege/native/broker.cpp privilege/native/broker_wire.hpp
    privilege/native/broker_wire.cpp privilege/native/broker_server.hpp
    privilege/native/broker_server.cpp tests/native/privilege/broker_server_test.cpp
    privilege/native/target_exchange_wire.hpp privilege/native/target_exchange_wire.cpp
    tests/native/privilege/target_exchange_wire_test.cpp
    privilege/native/status_helper_crypto.hpp privilege/native/status_helper_crypto.cpp
    tests/native/privilege/status_helper_crypto_test.cpp
    privilege/native/target_controller.hpp privilege/native/target_controller.cpp
    tests/native/privilege/target_controller_test.cpp
    privilege/native/origin_preflight.hpp privilege/native/origin_preflight.cpp
    tests/native/privilege/origin_preflight_test.cpp
    privilege/native/seat_challenge_verifier.hpp privilege/native/seat_challenge_verifier.cpp
    tests/native/privilege/seat_challenge_verifier_test.cpp
    privilege/native/requester_submissions.hpp privilege/native/requester_submissions.cpp
    privilege/native/requester_origin_proof.hpp privilege/native/requester_origin_proof.cpp
    tests/native/privilege/requester_origin_proof_test.cpp
    privilege/native/requester_proof_wire.hpp privilege/native/requester_proof_wire.cpp
    tests/native/privilege/requester_proof_wire_test.cpp
    privilege/native/requester_status_proof.hpp privilege/native/requester_status_proof.cpp
    privilege/native/requester_status_proof_wire.hpp privilege/native/requester_status_proof_wire.cpp
    tests/native/privilege/requester_status_proof_wire_test.cpp
    privilege/native/status_protocol.hpp privilege/native/status_protocol.cpp
    privilege/native/status_session.hpp privilege/native/status_session.cpp
    privilege/native/launcher.hpp privilege/native/launcher.cpp
    privilege/native/offline_verifier.cpp privilege/native/polkit_agent.hpp
    privilege/native/polkit_agent.cpp tests/native/privilege/authority_marker_test.cpp
    tests/privilege_lab.py tests/test_privilege_authority.py
    .privilege-build/native/privilege_scope_suite
    .privilege-build/native/privilege_authority_suite
    .privilege-build/native/privilege_requester_origin_proof_test
    .privilege-build/native/privilege_policy_suite
    .privilege-build/crypto/review24-production/privilege-verify
    .privilege-build/crypto/review24-production/privilege-broker-sign
    Makefile privilege/packaging/build-scoped-relay.py
    lib/privilege_local_channel.py lib/privilege_origin_v2.py
    lib/privilege_origin_wire.py lib/privilege_protocol.py
    lib/privilege_protocol_v2.py lib/privilege_scoped_relay.py
    lib/privilege_seat_wire.py lib/privilege_target_admission_probe.py
    lib/privilege_target_exchange.py
    .privilege-build/root-candidate/root/privilege-scoped-relay
)
for admission_path in "${authority_input_paths[@]}"; do
    case $admission_path in
        privilege/crypto/*|.privilege-build/crypto/review24-proof/*|.privilege-build/crypto/review24-production/manifest.json|.privilege-build/crypto/review24-production/artifacts.sha256|privilege/lab/authority-one-sign|privilege/lab/authority-one-askpass)
            admission_input_paths+=("$admission_path") ;;
    esac
done
unset admission_path
lifecycle_input_paths=()
for lifecycle_path in "${admission_input_paths[@]}"; do
    if [[ $lifecycle_path != privilege/lab/admission-public-blob ]]; then
        lifecycle_input_paths+=("$lifecycle_path")
    fi
done
for lifecycle_path in "${authority_input_paths[@]}"; do
    case $lifecycle_path in
        privilege/crypto/*|.privilege-build/crypto/*|privilege/lab/authority-one-sign|privilege/lab/authority-one-askpass)
            for existing_lifecycle_path in "${lifecycle_input_paths[@]}"; do
                if [[ $existing_lifecycle_path == "$lifecycle_path" ]]; then continue 2; fi
            done
            lifecycle_input_paths+=("$lifecycle_path") ;;
    esac
done
unset lifecycle_path existing_lifecycle_path
timing_input_paths=("${lifecycle_input_paths[@]}")
seat_loss_input_paths=("${timing_input_paths[@]}")
multiple_input_paths=("${seat_loss_input_paths[@]}")
seat_death_input_paths=("${multiple_input_paths[@]}")
reverse_input_paths=("${seat_death_input_paths[@]}")
scope_seed_paths=(guest-run.sh scope-suite outcomes-test requester-submissions-test requester-status-proof-test)
scope_attacks_seed_paths=(guest-run.sh scope-suite)
callback_seed_paths=(guest-run.sh authority-suite callback-suite)
admission_seed_paths=(
    guest-run.sh scope-suite root-scoped-relay authority-suite requester-origin-proof-test policy-suite policy-transition admission-public-blob
    production-verifier production-broker-signer
    production-manifest.json production-artifacts.sha256
    proof-signer proof-manifest.json proof-artifacts.sha256
    ssh-keygen ssh-sk-helper sk-dummy.so authority-one-sign authority-one-askpass
)
authority_seed_paths=(
    guest-run.sh scope-suite outcomes-test requester-submissions-test requester-status-proof-test authority-suite policy-suite policy-transition
    production-verifier production-manifest.json
    production-artifacts.sha256 proof-signer proof-manifest.json proof-artifacts.sha256
    ssh-keygen ssh-sk-helper sk-dummy.so authority-one-sign authority-one-askpass
)
authority_one_seed_paths=("${authority_seed_paths[@]}")
interactive_scope_seed_paths=("${authority_seed_paths[@]}" interactive-scope-suite production-broker-signer)
recovery_scope_seed_paths=(guest-run.sh recovery-scope-suite)
lifecycle_seed_paths=(
    guest-run.sh authority-suite policy-suite policy-transition
    production-verifier production-manifest.json production-artifacts.sha256
    proof-signer proof-manifest.json proof-artifacts.sha256
    ssh-keygen ssh-sk-helper sk-dummy.so authority-one-sign authority-one-askpass
)
timing_seed_paths=("${lifecycle_seed_paths[@]}")
seat_loss_seed_paths=("${timing_seed_paths[@]}")
multiple_seed_paths=("${seat_loss_seed_paths[@]}")
seat_death_seed_paths=("${multiple_seed_paths[@]}")
reverse_seed_paths=("${seat_death_seed_paths[@]}")
policy_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_policy_suite\|policy-suite
    .privilege-build/native/privilege_pending_auth_agent\|pending-auth-agent
    privilege/lab/policy-transition\|policy-transition
)
scope_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_scope_suite\|scope-suite
    .privilege-build/native/privilege_outcomes_test\|outcomes-test
    .privilege-build/native/privilege_requester_submissions_test\|requester-submissions-test
    .privilege-build/native/privilege_requester_status_proof_test\|requester-status-proof-test
)
scope_attacks_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_scope_suite\|scope-suite
)
authority_stage_pairs=(
    "${scope_stage_pairs[@]}"
    .privilege-build/native/privilege_authority_suite\|authority-suite
    .privilege-build/native/privilege_policy_suite\|policy-suite
    privilege/lab/policy-transition\|policy-transition
    .privilege-build/crypto/review24-production/privilege-verify\|production-verifier
    .privilege-build/crypto/review24-production/manifest.json\|production-manifest.json
    .privilege-build/crypto/review24-production/artifacts.sha256\|production-artifacts.sha256
    .privilege-build/crypto/review24-proof/privilege-sign\|proof-signer
    .privilege-build/crypto/review24-proof/manifest.json\|proof-manifest.json
    .privilege-build/crypto/review24-proof/artifacts.sha256\|proof-artifacts.sha256
    .privilege-build/crypto/review24-proof/source/ssh-keygen\|ssh-keygen
    .privilege-build/crypto/review24-proof/source/ssh-sk-helper\|ssh-sk-helper
    .privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so\|sk-dummy.so
    privilege/lab/authority-one-sign\|authority-one-sign
    privilege/lab/authority-one-askpass\|authority-one-askpass
)
authority_one_stage_pairs=("${authority_stage_pairs[@]}")
interactive_scope_stage_pairs=(
    "${authority_stage_pairs[@]}"
    .privilege-build/native/privilege_interactive_scope_suite\|interactive-scope-suite
    .privilege-build/crypto/review24-production/privilege-broker-sign\|production-broker-signer
)
recovery_scope_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_recovery_scope_suite\|recovery-scope-suite
)
callback_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_authority_suite\|authority-suite
    .privilege-build/native/privilege_callback_suite\|callback-suite
)
admission_stage_pairs=(
    privilege/lab/guest-run.sh\|guest-run.sh
    .privilege-build/native/privilege_scope_suite\|scope-suite
    .privilege-build/root-candidate/root/privilege-scoped-relay\|root-scoped-relay
    .privilege-build/native/privilege_authority_suite\|authority-suite
    .privilege-build/native/privilege_requester_origin_proof_test\|requester-origin-proof-test
    .privilege-build/native/privilege_policy_suite\|policy-suite
    privilege/lab/policy-transition\|policy-transition
    privilege/lab/admission-public-blob\|admission-public-blob
    .privilege-build/crypto/review24-production/privilege-verify\|production-verifier
    .privilege-build/crypto/review24-production/privilege-broker-sign\|production-broker-signer
    .privilege-build/crypto/review24-production/manifest.json\|production-manifest.json
    .privilege-build/crypto/review24-production/artifacts.sha256\|production-artifacts.sha256
    .privilege-build/crypto/review24-proof/privilege-sign\|proof-signer
    .privilege-build/crypto/review24-proof/manifest.json\|proof-manifest.json
    .privilege-build/crypto/review24-proof/artifacts.sha256\|proof-artifacts.sha256
    .privilege-build/crypto/review24-proof/source/ssh-keygen\|ssh-keygen
    .privilege-build/crypto/review24-proof/source/ssh-sk-helper\|ssh-sk-helper
    .privilege-build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so\|sk-dummy.so
    privilege/lab/authority-one-sign\|authority-one-sign
    privilege/lab/authority-one-askpass\|authority-one-askpass
)
lifecycle_stage_pairs=()
for lifecycle_pair in "${authority_stage_pairs[@]}"; do
    case $lifecycle_pair in
        *\|scope-suite|*\|outcomes-test|*\|requester-submissions-test|*\|requester-status-proof-test) ;;
        *) lifecycle_stage_pairs+=("$lifecycle_pair") ;;
    esac
done
unset lifecycle_pair
timing_stage_pairs=("${lifecycle_stage_pairs[@]}")
seat_loss_stage_pairs=("${timing_stage_pairs[@]}")
multiple_stage_pairs=("${seat_loss_stage_pairs[@]}")
seat_death_stage_pairs=("${multiple_stage_pairs[@]}")
reverse_stage_pairs=("${seat_death_stage_pairs[@]}")

lab_verify_task4_production() (
    set -euo pipefail
    local repo=$1 build_name=$2 artifact_dir recipe actual
    artifact_dir="$repo/.privilege-build/crypto/$build_name"
    test -f "$artifact_dir/privilege-verify" && test ! -L "$artifact_dir/privilege-verify"
    test -f "$artifact_dir/manifest.json" && test ! -L "$artifact_dir/manifest.json"
    test -f "$artifact_dir/artifacts.sha256" && test ! -L "$artifact_dir/artifacts.sha256"
    # The reviewed binary digest and current source recipe both have to match.
    actual=$(sha256sum "$artifact_dir/privilege-verify" | awk '{print $1}')
    test "$actual" = 34e79b6cc498e51eb28bd888ae5e9711b96ddc6cf98d901eb9617935f40a3b77
    (cd "$artifact_dir" && sha256sum --check --status artifacts.sha256)
    # shellcheck source=privilege/crypto/recipe.sh
    source "$repo/privilege/crypto/recipe.sh"
    recipe=$(privilege_crypto_recipe_digest "$repo/privilege/crypto" production)
    # shellcheck source=privilege/crypto/upstream.lock
    source "$repo/privilege/crypto/upstream.lock"
    python3 - "$artifact_dir/manifest.json" "$VERSION" "$recipe" "$SOURCE_TREE_SHA256" "$ARCHIVE_SHA256" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    manifest = json.load(stream)
expected = {
    "schema": 1,
    "mode": "production",
    "version": sys.argv[2],
    "proof_provider": False,
    "recipe_sha256": sys.argv[3],
    "source_tree_sha256": sys.argv[4],
    "archive_sha256": sys.argv[5],
}
if not isinstance(manifest, dict) or any(manifest.get(key) != value for key, value in expected.items()):
    raise SystemExit("Task 4 production build manifest does not match reviewed source")
PY
    "$artifact_dir/privilege-verify" --capabilities | \
        grep -Fx '{"version":1,"proof_provider":false,"offline_verify":true}' >/dev/null
)

lab_record_inputs() (
    set -euo pipefail
    local suite=$1 repo=$2 output=$3 path
    local -a paths
    case $suite in
        crypto) lab_init_crypto_paths; paths=("${crypto_input_paths[@]}") ;;
        install-prepare) paths=("${install_prepare_input_paths[@]}") ;;
        install-image) paths=("${install_image_input_paths[@]}") ;;
        install-enroll) paths=("${install_enroll_input_paths[@]}") ;;
		activation-handoff-launcher) paths=("${activation_handoff_launcher_input_paths[@]}") ;;
        activation-handoff-*) paths=("${activation_handoff_input_paths[@]}") ;;
        install-activate) paths=("${install_activate_input_paths[@]}") ;;
        install-disable) paths=("${install_disable_input_paths[@]}") ;;
        install-activate-diagnostic) paths=("${install_activate_diagnostic_input_paths[@]}") ;;
        scope) paths=("${scope_input_paths[@]}") ;;
        scope-attacks) paths=("${scope_attacks_input_paths[@]}") ;;
        authority) paths=("${authority_input_paths[@]}") ;;
        authority-one) paths=("${authority_one_input_paths[@]}") ;;
        interactive-scope) paths=("${interactive_scope_input_paths[@]}") ;;
        recovery-scope) paths=("${recovery_scope_input_paths[@]}") ;;
        authority-callbacks) paths=("${callback_input_paths[@]}") ;;
        authority-admission) paths=("${admission_input_paths[@]}") ;;
        authority-lifecycle) paths=("${lifecycle_input_paths[@]}") ;;
        authority-timing) paths=("${timing_input_paths[@]}") ;;
        authority-seat-loss) paths=("${seat_loss_input_paths[@]}") ;;
        authority-multiple) paths=("${multiple_input_paths[@]}") ;;
        authority-seat-death) paths=("${seat_death_input_paths[@]}") ;;
        authority-reverse) paths=("${reverse_input_paths[@]}") ;;
        *) return 1 ;;
    esac
    if [[ $suite == install-disable ]]; then
        while IFS= read -r path; do paths+=("$path"); done < <(
            install_disable_wrapper_input_paths "$repo"
        )
    fi
    cd -- "$repo"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${paths[@]}" >"$output"
)

lab_verify_inputs() (
    set -euo pipefail
    local suite=$1 repo=$2 manifest=$3 path
    local -a paths
    case $suite in
        crypto) lab_init_crypto_paths; paths=("${crypto_input_paths[@]}") ;;
        install-prepare) paths=("${install_prepare_input_paths[@]}") ;;
        install-image) paths=("${install_image_input_paths[@]}") ;;
        install-enroll) paths=("${install_enroll_input_paths[@]}") ;;
		activation-handoff-launcher) paths=("${activation_handoff_launcher_input_paths[@]}") ;;
        activation-handoff-*) paths=("${activation_handoff_input_paths[@]}") ;;
        install-activate) paths=("${install_activate_input_paths[@]}") ;;
        install-disable) paths=("${install_disable_input_paths[@]}") ;;
        install-activate-diagnostic) paths=("${install_activate_diagnostic_input_paths[@]}") ;;
        scope) paths=("${scope_input_paths[@]}") ;;
        scope-attacks) paths=("${scope_attacks_input_paths[@]}") ;;
        authority) paths=("${authority_input_paths[@]}") ;;
        authority-one) paths=("${authority_one_input_paths[@]}") ;;
        interactive-scope) paths=("${interactive_scope_input_paths[@]}") ;;
        recovery-scope) paths=("${recovery_scope_input_paths[@]}") ;;
        authority-callbacks) paths=("${callback_input_paths[@]}") ;;
        authority-admission) paths=("${admission_input_paths[@]}") ;;
        authority-lifecycle) paths=("${lifecycle_input_paths[@]}") ;;
        authority-timing) paths=("${timing_input_paths[@]}") ;;
        authority-seat-loss) paths=("${seat_loss_input_paths[@]}") ;;
        authority-multiple) paths=("${multiple_input_paths[@]}") ;;
        authority-seat-death) paths=("${seat_death_input_paths[@]}") ;;
        authority-reverse) paths=("${reverse_input_paths[@]}") ;;
        *) return 1 ;;
    esac
    if [[ $suite == install-disable ]]; then
        while IFS= read -r path; do paths+=("$path"); done < <(
            install_disable_wrapper_input_paths "$repo"
        )
    fi
    cd -- "$repo"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    cmp --silent -- "$manifest" <(sha256sum -- "${paths[@]}")
)

lab_record_seed() (
    set -euo pipefail
    local suite=$1 directory=$2 output=$3 path
    local -a paths
    case $suite in
        crypto) paths=("${crypto_seed_paths[@]}") ;;
        install-prepare) install_prepare_record_seed "$directory" "$output"; exit 0 ;;
        install-image) install_image_record_seed "$directory" "$output"; exit 0 ;;
        install-enroll) install_enroll_record_seed "$directory" "$output"; exit 0 ;;
		activation-handoff-launcher) activation_handoff_launcher_record_seed "$directory" "$output"; exit 0 ;;
        activation-handoff-*) activation_handoff_record_seed "$directory" "$output"; exit 0 ;;
        install-activate) install_activate_record_seed "$directory" "$output"; exit 0 ;;
        install-disable) install_disable_record_seed "$directory" "$output"; exit 0 ;;
        install-activate-diagnostic) install_activate_diagnostic_record_seed "$directory" "$output"; exit 0 ;;
        scope) paths=("${scope_seed_paths[@]}") ;;
        scope-attacks) paths=("${scope_attacks_seed_paths[@]}") ;;
        authority) paths=("${authority_seed_paths[@]}") ;;
        authority-one) paths=("${authority_one_seed_paths[@]}") ;;
        interactive-scope) paths=("${interactive_scope_seed_paths[@]}") ;;
        recovery-scope) paths=("${recovery_scope_seed_paths[@]}") ;;
        authority-callbacks) paths=("${callback_seed_paths[@]}") ;;
        authority-admission) paths=("${admission_seed_paths[@]}") ;;
        authority-lifecycle) paths=("${lifecycle_seed_paths[@]}") ;;
        authority-timing) paths=("${timing_seed_paths[@]}") ;;
        authority-seat-loss) paths=("${seat_loss_seed_paths[@]}") ;;
        authority-multiple) paths=("${multiple_seed_paths[@]}") ;;
        authority-seat-death) paths=("${seat_death_seed_paths[@]}") ;;
        authority-reverse) paths=("${reverse_seed_paths[@]}") ;;
        *) return 1 ;;
    esac
    cd -- "$directory"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    sha256sum -- "${paths[@]}" >"$output"
)

lab_verify_seed() (
    set -euo pipefail
    local suite=$1 directory=$2 manifest=$3 path
    local -a paths
    case $suite in
        crypto) paths=("${crypto_seed_paths[@]}") ;;
        install-prepare) install_prepare_verify_seed "$directory" "$manifest"; exit 0 ;;
        install-image) install_image_verify_seed "$directory" "$manifest"; exit 0 ;;
        install-enroll) install_enroll_verify_seed "$directory" "$manifest"; exit 0 ;;
		activation-handoff-launcher) activation_handoff_launcher_verify_seed "$directory" "$manifest"; exit 0 ;;
        activation-handoff-*) activation_handoff_verify_seed "$directory" "$manifest"; exit 0 ;;
        install-activate) install_activate_verify_seed "$directory" "$manifest"; exit 0 ;;
        install-disable) install_disable_verify_seed "$directory" "$manifest"; exit 0 ;;
        install-activate-diagnostic) install_activate_diagnostic_verify_seed "$directory" "$manifest"; exit 0 ;;
        scope) paths=("${scope_seed_paths[@]}") ;;
        scope-attacks) paths=("${scope_attacks_seed_paths[@]}") ;;
        authority) paths=("${authority_seed_paths[@]}") ;;
        authority-one) paths=("${authority_one_seed_paths[@]}") ;;
        interactive-scope) paths=("${interactive_scope_seed_paths[@]}") ;;
        recovery-scope) paths=("${recovery_scope_seed_paths[@]}") ;;
        authority-callbacks) paths=("${callback_seed_paths[@]}") ;;
        authority-admission) paths=("${admission_seed_paths[@]}") ;;
        authority-lifecycle) paths=("${lifecycle_seed_paths[@]}") ;;
        authority-timing) paths=("${timing_seed_paths[@]}") ;;
        authority-seat-loss) paths=("${seat_loss_seed_paths[@]}") ;;
        authority-multiple) paths=("${multiple_seed_paths[@]}") ;;
        authority-seat-death) paths=("${seat_death_seed_paths[@]}") ;;
        authority-reverse) paths=("${reverse_seed_paths[@]}") ;;
        *) return 1 ;;
    esac
    cd -- "$directory"
    for path in "${paths[@]}"; do
        test -f "$path" && test ! -L "$path"
    done
    cmp --silent -- "$manifest" <(sha256sum -- "${paths[@]}")
)

lab_verify_staged() (
    set -euo pipefail
    local suite=$1 frozen_manifest=$2 seed_dir=$3 pair original staged expected actual
    local -a pairs
    case $suite in
        crypto) pairs=("${crypto_stage_pairs[@]}") ;;
        install-prepare) pairs=("${install_prepare_stage_pairs[@]}") ;;
        install-image) pairs=("${install_image_stage_pairs[@]}") ;;
        install-enroll) pairs=("${install_enroll_stage_pairs[@]}") ;;
		activation-handoff-launcher) pairs=("${activation_handoff_launcher_stage_pairs[@]}") ;;
        activation-handoff-*) pairs=("${activation_handoff_stage_pairs[@]}") ;;
        install-activate) pairs=("${install_activate_stage_pairs[@]}") ;;
        install-disable) pairs=("${install_disable_stage_pairs[@]}") ;;
        install-activate-diagnostic) pairs=("${install_activate_diagnostic_stage_pairs[@]}") ;;
        policy) pairs=("${policy_stage_pairs[@]}") ;;
        scope) pairs=("${scope_stage_pairs[@]}") ;;
        scope-attacks) pairs=("${scope_attacks_stage_pairs[@]}") ;;
        authority) pairs=("${authority_stage_pairs[@]}") ;;
        authority-one) pairs=("${authority_one_stage_pairs[@]}") ;;
        interactive-scope) pairs=("${interactive_scope_stage_pairs[@]}") ;;
        recovery-scope) pairs=("${recovery_scope_stage_pairs[@]}") ;;
        authority-callbacks) pairs=("${callback_stage_pairs[@]}") ;;
        authority-admission) pairs=("${admission_stage_pairs[@]}") ;;
        authority-lifecycle) pairs=("${lifecycle_stage_pairs[@]}") ;;
        authority-timing) pairs=("${timing_stage_pairs[@]}") ;;
        authority-seat-loss) pairs=("${seat_loss_stage_pairs[@]}") ;;
        authority-multiple) pairs=("${multiple_stage_pairs[@]}") ;;
        authority-seat-death) pairs=("${seat_death_stage_pairs[@]}") ;;
        authority-reverse) pairs=("${reverse_stage_pairs[@]}") ;;
        *) return 1 ;;
    esac
    test -f "$frozen_manifest" && test ! -L "$frozen_manifest" || return 1
    for pair in "${pairs[@]}"; do
        original=${pair%%|*}
        staged=${pair#*|}
        [[ $original != "$pair" && -n $staged ]] || return 1
        expected=$(awk -v path="$original" '
            $2 == path { count++; hash = $1 }
            END { if (count == 1) print hash; else exit 1 }
        ' "$frozen_manifest") || return 1
        [[ $expected =~ ^[0-9a-f]{64}$ ]] || return 1
        test -f "$seed_dir/$staged" && test ! -L "$seed_dir/$staged" || return 1
        actual=$(sha256sum -- "$seed_dir/$staged" | awk '{print $1}') || return 1
        if [[ $actual != "$expected" ]]; then
            printf 'staged proof input differs from frozen source: %s\n' "$staged" >&2
            exit 1
        fi
    done
)

marker_count() {
    LC_ALL=C awk -v marker="OMARCHY_PRIVILEGE_LAB $2" '
        { sub(/\r$/, "", $0); if (substr($0, length($0) - length(marker) + 1) == marker) count++ }
        END { print count + 0 }
    ' "$1"
}

# Only the guest service's own post-run attestation counts. Native stdout and
# command diagnostics have a different journal PID and may contain arbitrary text.
guest_record_count() {
    LC_ALL=C awk -v wanted="OMARCHY_PRIVILEGE_LAB $2" '
        {
            sub(/\r$/, "", $0)
            if ($0 !~ /^\[[^]]+\] omarchy-privilege-lab-guest\[[0-9]+\]: /) next
            line = $0
            sub(/^\[[^]]+\] omarchy-privilege-lab-guest\[/, "", line)
            pid = line
            sub(/\].*$/, "", pid)
            sub(/^[0-9]+\]: /, "", line)
            if (line == "OMARCHY_PRIVILEGE_LAB proof_seed begin") {
                guest_pid = pid
                beginnings++
            } else if (line == wanted && pid == guest_pid) {
                count++
            }
        }
        END { if (beginnings == 1) print count + 0; else print 0 }
    ' "$1"
}

native_assertion_count() {
    guest_record_count "$1" "native_assertion $2"
}

# Decode only canonical, bounded frames from the original trusted service PID.
activation_handoff_observer_log() {
    /usr/bin/python3 -I "${BASH_SOURCE[0]%/*}/activation-handoff-log.py" decode "$1"
}

activation_handoff_launcher_evidence() {
	activation_handoff_observer_log "$1" >/dev/null || return 1
	LC_ALL=C awk -v prefix="OMARCHY_PRIVILEGE_LAB handoff_launcher_evidence " '
        {
            sub(/\r$/, "", $0)
            if ($0 !~ /^\[[^]]+\] omarchy-privilege-lab-guest\[[0-9]+\]: /) next
            line = $0
            sub(/^\[[^]]+\] omarchy-privilege-lab-guest\[/, "", line)
            pid = line
            sub(/\].*$/, "", pid)
            sub(/^[0-9]+\]: /, "", line)
            if (line == "OMARCHY_PRIVILEGE_LAB proof_seed begin") {
                guest_pid = pid
                beginnings++
            } else if (pid == guest_pid && line == "OMARCHY_PRIVILEGE_LAB handoff_observer_log_end") {
                observer_ends++
                observer_complete = 1
			} else if (index(line, "OMARCHY_PRIVILEGE_LAB handoff_launcher_evidence") == 1) {
				if (pid != guest_pid || observer_complete != 1 || index(line, prefix) != 1) {
                    invalid++
                } else {
                    record = substr(line, length(prefix) + 1)
                    if (length(record) == 0 || length(record) > 1536) invalid++
                    else { count++; print record }
                }
            }
        }
        END { if (beginnings != 1 || observer_ends != 1 || count != 14 || invalid != 0) exit 1 }
	' "$1"
}

activation_handoff_launcher_fence_evidence() (
	set -euo pipefail
	local serial=$1 encoded digest fence_decoded reencoded decoded_size records_output cleanup_status=0
	local -a records
	activation_handoff_observer_log "$serial" >/dev/null || return 1
	records_output=$(LC_ALL=C awk '
		{
			sub(/\r$/, "", $0)
			if ($0 !~ /^\[[^]]+\] omarchy-privilege-lab-guest\[[0-9]+\]: /) next
			line = $0
			sub(/^\[[^]]+\] omarchy-privilege-lab-guest\[/, "", line)
			pid = line
			sub(/\].*$/, "", pid)
			sub(/^[0-9]+\]: /, "", line)
			if (line == "OMARCHY_PRIVILEGE_LAB proof_seed begin") { guest_pid = pid; beginnings++ }
			else if (pid == guest_pid && line == "OMARCHY_PRIVILEGE_LAB handoff_observer_log_end") { ends++; complete = 1 }
			else if (index(line, "OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_") == 1) {
				if (pid != guest_pid || complete != 1) invalid++
				else if (substr(line, 1, length("OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_b64=")) == "OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_b64=") { b64++; encoded = substr(line, length("OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_b64=") + 1) }
				else if (substr(line, 1, length("OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_sha256=")) == "OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_sha256=") { hashes++; digest = substr(line, length("OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_sha256=") + 1) }
				else invalid++
			}
		}
		END { if (beginnings == 1 && ends == 1 && b64 == 1 && hashes == 1 && invalid == 0) { print encoded; print digest } else exit 1 }
	' "$serial") || return 1
	mapfile -t records <<<"$records_output"
	((${#records[@]} == 2)) || return 1
	encoded=${records[0]}
	digest=${records[1]}
	[[ $encoded =~ ^[A-Za-z0-9+/]+={0,2}$ && ${#encoded} -le 10924 && $digest =~ ^[0-9a-f]{64}$ ]] || return 1
	fence_decoded=$(mktemp) || return 1
	trap 'cleanup_status=$?; rm -f -- "$fence_decoded" || :; exit "$cleanup_status"' EXIT
	printf '%s' "$encoded" | base64 --decode >"$fence_decoded" || return 1
	decoded_size=$(wc -c <"$fence_decoded") || return 1
	((decoded_size > 0 && decoded_size <= 8192)) || return 1
	reencoded=$(base64 --wrap=0 "$fence_decoded") || return 1
	[[ $reencoded == "$encoded" ]] || return 1
	[[ $(sha256sum -- "$fence_decoded" | awk '{print $1}') == "$digest" ]] || return 1
	cat -- "$fence_decoded"
)

activation_handoff_verify_launcher_fence() (
	set -euo pipefail
	local evidence=$1 canonical line key value index lock_device_inode cleanup_status=0
	local -a lines keys=(
		version pre_stop_phase broker_pid broker_start broker_exe outcomes_lock_dev_inode broker_socket_dev_inode
		broker_children_empty ofd_lock_record broker_identity_dead broker_unit_inactive ofd_lock_absent_after old_socket_removed
		quiesce_status outcomes_entries auth_initialized auth_entries scopes_empty cgroup_children_empty cgroup_procs_empty
		before_mode_sha256 before_profile_epoch_sha256 before_activation_ack_sha256 before_authority_sha256 before_witness_sha256 before_root_policy_sha256 before_public_enrollment_sha256 before_polkit_pid before_polkit_start
		post_probe_phase
		after_mode_sha256 after_profile_epoch_sha256 after_activation_ack_sha256 after_authority_sha256 after_witness_sha256 after_root_policy_sha256 after_public_enrollment_sha256 after_polkit_pid after_polkit_start
		immutable_unchanged
	)
	declare -A values=()
	test -f "$evidence" && test ! -L "$evidence" || return 1
	mapfile -t lines <"$evidence" || return 1
	((${#lines[@]} == ${#keys[@]})) || return 1
	canonical=$(mktemp "${evidence%/*}/.activation-handoff-launcher-fence-canonical.XXXXXXXX") || return 1
	trap 'cleanup_status=$?; rm -f -- "$canonical" || :; exit "$cleanup_status"' EXIT
	printf '%s\n' "${lines[@]}" >"$canonical" || return 1
	cmp --silent -- "$evidence" "$canonical" || return 1
	for index in "${!keys[@]}"; do
		line=${lines[index]}
		key=${keys[index]}
		[[ $line == "$key="* ]] || return 1
		value=${line#*=}
		values[$key]=$value
	done
	[[ ${values[version]} == 1 && ${values[pre_stop_phase]} == quiesced && ${values[post_probe_phase]} == verified && ${values[immutable_unchanged]} == true ]] || return 1
	[[ ${values[broker_pid]} =~ ^[1-9][0-9]*$ && ${values[broker_start]} =~ ^[1-9][0-9]*$ && ${values[broker_exe]} == /usr/libexec/omarchy-privilege/privilege-broker ]] || return 1
	[[ ${values[outcomes_lock_dev_inode]} =~ ^[0-9]+:[0-9]+$ && ${values[broker_socket_dev_inode]} =~ ^[0-9]+:[0-9]+$ ]] || return 1
	[[ ${values[broker_children_empty]} == true && ${values[broker_identity_dead]} == true && ${values[broker_unit_inactive]} == true && ${values[ofd_lock_absent_after]} == true && ${values[old_socket_removed]} == true ]] || return 1
	[[ ${values[ofd_lock_record]} =~ ^OFDLCK\ ADVISORY\ WRITE\ -1\ [0-9a-f]+:[0-9a-f]+:[1-9][0-9]*\ 0\ EOF$ ]] || return 1
	lock_device_inode=${values[ofd_lock_record]#OFDLCK ADVISORY WRITE -1 }
	lock_device_inode=${lock_device_inode%% *}
	[[ ${lock_device_inode##*:} == "${values[outcomes_lock_dev_inode]##*:}" ]] || return 1
	[[ ${values[quiesce_status]} == '{"active_committed_jobs":0,"admission_closed":true,"scopes_closed":true}' && ${values[outcomes_entries]} == outcomes.lock && ${values[auth_initialized]} == version=1 && ${values[auth_entries]} == .initialized-v1 && ${values[scopes_empty]} == true && ${values[cgroup_children_empty]} == true && ${values[cgroup_procs_empty]} == true ]] || return 1
	for key in mode_sha256 profile_epoch_sha256 activation_ack_sha256 authority_sha256 witness_sha256 root_policy_sha256 public_enrollment_sha256; do
		[[ ${values[before_$key]} =~ ^[0-9a-f]{64}$ && ${values[before_$key]} == "${values[after_$key]}" ]] || return 1
	done
	[[ ${values[before_polkit_pid]} =~ ^[1-9][0-9]*$ && ${values[before_polkit_pid]} == "${values[after_polkit_pid]}" && ${values[before_polkit_start]} =~ ^[1-9][0-9]*$ && ${values[before_polkit_start]} == "${values[after_polkit_start]}" ]] || return 1
)

activation_handoff_launcher_snapshot_common() (
	set -euo pipefail
	local snapshot=$1 expected_state=$2 directory line key value index canonical
	local -a lines keys=(version request_id route_id scope_id caller_uid caller_pid caller_start_identity caller_cgroup broker_pid broker_start_identity boot_sha256 profile_epoch policy_generation state)
	mapfile -t lines <"$snapshot" || return 1
	((${#lines[@]} == ${#keys[@]})) || return 1
	for index in "${!keys[@]}"; do
		line=${lines[index]}
		key=${keys[index]}
		[[ $line == "$key="* ]] || return 1
		value=${line#*=}
		case $key in
		version) [[ $value == 1 ]] || return 1 ;;
		request_id | route_id | scope_id) [[ $value =~ ^[0-9a-f]{32}$ ]] || return 1 ;;
		caller_uid) [[ $value == 1000 ]] || return 1 ;;
		caller_pid | broker_pid) [[ $value =~ ^[1-9][0-9]*$ && $value -gt 1 ]] || return 1 ;;
		caller_start_identity | caller_cgroup | broker_start_identity | profile_epoch | policy_generation) [[ $value =~ ^[1-9][0-9]*$ ]] || return 1 ;;
		boot_sha256) [[ $value =~ ^[0-9a-f]{64}$ ]] || return 1 ;;
		state) [[ $value == "$expected_state" ]] || return 1 ;;
		esac
	done
	[[ ${lines[11]#*=} == "${lines[12]#*=}" ]] || return 1
	directory=${snapshot%/*}
	canonical=$(mktemp "$directory/.activation-handoff-launcher-canonical.XXXXXXXX") || return 1
	if ! printf '%s\n' "${lines[@]}" >"$canonical" || ! cmp --silent -- "$snapshot" "$canonical"; then
		rm -f -- "$canonical"
		return 1
	fi
	rm -f -- "$canonical"
	printf '%s\n' "${lines[@]:0:${#lines[@]}-1}"
)

activation_handoff_verify_launcher_evidence() (
	set -euo pipefail
	local evidence=$1 directory canonical line check phase encoded expected_hash decoded reencoded decoded_size common cleanup_status=0
	local -a lines common_files=() checks=(
		active_ledger_loaded_active_instance
		active_ledger_runtime_eligibility_captured
		active_ledger_actual_route_bound
		active_ledger_prepared_before_challenge
		active_ledger_authenticating_before_first_poll
		active_ledger_settled_after_polkit_receipt
		active_ledger_truthful_finished_zero
		active_ledger_disposable_guest_compatibility_limited
	)
	test -f "$evidence" && test ! -L "$evidence" || return 1
	directory=${evidence%/*}
	mapfile -t lines <"$evidence" || return 1
	((${#lines[@]} == 14)) || return 1
	canonical=$(mktemp "$directory/.activation-handoff-launcher-evidence.XXXXXXXX") || return 1
	trap 'cleanup_status=$?; rm -f -- "$canonical" "$decoded" "${common_files[@]}" || :; exit "$cleanup_status"' EXIT
	printf '%s\n' "${lines[@]}" >"$canonical" || return 1
	cmp --silent -- "$evidence" "$canonical" || return 1
	for line in "${lines[@]}"; do
		matched=false
		for check in "${checks[@]}"; do
			if [[ $line == "OMARCHY_PRIVILEGE_LAB $check passed" ]]; then matched=true; fi
		done
		for phase in prepared authenticating settled; do
			if [[ $line == "OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_b64="* || $line == "OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_sha256="* ]]; then matched=true; fi
		done
		[[ $matched == true ]] || return 1
	done
	for check in "${checks[@]}"; do
		[[ $(grep -Fxc -- "OMARCHY_PRIVILEGE_LAB $check passed" "$evidence" || :) == 1 ]] || return 1
	done
	for phase in prepared authenticating settled; do
		encoded=$(awk -v prefix="OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_b64=" '
			substr($0, 1, length(prefix)) == prefix { count++; value = substr($0, length(prefix) + 1) }
			END { if (count == 1 && value ~ /^[A-Za-z0-9+/]+={0,2}$/) print value; else exit 1 }
		' "$evidence") || return 1
		((${#encoded} <= 1368)) || return 1
		expected_hash=$(awk -v prefix="OMARCHY_PRIVILEGE_LAB active_ledger_${phase}_snapshot_sha256=" '
			substr($0, 1, length(prefix)) == prefix { count++; value = substr($0, length(prefix) + 1) }
			END { if (count == 1 && value ~ /^[0-9a-f]{64}$/) print value; else exit 1 }
		' "$evidence") || return 1
		decoded=$(mktemp "$directory/.activation-handoff-launcher-snapshot.XXXXXXXX") || return 1
		if ! printf '%s' "$encoded" | base64 --decode >"$decoded"; then return 1; fi
		decoded_size=$(wc -c <"$decoded") || return 1
		((decoded_size > 0 && decoded_size <= 1024)) || return 1
		reencoded=$(base64 --wrap=0 "$decoded") || return 1
		[[ $reencoded == "$encoded" ]] || return 1
		[[ $expected_hash == "$(sha256sum -- "$decoded" | awk '{print $1}')" ]] || return 1
		common=$(mktemp "$directory/.activation-handoff-launcher-common-${phase}.XXXXXXXX") || return 1
		if ! activation_handoff_launcher_snapshot_common "$decoded" "$phase" >"$common"; then return 1; fi
		common_files+=("$common")
		rm -f -- "$decoded"
		decoded=
	done
	cmp --silent -- "${common_files[0]}" "${common_files[1]}" || return 1
	cmp --silent -- "${common_files[0]}" "${common_files[2]}" || return 1
)

guest_hash_value() {
    LC_ALL=C awk -v prefix="OMARCHY_PRIVILEGE_LAB $2=" '
        {
            sub(/\r$/, "", $0)
            if ($0 !~ /^\[[^]]+\] omarchy-privilege-lab-guest\[[0-9]+\]: /) next
            line = $0
            sub(/^\[[^]]+\] omarchy-privilege-lab-guest\[/, "", line)
            pid = line
            sub(/\].*$/, "", pid)
            sub(/^[0-9]+\]: /, "", line)
            if (line == "OMARCHY_PRIVILEGE_LAB proof_seed begin") {
                guest_pid = pid
                beginnings++
            } else if (pid == guest_pid && index(line, prefix) == 1) {
                value = substr(line, length(prefix) + 1)
                if (value !~ /^[0-9a-f]{64}$/) invalid++
                else { count++; found = value }
            }
        }
        END { if (beginnings == 1 && count == 1 && invalid == 0) print found }
    ' "$1"
}
