#!/usr/bin/env bash
# Boot one proof suite from a prepared disposable overlay with networking disabled.
set -euo pipefail

suite=${1:-${SUITE:-bootstrap}}
if [[ $suite == activation-handoff ]]; then
    [[ ${OMARCHY_PRIVILEGE_LAB:-} == 1 ]] || exit 69
    aggregate_status=0
    for activation_case in success root public authority send-failure; do
        if "${BASH_SOURCE[0]}" "activation-handoff-$activation_case"; then
            :
        else
            # A shared bootstrap/prepare failure must not launch every remaining guest.
            exit 70
        fi
    done
    exit "$aggregate_status"
fi
if [[ $suite != activation-handoff-success && $suite != activation-handoff-root && $suite != activation-handoff-public && $suite != activation-handoff-authority && $suite != activation-handoff-send-failure && $suite != activation-handoff-launcher && $suite != bootstrap && $suite != proof && $suite != policy && $suite != crypto && $suite != install-prepare && $suite != install-image && $suite != install-enroll && $suite != install-activate && $suite != install-disable && $suite != install-activate-diagnostic && $suite != scope && $suite != scope-attacks && $suite != authority && $suite != authority-one && $suite != interactive-scope && $suite != recovery-scope && $suite != authority-callbacks && $suite != authority-admission && $suite != authority-lifecycle && $suite != authority-timing && $suite != authority-seat-loss && $suite != authority-multiple && $suite != authority-seat-death && $suite != authority-reverse ]]; then
    printf 'unsupported privilege lab suite: %s\n' "$suite" >&2
    exit 64
fi
if [[ ${OMARCHY_PRIVILEGE_LAB:-} != 1 ]]; then
    printf 'set OMARCHY_PRIVILEGE_LAB=1 to boot the disposable privilege lab\n' >&2
    exit 69
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
if [[ $suite == proof ]]; then
    exec /usr/bin/python3 -I "$repo/tests/privilege_lab.py" run-proof "$repo"
fi
lab="$repo/privilege/lab"
build="$repo/.privilege-build"
# shellcheck source=privilege/lab/provenance.sh
source "$lab/provenance.sh"

launcher_verified_job_scope() {
    if [[ $1 == true && $2 == true && $3 == true ]]; then
        printf '%s\n' '{"count":1,"outcome":"finished-zero"}'
    else
        printf '%s\n' '{"count":null,"outcome":"unverified"}'
    fi
}

make_private_dir() {
    install --directory --mode 0700 "$1"
    : >"$1/.nobackup"
    chmod 0600 "$1/.nobackup"
}

make_private_dir "$build/reports"
if [[ $suite == activation-handoff-* ]]; then
    activation_archive="$build/resume-20261031/activation-attempts/$suite/$(date --utc +%Y%m%dT%H%M%S%N)"
    make_private_dir "$activation_archive"
    for previous in \
        "$build/serial/$suite.log" "$build/reports/$suite.json" \
        "$build/reports/$suite-inputs.sha256" "$build/reports/$suite-seed.sha256" \
        "$build/reports/$suite-candidate.json" "$build/reports/$suite-observer.log" \
        "$build/reports/$suite-native-markers.log" "$build/reports/$suite-fence.log" "$build/seed/$suite.iso"; do
        if [[ -e $previous || -L $previous ]]; then
            [[ -f $previous && ! -L $previous ]] || exit 70
            mv -- "$previous" "$activation_archive/"
        fi
    done
fi
if [[ $suite == authority-admission ]]; then
    make --no-print-directory -C "$repo" build-privilege-root-relay >/dev/null
fi
if [[ $suite == authority || $suite == authority-one || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    lab_verify_task4_production "$repo" review24-production || {
        printf 'reviewed Task 4 production verifier is stale or unauthenticated\n' >&2
        exit 70
    }
fi
rm -f -- "$build/reports/$suite.json"
if [[ $suite == install-prepare ]]; then
    rm -f -- "$build/reports/install-prepare-inputs.sha256" "$build/reports/install-prepare-seed.sha256"
elif [[ $suite == install-image ]]; then
    rm -f -- "$build/reports/install-image-inputs.sha256" "$build/reports/install-image-seed.sha256"
elif [[ $suite == install-enroll ]]; then
    rm -f -- "$build/reports/install-enroll-inputs.sha256" "$build/reports/install-enroll-seed.sha256"
elif [[ $suite == install-activate ]]; then
    rm -f -- "$build/reports/install-activate-inputs.sha256" "$build/reports/install-activate-seed.sha256"
elif [[ $suite == install-disable ]]; then
    rm -f -- "$build/reports/install-disable-inputs.sha256" "$build/reports/install-disable-seed.sha256"
elif [[ $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    rm -f -- "$build/reports/$suite-inputs.sha256" "$build/reports/$suite-seed.sha256"
elif [[ $suite == policy ]]; then
    rm -f -- "$build/reports/policy-inputs.sha256" "$build/reports/policy-seed.sha256"
elif [[ $suite == crypto ]]; then
    rm -f -- "$build/reports/crypto-inputs.sha256" "$build/reports/crypto-seed.sha256"
elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    rm -f -- "$build/reports/$suite-inputs.sha256" "$build/reports/$suite-seed.sha256"
fi
make_private_dir "$build/seed"
seed_dir=$(mktemp --directory "$build/seed/$suite.XXXXXX")
trap 'rm -rf -- "$seed_dir"' EXIT
if [[ $suite == install-prepare || $suite == install-image || $suite == install-enroll || $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    input_manifest="$seed_dir/$suite-inputs.sha256"
    lab_record_inputs "$suite" "$repo" "$input_manifest"
    chmod 0400 "$input_manifest"
    input_hash=$(sha256sum "$input_manifest" | awk '{print $1}')
    readonly input_hash
elif [[ $suite == policy ]]; then
    input_manifest="$seed_dir/policy-inputs.sha256"
    policy_record_inputs "$repo" "$input_manifest"
    chmod 0400 "$input_manifest"
    input_hash=$(sha256sum "$input_manifest" | awk '{print $1}')
    readonly input_hash
elif [[ $suite == crypto ]]; then
    lab_init_crypto_paths
    input_manifest="$seed_dir/crypto-inputs.sha256"
    lab_record_inputs crypto "$repo" "$input_manifest"
    chmod 0400 "$input_manifest"
    input_hash=$(sha256sum "$input_manifest" | awk '{print $1}')
    readonly input_hash
elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    input_manifest="$seed_dir/$suite-inputs.sha256"
    lab_record_inputs "$suite" "$repo" "$input_manifest"
    chmod 0400 "$input_manifest"
    input_hash=$(sha256sum "$input_manifest" | awk '{print $1}')
    readonly input_hash
fi
"$lab/prepare.sh"
source_hash=$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')
grep -q "OMARCHY_PRIVILEGE_LAB guest_source_sha256=$source_hash" "$build/serial/prepare.log" || {
    printf 'guest source changed during preparation; refusing stale proof\n' >&2
    exit 70
}
if [[ $suite == policy ]]; then
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed during preparation; refusing stale proof\n' >&2
        exit 70
    }
fi
if [[ $suite == install-image || $suite == install-enroll || $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf '%s input changed during preparation; refusing stale proof\n' "$suite" >&2
        exit 70
    }
fi
if [[ $suite == crypto ]]; then
    lab_verify_inputs crypto "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'crypto input changed during preparation; refusing stale proof\n' >&2
        exit 70
    }
fi
if [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    evidence_prefix=${suite//-/_}
    lab_verify_inputs "$suite" "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf '%s input changed during preparation; refusing stale proof\n' "$suite" >&2
        exit 70
    }
fi
cat >"$seed_dir/meta-data" <<'EOF'
instance-id: omarchy-privilege-lab-$suite-v1
local-hostname: omarchy-privilege-lab
EOF
cat >"$seed_dir/user-data" <<EOF
#cloud-config
{}
EOF
if [[ $suite == install-prepare ]]; then
    candidate="$seed_dir/candidate"
    /usr/bin/python3 -I "$repo/privilege/packaging/build-production-candidate.py" "$candidate"
    test -d "$candidate" && test ! -L "$candidate"
    candidate_manifest_hash=$(sha256sum "$candidate/manifest.json" | awk '{print $1}')
    printf '%s  %s\n' "$candidate_manifest_hash" candidate/manifest.json >"$seed_dir/candidate-manifest.sha256"
    chmod 0400 "$seed_dir/candidate-manifest.sha256"
    install_guest_base64=$(base64 --wrap=0 "$lab/install-prepare-guest.sh")
    cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /usr/local/libexec/omarchy-privilege-lab-install-prepare
    permissions: '0700'
    encoding: b64
    content: $install_guest_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-install-prepare ]
EOF
    cp -- "$lab/install-prepare-guest.sh" "$seed_dir/install-prepare-guest.sh"
    chmod 0700 "$seed_dir/install-prepare-guest.sh"
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir"
    lab_verify_inputs "$suite" "$repo" "$input_manifest" || {
        printf 'install-prepare input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    lab_record_seed "$suite" "$seed_dir" "$seed_dir/install-prepare-seed.sha256"
    lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-prepare-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/install-prepare-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/install-prepare-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/install-prepare-seed.sha256" | awk '{print $1}')
fi
if [[ $suite == install-image ]]; then
    candidate="$seed_dir/candidate"
    /usr/bin/python3 -I "$repo/privilege/packaging/build-production-candidate.py" "$candidate"
    test -d "$candidate" && test ! -L "$candidate"
    candidate_manifest_hash=$(sha256sum "$candidate/manifest.json" | awk '{print $1}')
    printf '%s  %s\n' "$candidate_manifest_hash" candidate/manifest.json >"$seed_dir/candidate-manifest.sha256"
    chmod 0400 "$seed_dir/candidate-manifest.sha256"
    install_guest_base64=$(base64 --wrap=0 "$lab/install-image-guest.sh")
    cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /usr/local/libexec/omarchy-privilege-lab-install-image
    permissions: '0700'
    encoding: b64
    content: $install_guest_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-install-image ]
EOF
    cp -- "$lab/install-image-guest.sh" "$lab/install-image-fixture.py" "$seed_dir/"
    chmod 0700 "$seed_dir/install-image-guest.sh"
    chmod 0600 "$seed_dir/install-image-fixture.py"
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir"
    lab_verify_inputs "$suite" "$repo" "$input_manifest" || {
        printf 'install-image input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    lab_record_seed "$suite" "$seed_dir" "$seed_dir/install-image-seed.sha256"
    lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-image-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/install-image-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/install-image-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/install-image-seed.sha256" | awk '{print $1}')
fi
if [[ $suite == install-enroll ]]; then
    candidate="$seed_dir/candidate"
    /usr/bin/python3 -I "$repo/privilege/packaging/build-production-candidate.py" "$candidate"
    test -d "$candidate" && test ! -L "$candidate"
    candidate_manifest_hash=$(sha256sum "$candidate/manifest.json" | awk '{print $1}')
    printf '%s  %s\n' "$candidate_manifest_hash" candidate/manifest.json >"$seed_dir/candidate-manifest.sha256"
    chmod 0400 "$seed_dir/candidate-manifest.sha256"
    install_guest_base64=$(base64 --wrap=0 "$lab/install-enroll-guest.sh")
    cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /usr/local/libexec/omarchy-privilege-lab-install-enroll
    permissions: '0700'
    encoding: b64
    content: $install_guest_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-install-enroll ]
EOF
    cp -- "$lab/install-enroll-guest.sh" "$lab/install-enroll-fixture.py" "$lab/install-image-fixture.py" "$seed_dir/"
    chmod 0700 "$seed_dir/install-enroll-guest.sh"
    chmod 0600 "$seed_dir/install-enroll-fixture.py" "$seed_dir/install-image-fixture.py"
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir"
    lab_verify_inputs "$suite" "$repo" "$input_manifest" || {
        printf 'install-enroll input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    lab_record_seed "$suite" "$seed_dir" "$seed_dir/install-enroll-seed.sha256"
    lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-enroll-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/install-enroll-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/install-enroll-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/install-enroll-seed.sha256" | awk '{print $1}')
fi
if [[ $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    candidate="$seed_dir/candidate"
    /usr/bin/python3 -I "$repo/privilege/packaging/build-production-candidate.py" "$candidate"
    test -d "$candidate" && test ! -L "$candidate"
    candidate_manifest_hash=$(sha256sum "$candidate/manifest.json" | awk '{print $1}')
    printf '%s  %s\n' "$candidate_manifest_hash" candidate/manifest.json >"$seed_dir/candidate-manifest.sha256"
    chmod 0400 "$seed_dir/candidate-manifest.sha256"
    install_guest=$lab/install-activate-guest.sh
    if [[ $suite == install-disable ]]; then install_guest=$lab/install-disable-guest.sh; fi
    if [[ $suite == install-activate-diagnostic ]]; then install_guest=$lab/install-activate-diagnostic-guest.sh; fi
    if [[ $suite == activation-handoff-* ]]; then install_guest=$lab/activation-handoff-guest.sh; fi
    install_guest_base64=$(base64 --wrap=0 "$install_guest")
    cat >"$seed_dir/user-data" <<EOF
#cloud-config
write_files:
  - path: /usr/local/libexec/omarchy-privilege-lab-$suite
    permissions: '0700'
    encoding: b64
    content: $install_guest_base64
runcmd:
  - [ /usr/local/libexec/omarchy-privilege-lab-$suite, "$suite" ]
EOF
    cp -- "$lab/install-activate-guest.sh" "$lab/install-activate-diagnostic-guest.sh" "$lab/install-activate-fixture.py" "$lab/install-enroll-guest.sh" "$lab/install-enroll-fixture.py" "$lab/install-image-fixture.py" "$seed_dir/"
    if [[ $suite == activation-handoff-* ]]; then
        # The prepared trusted guest service owns execution and its attestation stream.
        printf '#cloud-config\nssh_deletekeys: false\nssh_genkeytypes: []\n' >"$seed_dir/user-data"
        cp -- "$lab/activation-handoff-guest.sh" "$lab/activation-handoff-observe.py" "$lab/activation-handoff-log.py" "$seed_dir/"
        install --directory --mode 0700 "$seed_dir/privilege/packaging"
        cp -- "$repo/privilege/packaging/lifecycle.py" "$seed_dir/privilege/packaging/"
		if [[ $suite == activation-handoff-launcher ]]; then
			cp -- "$build/native/privilege_authority_suite" "$seed_dir/authority-suite"
			cp -- "$lab/authority-one-sign" "$seed_dir/authority-one-sign"
			cp -- "$build/crypto/review24-proof/privilege-sign" "$seed_dir/proof-signer"
			cp -- "$build/crypto/review24-proof/source/ssh-sk-helper" "$seed_dir/ssh-sk-helper"
			cp -- "$build/crypto/review24-proof/source/regress/misc/sk-dummy/sk-dummy.so" "$seed_dir/sk-dummy.so"
		fi
    fi
    if [[ $suite == install-disable ]]; then
        cp -- "$lab/install-disable-guest.sh" "$seed_dir/"
        chmod 0700 "$seed_dir/install-disable-guest.sh"
        install --directory --mode 0700 "$seed_dir/wrapper/bin" "$seed_dir/wrapper/lib"
        cp -- "$repo/bin/pkexec-queued" "$repo/bin/auth-turn" "$seed_dir/wrapper/bin/"
        cp -- "$repo"/lib/*.py "$seed_dir/wrapper/lib/"
        chmod 0755 "$seed_dir/wrapper/bin/pkexec-queued" "$seed_dir/wrapper/bin/auth-turn"
        chmod 0644 "$seed_dir/wrapper/lib"/*.py
        (
            cd -- "$seed_dir"
            find wrapper -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum
        ) >"$seed_dir/install-disable-wrapper.sha256"
        chmod 0400 "$seed_dir/install-disable-wrapper.sha256"
    fi
    cp -- "$lab/install-enroll-fixture.py" "$seed_dir/install_enroll_fixture.py"
    chmod 0700 "$seed_dir/install-activate-guest.sh"
    chmod 0600 "$seed_dir/install-activate-fixture.py" "$seed_dir/install-enroll-fixture.py" "$seed_dir/install-image-fixture.py"
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir"
    lab_verify_inputs "$suite" "$repo" "$input_manifest" || {
        printf 'install-activate input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    lab_record_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256"
    lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/$suite-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/$suite-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/$suite-seed.sha256" | awk '{print $1}')
    if [[ $suite == activation-handoff-* ]]; then
        # Preserve identities even when boot, cleanup, or final validation fails.
        cp -- "$input_manifest" "$build/reports/$suite-inputs.sha256"
        cp -- "$seed_dir/$suite-seed.sha256" "$build/reports/$suite-seed.sha256"
        cp -- "$seed_dir/candidate/manifest.json" "$build/reports/$suite-candidate.json"
    fi
fi
if [[ $suite == crypto ]]; then
    crypto_source="$repo/.seat-agent-build/upstream/openssh-10.6p1"
    crypto_digest=$(cd "$crypto_source" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
    test "${crypto_digest%% *}" = 47f321096c6163850d5b0827810b8cde8f98e2ab16f329503f8f18959e02f07e
    test -z "$(find "$crypto_source" -type l -print -quit)"
    install --directory --mode 0700 "$seed_dir/repository/privilege" \
        "$seed_dir/repository/tests" "$seed_dir/repository/lib"
    cp -a "$repo/privilege/crypto" "$seed_dir/repository/privilege/crypto"
    cp -- "$repo/privilege/protocol-v1.json" "$repo/privilege/protocol-v2.json" \
        "$seed_dir/repository/privilege/"
    cp -- "$repo/tests/test_privilege_protocol.py" "$repo/tests/test_privilege_crypto.py" \
        "$seed_dir/repository/tests/"
    cp -a "$repo/tests/fixtures" "$seed_dir/repository/tests/fixtures"
    cp -- "$repo/lib/privilege_protocol.py" "$seed_dir/repository/lib/"
    cp -a "$crypto_source" "$seed_dir/openssh-10.6p1"
    cp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    lab_verify_staged crypto "$input_manifest" "$seed_dir"
    lab_verify_inputs crypto "$repo" "$input_manifest" || {
        printf 'crypto input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    lab_record_seed crypto "$seed_dir" "$seed_dir/crypto-seed.sha256"
    lab_verify_seed crypto "$seed_dir" "$seed_dir/crypto-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/crypto-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/crypto-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/crypto-seed.sha256" | awk '{print $1}')
fi
if [[ $suite == policy ]]; then
    policy_suite="$repo/.privilege-build/native/privilege_policy_suite"
    test -x "$policy_suite"
    cp -- "$policy_suite" "$seed_dir/policy-suite"
    cp -- "$build/native/privilege_pending_auth_agent" "$seed_dir/pending-auth-agent"
    cp -- "$lab/policy-transition" "$seed_dir/policy-transition"
    cp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    cmp -- "$policy_suite" "$seed_dir/policy-suite"
    cmp -- "$build/native/privilege_pending_auth_agent" "$seed_dir/pending-auth-agent"
    cmp -- "$lab/policy-transition" "$seed_dir/policy-transition"
    cmp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    lab_verify_staged policy "$input_manifest" "$seed_dir"
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed while staging seed; refusing stale proof\n' >&2
        exit 70
    }
    policy_record_seed "$seed_dir" "$seed_dir/policy-seed.sha256"
    policy_verify_seed "$seed_dir" "$seed_dir/policy-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/policy-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/policy-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/policy-seed.sha256" | awk '{print $1}')
fi
if [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    if [[ $suite == authority-callbacks ]]; then
        for pair in "${callback_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == scope-attacks ]]; then
        for pair in "${scope_attacks_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-admission ]]; then
        for pair in "${admission_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-seat-death ]]; then
        for pair in "${seat_death_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-reverse ]]; then
        for pair in "${reverse_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-multiple ]]; then
        for pair in "${multiple_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-seat-loss ]]; then
        for pair in "${seat_loss_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-timing ]]; then
        for pair in "${timing_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority-lifecycle ]]; then
        for pair in "${lifecycle_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == interactive-scope ]]; then
        for pair in "${interactive_scope_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == recovery-scope ]]; then
        for pair in "${recovery_scope_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    elif [[ $suite == authority || $suite == authority-one ]]; then
        for pair in "${authority_stage_pairs[@]}"; do
            cp -- "$repo/${pair%%|*}" "$seed_dir/${pair#*|}"
        done
    else
        cp -- "$build/native/privilege_scope_suite" "$seed_dir/scope-suite"
        cp -- "$build/native/privilege_outcomes_test" "$seed_dir/outcomes-test"
        cp -- "$build/native/privilege_requester_submissions_test" "$seed_dir/requester-submissions-test"
        cp -- "$build/native/privilege_requester_status_proof_test" "$seed_dir/requester-status-proof-test"
        cp -- "$lab/guest-run.sh" "$seed_dir/guest-run.sh"
    fi
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir"
    lab_verify_inputs "$suite" "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf '%s input changed while staging seed; refusing stale proof\n' "$suite" >&2
        exit 70
    }
    lab_record_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256"
    lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256"
    cp -- "$input_manifest" "$seed_dir/$suite-source.sha256"
    cmp -- "$input_manifest" "$seed_dir/$suite-source.sha256"
    seed_manifest_hash=$(sha256sum "$seed_dir/$suite-seed.sha256" | awk '{print $1}')
fi
install_disable_seed_inputs=()
if [[ $suite == install-disable ]]; then
    install_disable_seed_inputs=(
        "install-disable-guest.sh=$seed_dir/install-disable-guest.sh"
        "install-disable-wrapper.sha256=$seed_dir/install-disable-wrapper.sha256"
        "wrapper=$seed_dir/wrapper"
    )
    wrapper_manifest_hash=$(sha256sum "$seed_dir/install-disable-wrapper.sha256" | awk '{print $1}')
fi
activation_handoff_seed_inputs=()
if [[ $suite == activation-handoff-* ]]; then
    activation_handoff_seed_inputs=(
        "activation-handoff-guest.sh=$seed_dir/activation-handoff-guest.sh"
        "activation-handoff-observe.py=$seed_dir/activation-handoff-observe.py"
        "activation-handoff-log.py=$seed_dir/activation-handoff-log.py"
        "privilege=$seed_dir/privilege"
    )
	if [[ $suite == activation-handoff-launcher ]]; then
		activation_handoff_seed_inputs+=(
			"authority-suite=$seed_dir/authority-suite"
			"authority-one-sign=$seed_dir/authority-one-sign"
			"proof-signer=$seed_dir/proof-signer"
			"ssh-sk-helper=$seed_dir/ssh-sk-helper"
			"sk-dummy.so=$seed_dir/sk-dummy.so"
		)
	fi
fi
touch "$seed_dir/omarchy-privilege-lab-$suite"
seed="$build/seed/$suite.iso"
if [[ $suite == install-prepare ]]; then
    xorriso -as mkisofs -quiet -graft-points -volid cidata -joliet -rock -output "$seed" \
        "meta-data=$seed_dir/meta-data" "user-data=$seed_dir/user-data" \
        "candidate=$seed_dir/candidate" \
        "candidate-manifest.sha256=$seed_dir/candidate-manifest.sha256" \
        "install-prepare-guest.sh=$seed_dir/install-prepare-guest.sh" \
        "install-prepare-source.sha256=$seed_dir/install-prepare-source.sha256" \
        "install-prepare-seed.sha256=$seed_dir/install-prepare-seed.sha256" \
        "omarchy-privilege-lab-$suite=$seed_dir/omarchy-privilege-lab-$suite"
elif [[ $suite == install-image ]]; then
    xorriso -as mkisofs -quiet -graft-points -volid cidata -joliet -rock -output "$seed" \
        "meta-data=$seed_dir/meta-data" "user-data=$seed_dir/user-data" \
        "candidate=$seed_dir/candidate" \
        "candidate-manifest.sha256=$seed_dir/candidate-manifest.sha256" \
        "install-image-guest.sh=$seed_dir/install-image-guest.sh" \
        "install-image-fixture.py=$seed_dir/install-image-fixture.py" \
        "install-image-source.sha256=$seed_dir/install-image-source.sha256" \
        "install-image-seed.sha256=$seed_dir/install-image-seed.sha256" \
        "omarchy-privilege-lab-$suite=$seed_dir/omarchy-privilege-lab-$suite"
elif [[ $suite == install-enroll ]]; then
    xorriso -as mkisofs -quiet -graft-points -volid cidata -joliet -rock -output "$seed" \
        "meta-data=$seed_dir/meta-data" "user-data=$seed_dir/user-data" \
        "candidate=$seed_dir/candidate" \
        "candidate-manifest.sha256=$seed_dir/candidate-manifest.sha256" \
        "install-enroll-guest.sh=$seed_dir/install-enroll-guest.sh" \
        "install-enroll-fixture.py=$seed_dir/install-enroll-fixture.py" \
        "install-image-fixture.py=$seed_dir/install-image-fixture.py" \
        "install-enroll-source.sha256=$seed_dir/install-enroll-source.sha256" \
        "install-enroll-seed.sha256=$seed_dir/install-enroll-seed.sha256" \
        "omarchy-privilege-lab-$suite=$seed_dir/omarchy-privilege-lab-$suite"
elif [[ $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    xorriso -as mkisofs -quiet -graft-points -volid cidata -joliet -rock -output "$seed" \
        "meta-data=$seed_dir/meta-data" "user-data=$seed_dir/user-data" \
        "candidate=$seed_dir/candidate" \
        "candidate-manifest.sha256=$seed_dir/candidate-manifest.sha256" \
        "${install_disable_seed_inputs[@]}" \
        "${activation_handoff_seed_inputs[@]}" \
        "install-activate-guest.sh=$seed_dir/install-activate-guest.sh" \
        "install-activate-diagnostic-guest.sh=$seed_dir/install-activate-diagnostic-guest.sh" \
        "install-activate-fixture.py=$seed_dir/install-activate-fixture.py" \
        "install-enroll-guest.sh=$seed_dir/install-enroll-guest.sh" \
        "install-enroll-fixture.py=$seed_dir/install-enroll-fixture.py" \
        "install_enroll_fixture.py=$seed_dir/install_enroll_fixture.py" \
        "install-image-fixture.py=$seed_dir/install-image-fixture.py" \
        "$suite-source.sha256=$seed_dir/$suite-source.sha256" \
        "$suite-seed.sha256=$seed_dir/$suite-seed.sha256" \
        "omarchy-privilege-lab-$suite=$seed_dir/omarchy-privilege-lab-$suite"
elif [[ $suite == crypto ]]; then
    xorriso -as mkisofs -quiet -graft-points -volid cidata -joliet -rock -output "$seed" \
        "meta-data=$seed_dir/meta-data" "user-data=$seed_dir/user-data" \
        "repository=$seed_dir/repository" "openssh-10.6p1=$seed_dir/openssh-10.6p1" \
        "guest-run.sh=$seed_dir/guest-run.sh" \
        "crypto-source.sha256=$seed_dir/crypto-source.sha256" \
        "crypto-seed.sha256=$seed_dir/crypto-seed.sha256" \
        "omarchy-privilege-lab-$suite=$seed_dir/omarchy-privilege-lab-$suite"
else
    policy_inputs=()
    if [[ $suite == policy ]]; then
        policy_inputs=("$seed_dir/policy-suite" "$seed_dir/policy-transition" "$seed_dir/pending-auth-agent" "$seed_dir/guest-run.sh" "$seed_dir/policy-source.sha256" "$seed_dir/policy-seed.sha256")
    elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        local_inputs=("$seed_dir/guest-run.sh" "$seed_dir/$suite-source.sha256" "$seed_dir/$suite-seed.sha256")
        if [[ $suite == scope-attacks ]]; then
            local_inputs+=("$seed_dir/scope-suite")
        elif [[ $suite == interactive-scope ]]; then
            for path in "${interactive_scope_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == recovery-scope ]]; then
            local_inputs+=("$seed_dir/recovery-scope-suite")
        elif [[ $suite == authority-callbacks ]]; then
            local_inputs+=("$seed_dir/authority-suite" "$seed_dir/callback-suite")
        elif [[ $suite == authority-admission ]]; then
            local_inputs+=("$seed_dir/scope-suite" "$seed_dir/root-scoped-relay" "$seed_dir/authority-suite" \
                "$seed_dir/requester-origin-proof-test" "$seed_dir/policy-suite" \
                "$seed_dir/policy-transition" "$seed_dir/admission-public-blob" \
                "$seed_dir/production-verifier" "$seed_dir/production-broker-signer" \
                "$seed_dir/production-manifest.json" "$seed_dir/production-artifacts.sha256" \
                "$seed_dir/proof-signer" "$seed_dir/proof-manifest.json" \
                "$seed_dir/proof-artifacts.sha256" "$seed_dir/ssh-keygen" \
                "$seed_dir/ssh-sk-helper" "$seed_dir/sk-dummy.so" \
                "$seed_dir/authority-one-sign" "$seed_dir/authority-one-askpass")
        elif [[ $suite == authority-seat-death ]]; then
            for path in "${seat_death_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == authority-reverse ]]; then
            for path in "${reverse_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == authority-multiple ]]; then
            for path in "${multiple_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == authority-seat-loss ]]; then
            for path in "${seat_loss_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == authority-timing ]]; then
            for path in "${timing_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        elif [[ $suite == authority-lifecycle ]]; then
            for path in "${lifecycle_seed_paths[@]}"; do
                if [[ $path != guest-run.sh ]]; then local_inputs+=("$seed_dir/$path"); fi
            done
        else
            local_inputs+=("$seed_dir/scope-suite" "$seed_dir/outcomes-test"
                "$seed_dir/requester-submissions-test" "$seed_dir/requester-status-proof-test")
        fi
        if [[ $suite == authority || $suite == authority-one ]]; then
            for path in "${authority_seed_paths[@]}"; do
                if [[ $path != guest-run.sh && $path != scope-suite && $path != outcomes-test && $path != requester-submissions-test && $path != requester-status-proof-test ]]; then
                    local_inputs+=("$seed_dir/$path")
                fi
            done
        fi
        policy_inputs=("${local_inputs[@]}")
    fi
    xorriso -as mkisofs -quiet -volid cidata -joliet -rock -output "$seed" "$seed_dir/meta-data" \
        "$seed_dir/user-data" "${policy_inputs[@]}" "$seed_dir/omarchy-privilege-lab-$suite"
fi
if [[ $suite == install-prepare ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-prepare-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" || {
        printf 'install-prepare input or seed changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
elif [[ $suite == install-image ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-image-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" || {
        printf 'install-image input or seed changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
elif [[ $suite == install-enroll ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-enroll-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" || {
        printf 'install-enroll input or seed changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
elif [[ $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" || {
        printf 'install-activate input or seed changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
elif [[ $suite == policy ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf 'policy input changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
fi
if [[ $suite == crypto ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs crypto "$repo" "$input_manifest" &&
        lab_verify_seed crypto "$seed_dir" "$seed_dir/crypto-seed.sha256" &&
        lab_verify_staged crypto "$input_manifest" "$seed_dir" || {
        printf 'crypto input changed before guest boot; refusing stale proof\n' >&2
        exit 70
    }
fi
if [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    seed_iso_hash=$(sha256sum "$seed" | awk '{print $1}')
    lab_verify_inputs "$suite" "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || {
        printf '%s input changed before guest boot; refusing stale proof\n' "$suite" >&2
        exit 70
    }
fi

serial="$build/serial/$suite.log"
: >"$serial"
accel=(-accel "tcg,thread=multi")
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=(-accel kvm)
fi
verify_proof_inputs() {
    if [[ $suite == install-prepare ]]; then
        lab_verify_inputs "$suite" "$repo" "$input_manifest" || return 1
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-prepare-seed.sha256" || return 1
    elif [[ $suite == install-image ]]; then
        lab_verify_inputs "$suite" "$repo" "$input_manifest" || return 1
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-image-seed.sha256" || return 1
    elif [[ $suite == install-enroll ]]; then
        lab_verify_inputs "$suite" "$repo" "$input_manifest" || return 1
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-enroll-seed.sha256" || return 1
    elif [[ $suite == install-activate || $suite == install-disable || $suite == install-activate-diagnostic || $suite == activation-handoff-* ]]; then
        lab_verify_inputs "$suite" "$repo" "$input_manifest" || return 1
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256" || return 1
    elif [[ $suite == policy ]]; then
        policy_verify_inputs "$repo" "$input_manifest" || return 1
        policy_verify_seed "$seed_dir" "$seed_dir/policy-seed.sha256" || return 1
    elif [[ $suite == crypto ]]; then
        lab_verify_inputs crypto "$repo" "$input_manifest" || return 1
        lab_verify_seed crypto "$seed_dir" "$seed_dir/crypto-seed.sha256" || return 1
    elif [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        lab_verify_inputs "$suite" "$repo" "$input_manifest" || return 1
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256" || return 1
        if [[ $suite == authority || $suite == authority-one || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
            lab_verify_task4_production "$repo" review24-production || return 1
        fi
    else
        return 0
    fi
    test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" || return 1
    lab_verify_staged "$suite" "$input_manifest" "$seed_dir" || return 1
    test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || return 1
}
boot_proof() {
    local serial=$1
    if ! verify_proof_inputs; then
        printf '%s frozen proof input changed before guest boot\n' "$suite" >&2
        exit 70
    fi
    timeout --foreground 600 qemu-system-x86_64 -machine q35,usb=off -smbios type=1,manufacturer=Omarchy,product=PrivilegeLab,serial=omarchy-privilege-lab-v1 "${accel[@]}" -m 4096 -smp 2 -display none -monitor none -no-reboot -serial "file:$serial" -drive "file=$guest_root_disk,format=qcow2,if=none,id=lab_root" -device virtio-blk-pci,drive=lab_root,bootindex=0 -drive "file=$guest_data_disk,format=qcow2,if=none,id=lab_data" -device virtio-blk-pci,drive=lab_data,serial=omarchy-lab-data -drive "file=$seed,format=raw,media=cdrom,readonly=on" -nic none
    if ! verify_proof_inputs; then
        printf '%s frozen proof input changed during guest boot\n' "$suite" >&2
        exit 70
    fi
}
guest_disk_dir=$(mktemp --directory "$build/images/proof-$suite.XXXXXX")
trap 'rm -rf -- "$seed_dir" "$guest_disk_dir"' EXIT
guest_root_disk="$guest_disk_dir/root.qcow2"
guest_data_disk="$guest_disk_dir/data.qcow2"
private_qemu_img="$build/tools/qemu-img-11.1.2-1/usr/bin/qemu-img"
"$private_qemu_img" create -q -f qcow2 -F qcow2 \
    -b "$build/images/privilege-lab-overlay.qcow2" "$guest_root_disk"
"$private_qemu_img" create -q -f qcow2 -F raw \
    -b "$build/images/privilege-lab-data.raw" "$guest_data_disk"
boot_proof "$serial"
if [[ $suite == install-disable ]]; then
    for marker in \
        'guest_var_lib_hardlink_probe passed' \
        'bad_candidate_hash_refused_without_publication passed' \
        'initial_activation_starts_broker_and_seat passed' \
        'explicit_disable_closes_services_and_publishes_disabled passed' \
        'install-disable stage1 passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-disable first boot did not prove required phase: %s\n' "$marker" >&2
            exit 70
        fi
    done
    reboot_serial="$build/serial/install-disable-after-reboot.log"
    : >"$reboot_serial"
    boot_proof "$reboot_serial"
    cat "$reboot_serial" >>"$serial"
    if [[ $(marker_count "$reboot_serial" 'postboot_rebind_reboot_requested') -eq 1 ]]; then
        enabled_reboot_serial="$build/serial/install-disable-after-enabled-reboot.log"
        : >"$enabled_reboot_serial"
        boot_proof "$enabled_reboot_serial"
        cat "$enabled_reboot_serial" >>"$serial"
    fi
    for marker in \
        'postboot_rebind_from_disabled_enables passed' \
        'postboot_enabled_reboot_guard_maintenance_keeps_local_dispatch passed' \
        'postboot_rebind_after_enabled_reboot passed' \
        'postboot_refresh_rebuilds_profile_and_stays_enabled passed' \
        'postboot_refresh_unchanged_is_a_no_op passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-disable reboot and rebind did not prove required phase: %s\n' "$marker" >&2
            exit 70
        fi
    done
fi
if [[ $suite == install-activate-diagnostic ]]; then
    printf 'install-activate-diagnostic completed without acceptance report; inspect %s\n' "$serial" >&2
    exit 71
fi
if [[ $suite == policy ]] && grep -q 'OMARCHY_PRIVILEGE_LAB policy reboot_required' "$serial"; then
    reboot_serial="$build/serial/policy-after-reboot.log"
    : >"$reboot_serial"
    boot_proof "$reboot_serial"
    cat "$reboot_serial" >>"$serial"
fi

setuid=false
isolation=false
verity=false
if [[ $suite == bootstrap ]]; then
    if grep -q 'OMARCHY_PRIVILEGE_LAB real_setuid_transition passed' "$serial"; then setuid=true; fi
    if grep -q 'OMARCHY_PRIVILEGE_LAB no_host_directory_or_usb passed' "$serial"; then isolation=true; fi
    if grep -q 'OMARCHY_PRIVILEGE_LAB guest_fs_verity_capable passed' "$serial"; then verity=true; fi
fi
passed=false
if [[ $setuid == true && $isolation == true && $verity == true ]]; then passed=true; fi
image_hash=$(sha256sum "$build/images/$(awk -F ' = ' '$1 == "filename" { print substr($2, 2, length($2)-2) }' "$lab/image.lock")" | awk '{print $1}')
test "$source_hash" = "$(sha256sum "$lab/guest-run.sh" | awk '{print $1}')" || {
    printf 'guest source changed during proof; report not accepted\n' >&2
    exit 70
}
qemu_hash=$(sha256sum "$(command -v qemu-system-x86_64)" | awk '{print $1}')
qemu_package_hash=$(sha256sum "$build/downloads/qemu-img-11.1.2-1-x86_64.pkg.tar.zst" | awk '{print $1}')
package_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
package_signer=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB package_signer \([0-9A-F]\{40\}\).*/\1/p' "$build/serial/prepare.log" | head -n 1)
if [[ $suite == activation-handoff-* ]]; then
    verify_proof_inputs || exit 70
    cmp -- "$input_manifest" "$build/reports/$suite-inputs.sha256"
    cmp -- "$seed_dir/$suite-seed.sha256" "$build/reports/$suite-seed.sha256"
    cmp -- "$seed_dir/candidate/manifest.json" "$build/reports/$suite-candidate.json"
    handoff_checks=(captured_enrolled_live_sources_equal production_prepare closed_witness_pending enabled_stays_closed)
    case $suite in
        activation-handoff-success) handoff_checks+=(root_peer_success sequential_duplicate) ;;
        activation-handoff-root) handoff_checks+=(drift_root) ;;
        activation-handoff-public) handoff_checks+=(drift_public) ;;
        activation-handoff-authority) handoff_checks+=(drift_authority) ;;
        activation-handoff-send-failure) handoff_checks+=(send_failure_native_recovery) ;;
	activation-handoff-launcher)
		handoff_checks+=(
			root_peer_success
			sequential_duplicate
			active_ledger_loaded_active_instance
			active_ledger_runtime_eligibility_captured
			active_ledger_actual_route_bound
			active_ledger_prepared_before_challenge
			active_ledger_authenticating_before_first_poll
			active_ledger_settled_after_polkit_receipt
			active_ledger_truthful_finished_zero
			active_ledger_disposable_guest_compatibility_limited
			launcher_store_owner_fenced
		)
		;;
    esac
    handoff_passed=true
    handoff_json=''
    for check in "${handoff_checks[@]}"; do
        value=false
        if [[ $(guest_record_count "$serial" "handoff_check $check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then handoff_passed=false; fi
        if [[ -n $handoff_json ]]; then handoff_json+=','; fi
        handoff_json+="\"$check\":$value"
    done
    if [[ $(guest_record_count "$serial" "$suite passed") -ne 1 ]]; then handoff_passed=false; fi
    if [[ $(guest_record_count "$serial" "activation_handoff_trusted_case=$suite") -ne 1 ]]; then handoff_passed=false; fi
    observer_log_hash=$(guest_hash_value "$serial" handoff_observer_log_sha256)
    if [[ $observer_log_hash =~ ^[0-9a-f]{64}$ ]]; then
        if activation_handoff_observer_log "$serial" >"$build/reports/$suite-observer.log"; then
            if [[ $observer_log_hash != "$(sha256sum "$build/reports/$suite-observer.log" | awk '{print $1}')" ]]; then handoff_passed=false; fi
        else
            handoff_passed=false
        fi
    else
        handoff_passed=false
    fi
    handoff_limitations='["sequential duplicate only; concurrent handoff serialization unproved","no observation of internal success-send unlock order","no committed jobs created"]'
	native_authority_suite_hash=null
	native_marker_hash=null
	fence_hash=null
	native_marker_lines=null
	handoff_job_scope='{"count":0,"outcome":"not-applicable"}'
	if [[ $suite == activation-handoff-launcher ]]; then
		native_authority_suite_hash=$(awk '$2 == ".privilege-build/native/privilege_authority_suite" { count++; hash = $1 } END { if (count == 1) print "\"" hash "\""; else exit 1 }' "$input_manifest") || exit 70
		handoff_limitations='["disposable_guest_compatibility uses the guest owner/controller compatibility path","root-policy-selected owner handle 0407 is staged and byte-compared before the offline verifier runs","no original-owner or broker-route activation/controller protocol proof","production broker stopped; replacement status-only component host; public production dispatch unavailable"]'
		handoff_job_scope='{"count":null,"outcome":"unverified"}'
		launcher_trusted_checks=false
		launcher_native_evidence=false
		launcher_fence_evidence=false
		if [[ $handoff_passed == true ]]; then launcher_trusted_checks=true; fi
		launcher_evidence_tmp=$(mktemp "$build/reports/.activation-handoff-launcher-native-markers.XXXXXXXX")
		if activation_handoff_launcher_evidence "$serial" >"$launcher_evidence_tmp" && activation_handoff_verify_launcher_evidence "$launcher_evidence_tmp"; then
			mv -- "$launcher_evidence_tmp" "$build/reports/$suite-native-markers.log"
			if native_marker_hash=$(sha256sum -- "$build/reports/$suite-native-markers.log" | awk '{print "\"" $1 "\""}'); then
				native_marker_lines=14
				launcher_native_evidence=true
			else
				handoff_passed=false
			fi
		else
			rm -f -- "$launcher_evidence_tmp"
			handoff_passed=false
		fi
		launcher_fence_tmp=$(mktemp "$build/reports/.activation-handoff-launcher-fence.XXXXXXXX")
		if activation_handoff_launcher_fence_evidence "$serial" >"$launcher_fence_tmp" && activation_handoff_verify_launcher_fence "$launcher_fence_tmp"; then
			mv -- "$launcher_fence_tmp" "$build/reports/$suite-fence.log"
			if fence_hash=$(sha256sum -- "$build/reports/$suite-fence.log" | awk '{print "\"" $1 "\""}'); then
				launcher_fence_evidence=true
			else
				handoff_passed=false
			fi
		else
			rm -f -- "$launcher_fence_tmp"
			handoff_passed=false
		fi
		handoff_job_scope=$(launcher_verified_job_scope "$launcher_trusted_checks" "$launcher_native_evidence" "$launcher_fence_evidence") || exit 70
	fi
	printf '{"version":1,"passed":%s,"checks":{%s},"new_job_scope":%s,"evidence":{"source_manifest_sha256":"%s","seed_manifest_sha256":"%s","seed_iso_sha256":"%s","candidate_manifest_sha256":"%s","image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","polkit_package_sha256":"%s","polkit_package_signature_status":"verified","polkit_package_signer":"%s","observer_log_sha256":"%s","native_authority_suite_sha256":%s,"native_marker_sha256":%s,"native_marker_lines":%s,"fence_sha256":%s},"limitations":%s}\n' \
		"$handoff_passed" "$handoff_json" "$handoff_job_scope" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" \
		"$candidate_manifest_hash" "$image_hash" "$source_hash" "$qemu_hash" "$package_hash" "$package_signer" "$observer_log_hash" \
		"$native_authority_suite_hash" "$native_marker_hash" "$native_marker_lines" "$fence_hash" "$handoff_limitations" \
		>"$build/reports/$suite.json"
    [[ $handoff_passed == true ]] || exit 70
    exit 0
fi
if [[ $suite == install-prepare ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-prepare-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'install-prepare input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    install_guest_hash=$(sha256sum "$lab/install-prepare-guest.sh" | awk '{print $1}')
    install_checks=(
        tampered_candidate_refused_no_publication
        candidate_checked_and_staged_read_only
        software_ed25519_identity_is_public_and_idempotent
        policy_collection_is_pending_review_only
        no_live_install_pam_ssh_or_service_changes
        guest_has_no_host_directory_usb_or_network
    )
    install_passed=true
    install_json=''
    for check in "${install_checks[@]}"; do
        value=false
        if [[ $(marker_count "$serial" "$check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then install_passed=false; fi
        if [[ -n $install_json ]]; then install_json+=','; fi
        install_json+="\"$check\":$value"
    done
    for marker in \
        "install_prepare_source_manifest_sha256=$install_guest_hash" \
        "install_prepare_seed_manifest_sha256=$seed_manifest_hash" \
        "install_prepare_candidate_manifest_sha256=$candidate_manifest_hash" \
        'install-prepare passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-prepare guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    staged_tree_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB staged_candidate_tree_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    identity_facts_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB identity_public_facts_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    policy_inventory_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB policy_pending_review_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    for value in "$staged_tree_hash" "$identity_facts_hash" "$policy_inventory_hash"; do
        [[ $value =~ ^[0-9a-f]{64}$ ]] || {
            printf 'install-prepare public evidence is missing or malformed\n' >&2
            exit 70
        }
    done
    install_outcome=failed
    if [[ $install_passed == true ]]; then install_outcome=passed; fi
    cp -- "$input_manifest" "$build/reports/install-prepare-inputs.sha256"
    cp -- "$seed_dir/install-prepare-seed.sha256" "$build/reports/install-prepare-seed.sha256"
    chmod 0400 "$build/reports/install-prepare-inputs.sha256" "$build/reports/install-prepare-seed.sha256"
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"install-prepare","request_id":"install-prepare-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","install_prepare_source_manifest_sha256":"%s","install_prepare_seed_manifest_sha256":"%s","install_prepare_seed_iso_sha256":"%s","install_prepare_candidate_manifest_sha256":"%s","install_prepare_staged_tree_sha256":"%s","install_prepare_identity_public_facts_sha256":"%s","install_prepare_policy_pending_review_sha256":"%s"}}\n' "$install_passed" "$install_json" "$install_outcome" "$image_hash" "$install_guest_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$candidate_manifest_hash" "$staged_tree_hash" "$identity_facts_hash" "$policy_inventory_hash" >"$build/reports/install-prepare.json"
    if [[ $install_passed != true ]]; then
        printf 'install-prepare proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
elif [[ $suite == install-enroll ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-enroll-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'install-enroll input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    install_guest_hash=$(sha256sum "$lab/install-enroll-guest.sh" | awk '{print $1}')
    fixture_hash=$(sha256sum "$lab/install-enroll-fixture.py" | awk '{print $1}')
    install_checks=(
        guest_var_lib_hardlink_probe
        bad_candidate_hash_refused_without_publication
        fixed_paths_bound_private_and_profile_verity_preserved
        no_overwrite_and_maintenance_until_activation
        no_pam_ssh_or_service_activation
        guest_has_no_host_directory_usb_or_network
    )
    install_passed=true
    install_json=''
    for check in "${install_checks[@]}"; do
        value=false
        if [[ $(marker_count "$serial" "$check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then install_passed=false; fi
        if [[ -n $install_json ]]; then install_json+=','; fi
        install_json+="\"$check\":$value"
    done
    for marker in \
        "install_enroll_source_manifest_sha256=$install_guest_hash" \
        "install_enroll_seed_manifest_sha256=$seed_manifest_hash" \
        "install_enroll_candidate_manifest_sha256=$candidate_manifest_hash" \
        'install-enroll passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-enroll guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    plan_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_enroll_plan_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_id_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_enroll_profile_id_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_manifest_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_enroll_profile_manifest_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    for value in "$plan_hash" "$profile_id_hash" "$profile_manifest_hash"; do
        [[ $value =~ ^[0-9a-f]{64}$ ]] || {
            printf 'install-enroll public evidence is missing or malformed\n' >&2
            exit 70
        }
    done
    install_outcome=failed
    if [[ $install_passed == true ]]; then install_outcome=passed; fi
    cp -- "$input_manifest" "$build/reports/install-enroll-inputs.sha256"
    cp -- "$seed_dir/install-enroll-seed.sha256" "$build/reports/install-enroll-seed.sha256"
    chmod 0400 "$build/reports/install-enroll-inputs.sha256" "$build/reports/install-enroll-seed.sha256"
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"install-enroll","request_id":"install-enroll-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","install_enroll_source_manifest_sha256":"%s","install_enroll_seed_manifest_sha256":"%s","install_enroll_seed_iso_sha256":"%s","install_enroll_candidate_manifest_sha256":"%s","install_enroll_fixture_sha256":"%s","install_enroll_plan_sha256":"%s","install_enroll_profile_id_sha256":"%s","install_enroll_profile_manifest_sha256":"%s"}}\n' "$install_passed" "$install_json" "$install_outcome" "$image_hash" "$install_guest_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$candidate_manifest_hash" "$fixture_hash" "$plan_hash" "$profile_id_hash" "$profile_manifest_hash" >"$build/reports/install-enroll.json"
    if [[ $install_passed != true ]]; then
        printf 'install-enroll proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
elif [[ $suite == install-disable ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-disable-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'install-disable input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    install_guest_hash=$(sha256sum "$lab/install-disable-guest.sh" | awk '{print $1}')
    fixture_hash=$(sha256sum "$lab/install-activate-fixture.py" | awk '{print $1}')
    install_checks=(
        guest_var_lib_hardlink_probe
        bad_candidate_hash_refused_without_publication
        initial_activation_starts_broker_and_seat
        explicit_disable_closes_services_and_publishes_disabled
        postboot_kernel_boot_id_differs
        postboot_guard_keeps_disabled_and_services_manual
        postboot_local_classification_for_uid1000
        guest_has_no_host_directory_usb_or_network
    )
    install_passed=true
    install_json=''
    for check in "${install_checks[@]}"; do
        expected_markers=1
        if [[ $check == guest_has_no_host_directory_usb_or_network ]]; then
            expected_markers=2
        fi
        value=false
        if [[ $(marker_count "$serial" "$check passed") -eq $expected_markers ]]; then value=true; fi
        if [[ $value != true ]]; then install_passed=false; fi
        if [[ -n $install_json ]]; then install_json+=','; fi
        install_json+="\"$check\":$value"
    done
    for marker in \
        "install_disable_source_manifest_sha256=$install_guest_hash" \
        "install_disable_seed_manifest_sha256=$seed_manifest_hash" \
        "install_disable_candidate_manifest_sha256=$candidate_manifest_hash" \
        "install_disable_wrapper_manifest_sha256=$wrapper_manifest_hash" \
        'install-disable stage1 passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-disable guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    plan_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_disable_plan_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_id_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_disable_profile_id_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_manifest_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_disable_profile_manifest_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    for value in "$plan_hash" "$profile_id_hash" "$profile_manifest_hash"; do
        [[ $value =~ ^[0-9a-f]{64}$ ]] || {
            printf 'install-disable public evidence is missing or malformed\n' >&2
            exit 70
        }
    done
    install_outcome=failed
    if [[ $install_passed == true ]]; then install_outcome=passed; fi
    cp -- "$input_manifest" "$build/reports/install-disable-inputs.sha256"
    cp -- "$seed_dir/install-disable-seed.sha256" "$build/reports/install-disable-seed.sha256"
    chmod 0400 "$build/reports/install-disable-inputs.sha256" "$build/reports/install-disable-seed.sha256"
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"install-disable","request_id":"install-disable-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","install_disable_source_manifest_sha256":"%s","install_disable_seed_manifest_sha256":"%s","install_disable_seed_iso_sha256":"%s","install_disable_candidate_manifest_sha256":"%s","install_disable_wrapper_manifest_sha256":"%s","install_disable_fixture_sha256":"%s","install_disable_plan_sha256":"%s","install_disable_profile_id_sha256":"%s","install_disable_profile_manifest_sha256":"%s"}}\n' "$install_passed" "$install_json" "$install_outcome" "$image_hash" "$install_guest_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$candidate_manifest_hash" "$wrapper_manifest_hash" "$fixture_hash" "$plan_hash" "$profile_id_hash" "$profile_manifest_hash" >"$build/reports/install-disable.json"
    if [[ $install_passed != true ]]; then
        printf 'install-disable proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
elif [[ $suite == install-activate ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-activate-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'install-activate input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    install_guest_hash=$(sha256sum "$lab/install-activate-guest.sh" | awk '{print $1}')
    fixture_hash=$(sha256sum "$lab/install-activate-fixture.py" | awk '{print $1}')
    install_checks=(
        guest_var_lib_hardlink_probe
        bad_candidate_hash_refused_without_publication
        initial_activation_starts_broker_and_seat
        root_broker_control_closed_with_zero_jobs
        maintenance_stops_seat_and_preserves_broker
        guest_has_no_host_directory_usb_or_network
    )
    install_passed=true
    install_json=''
    for check in "${install_checks[@]}"; do
        value=false
        if [[ $(marker_count "$serial" "$check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then install_passed=false; fi
        if [[ -n $install_json ]]; then install_json+=','; fi
        install_json+="\"$check\":$value"
    done
    for marker in \
        "install_activate_source_manifest_sha256=$install_guest_hash" \
        "install_activate_seed_manifest_sha256=$seed_manifest_hash" \
        "install_activate_candidate_manifest_sha256=$candidate_manifest_hash" \
        'install-activate passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-activate guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    plan_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_activate_plan_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_id_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_activate_profile_id_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    profile_manifest_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_activate_profile_manifest_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    for value in "$plan_hash" "$profile_id_hash" "$profile_manifest_hash"; do
        [[ $value =~ ^[0-9a-f]{64}$ ]] || {
            printf 'install-activate public evidence is missing or malformed\n' >&2
            exit 70
        }
    done
    install_outcome=failed
    if [[ $install_passed == true ]]; then install_outcome=passed; fi
    cp -- "$input_manifest" "$build/reports/install-activate-inputs.sha256"
    cp -- "$seed_dir/install-activate-seed.sha256" "$build/reports/install-activate-seed.sha256"
    chmod 0400 "$build/reports/install-activate-inputs.sha256" "$build/reports/install-activate-seed.sha256"
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"install-activate","request_id":"install-activate-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","install_activate_source_manifest_sha256":"%s","install_activate_seed_manifest_sha256":"%s","install_activate_seed_iso_sha256":"%s","install_activate_candidate_manifest_sha256":"%s","install_activate_fixture_sha256":"%s","install_activate_plan_sha256":"%s","install_activate_profile_id_sha256":"%s","install_activate_profile_manifest_sha256":"%s"}}\n' "$install_passed" "$install_json" "$install_outcome" "$image_hash" "$install_guest_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$candidate_manifest_hash" "$fixture_hash" "$plan_hash" "$profile_id_hash" "$profile_manifest_hash" >"$build/reports/install-activate.json"
    if [[ $install_passed != true ]]; then
        printf 'install-activate proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
elif [[ $suite == install-image ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed "$suite" "$seed_dir" "$seed_dir/install-image-seed.sha256" &&
        lab_verify_staged "$suite" "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'install-image input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    install_guest_hash=$(sha256sum "$lab/install-image-guest.sh" | awk '{print $1}')
    install_fixture_hash=$(sha256sum "$lab/install-image-fixture.py" | awk '{print $1}')
    install_checks=(
        reviewed_fixture_inventory_and_source_bound
        generic_defaults_and_all_javascript_fixture_reviewed
        real_squashfs_fsverity_and_native_profile_match
        tampered_inventory_and_unsupported_review_refused
        pending_profile_not_activated_and_live_state_unchanged
        guest_has_no_host_directory_usb_or_network
    )
    install_passed=true
    install_json=''
    for check in "${install_checks[@]}"; do
        value=false
        if [[ $(marker_count "$serial" "$check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then install_passed=false; fi
        if [[ -n $install_json ]]; then install_json+=','; fi
        install_json+="\"$check\":$value"
    done
    for marker in \
        "install_image_source_manifest_sha256=$install_guest_hash" \
        "install_image_seed_manifest_sha256=$seed_manifest_hash" \
        "install_image_candidate_manifest_sha256=$candidate_manifest_hash" \
        "install_image_fixture_script_sha256=$install_fixture_hash" \
        'install-image passed'; do
        if [[ $(marker_count "$serial" "$marker") -ne 1 ]]; then
            printf 'install-image guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    native_profile_id_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_image_native_profile_id_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    verity_measurement_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_image_fsverity_measurement_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    image_manifest_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_image_manifest_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    collected_source_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_image_collected_source_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    fixture_review_hash=$(sed -n 's/.*OMARCHY_PRIVILEGE_LAB install_image_fixture_review_sha256=\([0-9a-f]\{64\}\).*/\1/p' "$serial")
    for value in "$collected_source_hash" "$fixture_review_hash" "$native_profile_id_hash" "$verity_measurement_hash" "$image_manifest_hash"; do
        [[ $value =~ ^[0-9a-f]{64}$ ]] || {
            printf 'install-image public evidence is missing or malformed\n' >&2
            exit 70
        }
    done
    install_outcome=failed
    if [[ $install_passed == true ]]; then install_outcome=passed; fi
    cp -- "$input_manifest" "$build/reports/install-image-inputs.sha256"
    cp -- "$seed_dir/install-image-seed.sha256" "$build/reports/install-image-seed.sha256"
    chmod 0400 "$build/reports/install-image-inputs.sha256" "$build/reports/install-image-seed.sha256"
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"install-image","request_id":"install-image-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","install_image_source_manifest_sha256":"%s","install_image_seed_manifest_sha256":"%s","install_image_seed_iso_sha256":"%s","install_image_candidate_manifest_sha256":"%s","install_image_fixture_script_sha256":"%s","install_image_collected_source_sha256":"%s","install_image_fixture_review_sha256":"%s","install_image_native_profile_id_sha256":"%s","install_image_fsverity_measurement_sha256":"%s","install_image_manifest_sha256":"%s"}}\n' "$install_passed" "$install_json" "$install_outcome" "$image_hash" "$install_guest_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$candidate_manifest_hash" "$install_fixture_hash" "$collected_source_hash" "$fixture_review_hash" "$native_profile_id_hash" "$verity_measurement_hash" "$image_manifest_hash" >"$build/reports/install-image.json"
    if [[ $install_passed != true ]]; then
        printf 'install-image proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
elif [[ $suite == policy ]]; then
    policy_verify_inputs "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" \
        && policy_verify_seed "$seed_dir" "$seed_dir/policy-seed.sha256" \
        && lab_verify_staged policy "$input_manifest" "$seed_dir" \
        && test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'policy input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    for marker in "policy_source_manifest_sha256=$input_hash" "policy_seed_manifest_sha256=$seed_manifest_hash"; do
        if [[ $(grep -c "OMARCHY_PRIVILEGE_LAB $marker" "$serial") -ne 2 ]]; then
            printf 'policy guest did not verify expected seed identity: %s\n' "$marker" >&2
            exit 70
        fi
    done
    if [[ $(grep -c 'OMARCHY_PRIVILEGE_LAB policy_seed_installed_verified' "$serial") -ne 2 ]]; then
        printf 'policy guest did not verify installed artifacts on both boots\n' >&2
        exit 70
    fi
    cp -- "$input_manifest" "$build/reports/policy-inputs.sha256"
    cp -- "$seed_dir/policy-seed.sha256" "$build/reports/policy-seed.sha256"
    chmod 0400 "$build/reports/policy-inputs.sha256" "$build/reports/policy-seed.sha256"
fi
if [[ $suite == crypto ]]; then
    lab_verify_inputs crypto "$repo" "$input_manifest" &&
        test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" &&
        lab_verify_seed crypto "$seed_dir" "$seed_dir/crypto-seed.sha256" &&
        lab_verify_staged crypto "$input_manifest" "$seed_dir" &&
        test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf 'crypto input or seed changed during proof; report not accepted\n' >&2
        exit 70
    }
    for marker in "crypto_source_manifest_sha256=$input_hash" \
        "crypto_seed_manifest_sha256=$seed_manifest_hash" \
        crypto_seed_installed_verified crypto_seed_installed_reverified \
        crypto_assertion_relay_begin 'crypto passed'; do
        if [[ $(guest_record_count "$serial" "$marker") -ne 1 ]]; then
            printf 'crypto guest did not attest expected record: %s\n' "$marker" >&2
            exit 70
        fi
    done
    cp -- "$input_manifest" "$build/reports/crypto-inputs.sha256"
    cp -- "$seed_dir/crypto-seed.sha256" "$build/reports/crypto-seed.sha256"
    chmod 0400 "$build/reports/crypto-inputs.sha256" "$build/reports/crypto-seed.sha256"
fi
if [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    lab_verify_inputs "$suite" "$repo" "$input_manifest" && test "$input_hash" = "$(sha256sum "$input_manifest" | awk '{print $1}')" \
        && lab_verify_seed "$suite" "$seed_dir" "$seed_dir/$suite-seed.sha256" \
        && lab_verify_staged "$suite" "$input_manifest" "$seed_dir" \
        && test "$seed_iso_hash" = "$(sha256sum "$seed" | awk '{print $1}')" || {
        printf '%s input or seed changed during proof; report not accepted\n' "$suite" >&2
        exit 70
    }
    for marker in "${evidence_prefix}_source_manifest_sha256=$input_hash" "${evidence_prefix}_seed_manifest_sha256=$seed_manifest_hash" "${evidence_prefix}_seed_installed_verified" "${evidence_prefix}_seed_installed_reverified" "$suite passed"; do
        count=$(marker_count "$serial" "$marker")
        if [[ $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse || $suite == scope-attacks ]]; then
            count=$(guest_record_count "$serial" "$marker")
        fi
        if [[ $count -ne 1 ]]; then
            printf '%s guest did not verify expected seed identity: %s\n' "$suite" "$marker" >&2
            exit 70
        fi
    done
    cp -- "$input_manifest" "$build/reports/$suite-inputs.sha256"
    cp -- "$seed_dir/$suite-seed.sha256" "$build/reports/$suite-seed.sha256"
    chmod 0400 "$build/reports/$suite-inputs.sha256" "$build/reports/$suite-seed.sha256"
fi
outcome=failed
if [[ $passed == true ]]; then outcome=passed; fi
if [[ $suite == bootstrap ]]; then
    printf '{"version":1,"passed":%s,"checks":{"real_setuid_transition":%s,"no_host_directory_or_usb":%s,"guest_fs_verity_capable":%s},"events":[{"phase":"bootstrap","request_id":"bootstrap-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s"}}\n' "$passed" "$setuid" "$isolation" "$verity" "$outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" >"$build/reports/bootstrap.json"
    if [[ $passed != true ]]; then
        printf 'bootstrap proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
fi

if [[ $suite == crypto ]]; then
    crypto_checks=(
        only_up_and_uv_together_accepted
        invalid_shortened_utf8_before_pin
        enrolled_sk_application_verified
        modified_bound_invocation_refused
        broker_role_and_purpose_separated
        seat_inbox_controller_software_key_vectors
        seat_output_role_software_key_vectors
        proof_provider_manifest_accepted
        production_builtin_provider_is_internal
        production_manifest_rejects_proof_provider
        verifier_never_opens_authenticator
    )
    crypto_passed=true
    crypto_json=''
    for check in "${crypto_checks[@]}"; do
        value=false
        if [[ $(guest_record_count "$serial" "crypto_assertion $check passed") -eq 1 ]]; then value=true; fi
        if [[ $value != true ]]; then crypto_passed=false; fi
        if [[ -n $crypto_json ]]; then crypto_json+=','; fi
        crypto_json+="\"$check\":$value"
    done
    crypto_outcome=failed
    if [[ $crypto_passed == true ]]; then crypto_outcome=passed; fi
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"crypto","request_id":"crypto-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","crypto_source_manifest_sha256":"%s","crypto_seed_manifest_sha256":"%s","crypto_seed_iso_sha256":"%s"}}\n' "$crypto_passed" "$crypto_json" "$crypto_outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" >"$build/reports/crypto.json"
    if [[ $crypto_passed != true ]]; then
        printf 'crypto proof failed; inspect %s\n' "$serial" >&2
        exit 70
    fi
    exit 0
fi

if [[ $suite == scope || $suite == scope-attacks || $suite == authority || $suite == authority-one || $suite == interactive-scope || $suite == recovery-scope || $suite == authority-callbacks || $suite == authority-admission || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
    native_checks=(
        committed_result_never_becomes_not_started
        crash_before_commit_is_unknown
        crash_after_commit_remains_committed
        exec_before_response_remains_committed
        cancel_commit_race_linearized
        missing_or_corrupt_outcome_is_unknown
    )
    if [[ $suite == scope-attacks ]]; then
        native_checks=(
            ptrace_attempt_refused memory_write_attempt_refused
            stale_pidfd_cannot_impersonate_scope
        )
    elif [[ $suite == authority-callbacks ]]; then
        native_checks=(
            non_root_response_sender_rejected uid_zero_response_subject_rejected
            disallowed_identity_rejected cross_job_cookie_rejected
        )
    elif [[ $suite == authority-admission ]]; then
        native_checks=(
            relative_path_refused unsupported_form_refused writable_executable_refused
            writable_ancestor_refused invalid_permissions_refused executable_replacement_refused
            broker_wrong_route_binding_refused broker_wrong_uid_refused
            broker_wrong_cgroup_refused
            broker_legacy_prepare_refused broker_accepts_exact_scoped_kernel_peer
            broker_duplicate_request_refused
            broker_invalid_authority_refused broker_second_pending_job_accepted
            broker_pending_cap_refused broker_fixture_cancels_prepared_request
            broker_fixture_cancels_second_request broker_terminal_pending_request_retires
            broker_target_close_cancels_prepared_request
            v2_unbound_controller_refused
            v2_pap1_receipt_refused_at_commit
            v2_claimed_origin_sidecar_bound_and_pap2_receipt_commits_attested_owner
            broker_route_rpc_open_launch_and_close
            broker_route_rpc_changed_enrolled_public_key_refused_at_admission
            broker_route_rpc_policy_drift_refuses_launch
            broker_route_rpc_policy_drift_refuses_classify
            broker_route_rpc_maintenance_closes_scope
            broker_route_rpc_socket_tamper_refused broker_route_rpc_unauthorized_group_refused
            broker_route_rpc_status_unknown_and_prepare_unavailable
            broker_service_legacy_prepare_refused
            broker_onward_precommit_binds_before_challenge
            broker_scoped_relay_rpc_launches_after_ack
            broker_scoped_relay_rpc_returns_exactly_one_pidfd_and_streams
            broker_scoped_relay_rpc_socket_tamper_refused
            broker_scoped_relay_rpc_close_reaps_unclaimed_relay
            broker_scoped_relay_rpc_expiry_reaps_unclaimed_relay
            broker_scoped_relay_rpc_root_artifact_launches
            broker_target_admission_probe_live_scoped_precommit
            v4_signed_seat_proof_commits_and_finishes_zero
            v4_removed_key_refuses_at_authority_before_verify
            v4_lowered_flag_settles_pending_job_not_started
            controller_invalid_capability_reaps_relay_before_return
            requester_origin_proof_scoped_once
            broker_requester_proof_rpc_success_and_replay_refused
            broker_requester_status_proof_rpc_recovers_after_original_caller_exits
            broker_requester_status_proof_rpc_modified_target_signature_refused
            broker_requester_status_proof_rpc_scoped_requester_refused
            broker_requester_proof_rpc_invalid_policy_refused_before_submission
            requester_origin_proof_root_path
        )
    elif [[ $suite == authority-seat-death ]]; then
        native_checks=(
            seat_death_before_commit_closes_resources
            seat_death_after_commit_closes_resources
            post_commit_cancel_never_promises_nonexecution
        )
    elif [[ $suite == authority-reverse ]]; then
        native_checks=(simultaneous_reverse_routes_no_deadlock)
    elif [[ $suite == authority-multiple ]]; then
        native_checks=(
            two_jobs_one_scope_fresh_ids old_receipt_refused_for_new_job
            second_fresh_approval_required
        )
    elif [[ $suite == authority-seat-loss ]]; then
        native_checks=(seat_lock_before_commit_refuses disconnect_before_commit_refuses)
    elif [[ $suite == authority-timing ]]; then
        native_checks=(cancel_before_commit_is_not_started expiry_before_commit_refuses)
    elif [[ $suite == authority-lifecycle ]]; then
        native_checks=(
            agent_death_has_no_fallback native_denial_preserved
            implicit_authorization_requires_approval
        )
    elif [[ $suite == authority-one ]]; then
        native_checks=(
            root_sender_subject_uid_accepted real_uid_and_environment command_cwd_is_root
            fd9_released_at_command_start target_turn_blocks_then_releases_during_command
            committed_job_polls_pending_while_held_command_runs
            independent_job_progresses_during_committed_execution
            committed_result_never_becomes_not_started
            unrelated_turn_sender_rejected
            mutated_or_reused_approval_refused_before_commit
        )
    elif [[ $suite == interactive-scope ]]; then
        native_checks=(
            interactive_master_pty_refused
            interactive_held_wrong_operation_refused
            interactive_held_mismatched_ack_refused
            interactive_held_expiry_refused
            interactive_replayed_ack_refused
            interactive_released_disconnect_closes_scope
            interactive_s2_tree_reparent_refuses_after_closure
            interactive_silent_slots_expire_before_critical_response
            interactive_kernel_peer
            interactive_factory
            interactive_fair_pils_pila_pilr_exit42
            queued_por_original_owner_submission
            queued_por_cancelled_owner_refused
            queued_por_scope_closed_owner_refused
            queued_por_cgroup_drifted_owner_refused
            queued_por_borrowed_scope_expired_owner_refused
        )
    elif [[ $suite == recovery-scope ]]; then
        native_checks=(recovery_helper_cgroup_contained)
    elif [[ $suite == scope ]]; then
        native_checks+=(
            restart_record_refuses_until_closure child_and_grandchild_remain_remote
            closed_descriptors_remain_remote copied_descriptor_does_not_enroll_sibling
            uid_and_environment_forgery_refused unauthorized_cgroup_migration_refused
            missing_or_wrong_mode_refuses reparented_descendant_remains_remote
            explicit_closure_restores_local broker_unavailable_never_falls_back
            requester_submission_ledger
            requester_status_proof
        )
    else
        native_checks+=(
            root_sender_subject_uid_accepted real_uid_and_environment command_cwd_is_root
            fd9_released_at_command_start target_turn_blocks_then_releases_during_command
            committed_job_polls_pending_while_held_command_runs
            independent_job_progresses_during_committed_execution
            unrelated_turn_sender_rejected
            mutated_or_reused_approval_refused_before_commit
            two_jobs_one_scope_fresh_ids
            old_receipt_refused_for_new_job second_fresh_approval_required
            disallowed_identity_rejected relative_path_refused unsupported_form_refused
            writable_executable_refused writable_ancestor_refused invalid_permissions_refused
            executable_replacement_refused non_root_response_sender_rejected
            uid_zero_response_subject_rejected cross_job_cookie_rejected
            agent_death_has_no_fallback native_denial_preserved
            implicit_authorization_requires_approval ptrace_attempt_refused
            memory_write_attempt_refused pid_reuse_refused cancel_before_commit_is_not_started
            seat_lock_before_commit_refuses disconnect_before_commit_refuses
            expiry_before_commit_refuses simultaneous_reverse_routes_no_deadlock
            seat_death_before_commit_closes_resources seat_death_after_commit_closes_resources
            post_commit_cancel_never_promises_nonexecution
            v2_unbound_controller_refused
        )
    fi
    native_passed=true
    native_json=''
    for check in "${native_checks[@]}"; do
        value=false
        if [[ $check == requester_origin_proof_root_path ]]; then
            # This root-only binary has its own FD3 marker, not authority_suite's assertion marker.
            if [[ $(guest_record_count "$serial" "$check passed") -eq 1 ]]; then
                value=true
            fi
        elif [[ $(native_assertion_count "$serial" "$check passed") -eq 1 ]]; then
            value=true
        fi
        if [[ $value != true ]]; then native_passed=false; fi
        if [[ -n $native_json ]]; then native_json+=','; fi
        native_json+="\"$check\":$value"
    done
    native_outcome=failed
    if [[ $native_passed == true ]]; then native_outcome=passed; fi
    extra_evidence=''
    if [[ $suite == authority || $suite == authority-one || $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
        key_attested_count=$(marker_count "$serial" "${evidence_prefix}_key_attested")
        if [[ $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
            key_attested_count=$(guest_record_count "$serial" "${evidence_prefix}_key_attested")
        fi
        if [[ $key_attested_count -ne 1 ]]; then
            printf '%s guest did not attest generated key\n' "$suite" >&2
            exit 70
        fi
        if [[ $suite == authority-lifecycle || $suite == authority-timing || $suite == authority-seat-loss || $suite == authority-multiple || $suite == authority-seat-death || $suite == authority-reverse ]]; then
            public_key_hash=$(guest_hash_value "$serial" "${evidence_prefix}_public_key_sha256")
        else
            public_key_hash=$(sed -n "s/.*OMARCHY_PRIVILEGE_LAB ${evidence_prefix}_public_key_sha256=\([0-9a-f]\{64\}\)\r\?$/\1/p" "$serial")
        fi
        if [[ ! $public_key_hash =~ ^[0-9a-f]{64}$ ]]; then
            printf '%s guest public key hash is missing or duplicated\n' "$suite" >&2
            exit 70
        fi
        printf -v extra_evidence ',"%s_public_key_sha256":"%s"' "$evidence_prefix" "$public_key_hash"
        if [[ $suite == authority-lifecycle ]]; then
            lifecycle_hashes=()
            for phase in death deny implicit; do
                if [[ $(guest_record_count "$serial" "authority_lifecycle_${phase}_phase_passed") -ne 1 ]]; then
                    printf 'lifecycle phase did not finish: %s\n' "$phase" >&2
                    exit 70
                fi
                profile_hash=$(guest_hash_value "$serial" "authority_lifecycle_${phase}_profile_sha256")
                if [[ ! $profile_hash =~ ^[0-9a-f]{64}$ ]]; then
                    printf 'lifecycle profile hash missing or duplicated: %s\n' "$phase" >&2
                    exit 70
                fi
                lifecycle_hashes+=("$profile_hash")
                printf -v extra_evidence '%s,"%s_%s_profile_sha256":"%s"' \
                    "$extra_evidence" "$evidence_prefix" "$phase" "$profile_hash"
            done
            if [[ ${lifecycle_hashes[0]} == "${lifecycle_hashes[1]}" ||
                ${lifecycle_hashes[0]} == "${lifecycle_hashes[2]}" ||
                ${lifecycle_hashes[1]} == "${lifecycle_hashes[2]}" ]]; then
                printf 'lifecycle policy snapshots were not distinct\n' >&2
                exit 70
            fi
        fi
    elif [[ $suite == authority-admission ]]; then
        if [[ $(guest_record_count "$serial" "${evidence_prefix}_key_attested") -ne 1 ]]; then
            printf '%s guest did not attest generated key\n' "$suite" >&2
            exit 70
        fi
        public_key_hash=$(guest_hash_value "$serial" "${evidence_prefix}_public_key_sha256")
        if [[ ! $public_key_hash =~ ^[0-9a-f]{64}$ ]]; then
            printf '%s guest public key hash is missing or duplicated\n' "$suite" >&2
            exit 70
        fi
        public_blob_hash=$(sed -n "s/.*OMARCHY_PRIVILEGE_LAB ${evidence_prefix}_public_blob_sha256=\([0-9a-f]\{64\}\)\r\?$/\1/p" "$serial")
        if [[ ! $public_blob_hash =~ ^[0-9a-f]{64}$ ]]; then
            printf '%s guest public blob hash is missing or duplicated\n' "$suite" >&2
            exit 70
        fi
        printf -v extra_evidence ',"%s_public_blob_sha256":"%s","%s_public_key_sha256":"%s"' \
            "$evidence_prefix" "$public_blob_hash" "$evidence_prefix" "$public_key_hash"
    fi
    printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"%s","request_id":"%s-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","%s_source_manifest_sha256":"%s","%s_seed_manifest_sha256":"%s","%s_seed_iso_sha256":"%s"%s}}\n' "$native_passed" "$native_json" "$suite" "$suite" "$native_outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$evidence_prefix" "$input_hash" "$evidence_prefix" "$seed_manifest_hash" "$evidence_prefix" "$seed_iso_hash" "$extra_evidence" >"$build/reports/$suite.json"
    if [[ $native_passed != true ]]; then
        printf '%s proof failed; inspect %s\n' "$suite" "$serial" >&2
        exit 70
    fi
    exit 0
fi

policy_checks=(
    active_instance_reload_verified
    all_eight_sources_are_host_directories
    absent_sources_are_empty_layers
    escaping_symlink_refused
    host_edit_is_visible_to_authority
    retained_or_dynamic_profile_refused
    ambiguous_exec_mapping_refused
    policy_denials_and_admins_survive
    unrelated_retained_local_actions_preserved
    corrupt_image_refuses
    verified_stock_authority_identity
    maintenance_waits_for_auth_not_command
    maintenance_uses_live_policy
    reenable_requires_new_snapshot
    reboot_requires_fresh_capture
    stock_authentication_pending_observed
)
policy_passed=true
policy_json=''
for check in "${policy_checks[@]}"; do
    value=false
    if grep -q "OMARCHY_PRIVILEGE_LAB $check passed" "$serial"; then value=true; fi
    if [[ $value != true ]]; then policy_passed=false; fi
    if [[ -n $policy_json ]]; then policy_json+=','; fi
    policy_json+="\"$check\":$value"
done
policy_outcome=failed
if [[ $policy_passed == true ]]; then policy_outcome=passed; fi
profile_image_digest=$(sed -n 's/.*profile_image_digest=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
profile_verity_digest=$(sed -n 's/.*profile_verity_digest=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
authority_pid=$(sed -n 's/.*authority_pid=\([1-9][0-9]*\).*/\1/p' "$serial" | tail -n 1)
authority_start_identity=$(sed -n 's/.*authority_start_identity=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
authority_bus_owner=$(sed -n 's/.*authority_bus_owner=\(:[0-9]*\.[0-9]*\).*/\1/p' "$serial" | tail -n 1)
authority_mount_namespace=$(sed -n 's/.*authority_mount_namespace=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
previous_boot_identity=$(sed -n 's/.*previous_boot=\([0-9a-f]\{64\}\) current_boot=.*/\1/p' "$serial" | tail -n 1)
current_boot_identity=$(sed -n 's/.*current_boot=\([0-9a-f]\{64\}\).*/\1/p' "$serial" | tail -n 1)
printf '{"version":1,"passed":%s,"checks":{%s},"events":[{"phase":"policy","request_id":"policy-v1","outcome":"%s"}],"evidence":{"image_sha256":"%s","guest_source_sha256":"%s","qemu_sha256":"%s","qemu_package_sha256":"%s","polkit_package_sha256":"%s","polkit_package_source_url":"https://umea.archive.pkgbuild.com/packages/p/polkit/polkit-128-1-x86_64.pkg.tar.zst","polkit_package_signature_status":"verified","polkit_package_signer":"%s","policy_source_manifest_sha256":"%s","policy_seed_manifest_sha256":"%s","policy_seed_iso_sha256":"%s","profile_image_digest":"%s","profile_verity_digest":"%s","authority_pid":"%s","authority_start_identity":"%s","authority_bus_owner":"%s","authority_mount_namespace":"%s","previous_boot_identity":"%s","current_boot_identity":"%s"}}\n' "$policy_passed" "$policy_json" "$policy_outcome" "$image_hash" "$source_hash" "$qemu_hash" "$qemu_package_hash" "$package_hash" "$package_signer" "$input_hash" "$seed_manifest_hash" "$seed_iso_hash" "$profile_image_digest" "$profile_verity_digest" "$authority_pid" "$authority_start_identity" "$authority_bus_owner" "$authority_mount_namespace" "$previous_boot_identity" "$current_boot_identity" >"$build/reports/policy.json"
if [[ $policy_passed != true ]]; then
    printf 'policy proof failed; inspect %s\n' "$serial" >&2
    exit 70
fi
