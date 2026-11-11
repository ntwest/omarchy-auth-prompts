#!/bin/bash
# Guest-only fake-provider proof. It never accesses a host or physical token.
set -euo pipefail

readonly root=${OMARCHY_PRIVILEGE_CRYPTO_ROOT:?missing staged repository root}
readonly source=${OMARCHY_PRIVILEGE_CRYPTO_SOURCE:?missing authenticated OpenSSH source}
readonly output="$root/.privilege-build/crypto/guest-proof"
readonly production_output="$root/.privilege-build/crypto/guest-production"

case "$root" in /opt/omarchy-privilege-crypto) ;; *) printf 'unexpected crypto root\n' >&2; exit 64 ;; esac
case "$source" in "$root"/openssh-10.6p1) ;; *) printf 'unexpected crypto source\n' >&2; exit 64 ;; esac
test -d "$root/privilege/crypto"
test -d "$root/tests"
test -d "$root/lib"

"$root/privilege/crypto/build.sh" --mode proof --source "$source" --output "$output"
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF="$output" \
    PYTHONPATH="$root/lib" python3 -m pytest -q \
    "$root/tests/test_privilege_protocol.py" "$root/tests/test_privilege_crypto.py"

run_proof_check() {
    local marker=$1
    local test_name=$2
    local test_file=${3:-test_privilege_crypto.py}
    OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF="$output" \
        PYTHONPATH="$root/lib" python3 -m pytest -q "$root/tests/$test_file::$test_name"
    printf 'OMARCHY_PRIVILEGE_LAB %s passed\n' "$marker"
}

run_proof_check only_up_and_uv_together_accepted \
    test_fake_provider_cryptographically_checks_each_approval_flag_combination
run_proof_check invalid_shortened_utf8_before_pin \
    test_pkexec_utf8_shortening_refuses_before_pin test_privilege_protocol.py
run_proof_check enrolled_sk_application_verified \
    test_verifier_refuses_wrong_sk_application
run_proof_check modified_bound_invocation_refused \
    test_broker_signer_binds_the_software_role_and_exact_namespace
run_proof_check broker_role_and_purpose_separated \
    test_broker_signer_binds_the_software_role_and_exact_namespace
run_proof_check seat_inbox_controller_software_key_vectors \
    test_seat_inbox_controller_has_its_own_broker_signature_domain
run_proof_check seat_output_role_software_key_vectors \
    test_seat_output_role_has_its_own_broker_signature_domain
run_proof_check proof_provider_manifest_accepted \
    test_proof_provider_is_never_a_production_artifact

"$root/privilege/crypto/build.sh" --mode production --source "$source" --output "$production_output"
"$production_output/privilege-verify" --capabilities | grep -Fx '{"version":1,"proof_provider":false,"offline_verify":true}'
PYTHONPATH="$root/lib" python3 - "$root/production-frame" <<'PY'
from pathlib import Path
import sys
from privilege_protocol import ApprovalRecord, encode_approval_record

Path(sys.argv[1]).write_bytes(
    encode_approval_record(
        ApprovalRecord(
            protocol_version=1,
            request_id=bytes(range(16)),
            route_id=bytes(range(16, 32)),
            nonce=bytes(range(32)),
            selected_key=b"SHA256:selected",
            challenge_digest=bytes(range(32, 64)),
        )
    )
)
PY
provider_fixture=$(mktemp -d "$root/production-provider.XXXXXXXX")
touch "$provider_fixture/.nobackup"
trap 'rm -rf -- "$provider_fixture"' EXIT
cat >"$provider_fixture/ssh-sk-helper" <<'PY'
#!/usr/bin/env python3
import os
from pathlib import Path
import struct
import sys


def read_exact(count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = sys.stdin.buffer.read(remaining)
        if not chunk:
            raise ValueError("truncated helper request")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_string() -> bytes:
    length = struct.unpack("!I", read_exact(4))[0]
    return read_exact(length)


try:
    if struct.unpack("!I", read_exact(4))[0] < 10:
        raise ValueError("short helper request")
    read_exact(10)
    read_string()
    Path(os.environ["PROVIDER_RESULT"]).write_bytes(read_string())
except (KeyError, ValueError, struct.error):
    raise SystemExit(64)
PY
chmod 700 "$provider_fixture/ssh-sk-helper"
SSH_SK_HELPER="$output/source/ssh-sk-helper" "$output/source/ssh-keygen" -q -t ed25519-sk \
    -w "$output/source/regress/misc/sk-dummy/sk-dummy.so" -O verify-required \
    -O application=ssh:ntw -N '' -f "$provider_fixture/approval"
printf A >"$provider_fixture/admission"
printf 1234 >"$provider_fixture/pin"
exec 3<"$provider_fixture/admission"
exec 4<"$provider_fixture/pin"
if PROVIDER_RESULT="$provider_fixture/provider" SSH_SK_HELPER="$provider_fixture/ssh-sk-helper" \
    "$production_output/privilege-sign" --purpose approval --handle "$provider_fixture/approval" \
    --provider builtin --admission-fd 3 --pin-fd 4 <"$root/production-frame"; then
    printf 'production helper unexpectedly signed with the probe helper\n' >&2
    exit 65
fi
if [[ $(<"$provider_fixture/provider") != internal ]]; then
    printf 'production helper did not send the internal provider\n' >&2
    exit 65
fi
exec 3>&-
exec 4>&-
printf 'OMARCHY_PRIVILEGE_LAB production_builtin_provider_is_internal passed\n'
exec 3<<<'A'
exec 4<<<'1234'
: >"$provider_fixture/diagnostic"
exec 5>"$provider_fixture/diagnostic"
if "$production_output/privilege-sign" --purpose approval --handle /nonexistent --provider /tmp/sk-dummy.so --admission-fd 3 --pin-fd 4 --diagnostic-fd 5 <"$root/production-frame"; then
    printf 'production helper accepted an arbitrary provider\n' >&2
    exit 65
fi
exec 5>&-
if ! cmp -s <(printf 'PHD\001\002\000\000\000\000') "$provider_fixture/diagnostic"; then
    printf 'production helper did not emit the fixed provider diagnostic\n' >&2
    exit 65
fi
admission_remaining=
pin_remaining=
IFS= read -r -N 1 -u 3 admission_remaining || admission_remaining=
IFS= read -r -N 4 -u 4 pin_remaining || pin_remaining=
if [[ $admission_remaining != A ]]; then
    printf 'production helper read admission before rejecting provider\n' >&2
    exit 65
fi
if [[ $pin_remaining != 1234 ]]; then
    printf 'production helper read PIN before rejecting provider\n' >&2
    exit 65
fi
exec 3>&-
exec 4>&-
printf 'OMARCHY_PRIVILEGE_LAB production_manifest_rejects_proof_provider passed\n'

if "$output/privilege-verify" --purpose approval --handle /nonexistent --provider builtin \
    --admission-fd 3 --pin-fd 4 </dev/null; then
    printf 'verifier accepted a signing invocation\n' >&2
    exit 65
fi
printf 'OMARCHY_PRIVILEGE_LAB verifier_never_opens_authenticator passed\n'
