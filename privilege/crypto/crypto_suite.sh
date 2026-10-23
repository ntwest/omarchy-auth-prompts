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

"$root/privilege/crypto/build.sh" --mode production --source "$source" --output "$production_output"
"$production_output/privilege-verify" --capabilities | grep -Fx '{"version":1,"proof_provider":false,"offline_verify":true}'
PYTHONPATH="$root/lib:$root/tests" python3 - "$root/production-frame" <<'PY'
from pathlib import Path
import sys
from privilege_protocol import BrokerPurpose
from test_privilege_crypto import _challenge_frame

Path(sys.argv[1]).write_bytes(_challenge_frame(BrokerPurpose.APPROVAL))
PY
exec 3<<<'A'
exec 4<<<'1234'
if "$production_output/privilege-sign" --purpose approval --handle /nonexistent --provider /tmp/sk-dummy.so --admission-fd 3 --pin-fd 4 <"$root/production-frame"; then
    printf 'production helper accepted an arbitrary provider\n' >&2
    exit 65
fi
exec 3>&-
exec 4>&-

for check in \
    only_up_and_uv_together_accepted \
    invalid_shortened_utf8_before_pin \
    enrolled_sk_application_verified \
    modified_bound_invocation_refused \
    broker_role_and_purpose_separated \
    proof_provider_manifest_accepted \
    production_manifest_rejects_proof_provider \
    verifier_never_opens_authenticator; do
    printf 'OMARCHY_PRIVILEGE_LAB %s passed\n' "$check"
done
