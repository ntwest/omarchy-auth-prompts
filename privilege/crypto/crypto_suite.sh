#!/bin/bash
# Guest-only fake-provider proof. It never accesses a host or physical token.
set -euo pipefail

readonly root=${OMARCHY_PRIVILEGE_CRYPTO_ROOT:?missing staged repository root}
readonly source=${OMARCHY_PRIVILEGE_CRYPTO_SOURCE:?missing authenticated OpenSSH source}
readonly output="$root/.privilege-build/crypto/guest-proof"

case "$root" in /opt/omarchy-privilege-crypto) ;; *) printf 'unexpected crypto root\n' >&2; exit 64 ;; esac
case "$source" in "$root"/openssh-10.6p1) ;; *) printf 'unexpected crypto source\n' >&2; exit 64 ;; esac
test -d "$root/privilege/crypto"
test -d "$root/tests"
test -d "$root/lib"

"$root/privilege/crypto/build.sh" --mode proof --source "$source" --output "$output"
OMARCHY_AUTH_PROMPTS_TEST=1 OMARCHY_PRIVILEGE_CRYPTO_PROOF="$output" \
    PYTHONPATH="$root/lib" python3 -m pytest -q \
    "$root/tests/test_privilege_protocol.py" "$root/tests/test_privilege_crypto.py"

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
