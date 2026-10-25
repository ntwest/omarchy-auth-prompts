#!/usr/bin/env bash
# Build both inactive reviewed helpers from one authenticated OpenSSH source tree.
set -euo pipefail

if (($# != 1)); then
    printf 'usage: %s /path/to/authenticated/openssh-10.6p1\n' "$0" >&2
    exit 64
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
source_dir=$(realpath -e -- "$1")

"$repo/privilege/crypto/build.sh" --mode proof --source "$source_dir" \
    --output "$repo/.privilege-build/crypto/review22-proof"
"$repo/privilege/crypto/build.sh" --mode production --source "$source_dir" \
    --output "$repo/.privilege-build/crypto/review22-production"

# shellcheck source=privilege/lab/provenance.sh
source "$repo/privilege/lab/provenance.sh"
lab_verify_task4_production "$repo" review22-production

python3 - "$repo" <<'PY'
import hashlib
import json
import pathlib
import sys

repo = pathlib.Path(sys.argv[1])
lock = json.loads((repo / "privilege/lab/reviewed-artifacts.lock.json").read_text())
reviewed = {
    path: digest
    for path, digest in lock["artifacts"].items()
    if path.startswith(".privilege-build/crypto/review22-")
}
if len(reviewed) != 10:
    raise SystemExit("reviewed helper lock does not cover ten crypto artifacts")
for path, digest in reviewed.items():
    if hashlib.sha256((repo / path).read_bytes()).hexdigest() != digest:
        raise SystemExit(f"reviewed helper differs from lock: {path}")
PY
