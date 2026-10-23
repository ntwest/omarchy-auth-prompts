#!/bin/bash
# Private OpenSSH-derived helper build. It never installs or opens a key device.
set -euo pipefail

readonly root="$(cd -- "$(dirname -- "$0")/../.." && pwd -P)"
readonly crypto_dir="$root/privilege/crypto"
source_dir=
output=
mode=
while (($#)); do
    case "$1" in
        --source) source_dir=${2:?missing source}; shift 2 ;;
        --output) output=${2:?missing output}; shift 2 ;;
        --mode) mode=${2:?missing mode}; shift 2 ;;
        *) printf 'usage: %s --mode proof|production --source DIR --output DIR\n' "$0" >&2; exit 64 ;;
    esac
done
case "$mode" in proof|production) ;; *) printf 'explicit proof or production mode required\n' >&2; exit 64 ;; esac
output=$(realpath -m -- "${output:?missing output}")
case "$output" in "$root"/.privilege-build/crypto/*) ;; *) printf 'output must be inside .privilege-build/crypto\n' >&2; exit 64 ;; esac
source_dir=$(realpath -e -- "${source_dir:?missing source}")
case "$source_dir/" in "$output/"*) printf 'source cannot be inside output\n' >&2; exit 64 ;; esac
# shellcheck source=upstream.lock
source "$crypto_dir/upstream.lock"
actual=$(cd "$source_dir" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
if [[ ${actual%% *} != "$SOURCE_TREE_SHA256" ]] || [[ -n $(find "$source_dir" -type l -print -quit) ]]; then
    printf 'source digest mismatch\n' >&2
    exit 65
fi
for tool in cc make patch; do command -v "$tool" >/dev/null || { printf 'missing build dependency: %s\n' "$tool" >&2; exit 69; }; done
if [[ -e $output/source ]]; then printf 'stale build directory\n' >&2; exit 65; fi
mkdir -p "$output"
chmod 700 "$output"
touch "$output/.nobackup"
cp -a -- "$source_dir" "$output/source"
for role in sign verify broker-sign; do
    case "$role" in
        sign) macro=PRIVILEGE_BINARY_SIGN ;;
        verify) macro=PRIVILEGE_BINARY_VERIFY ;;
        broker-sign) macro=PRIVILEGE_BINARY_BROKER ;;
    esac
    {
        printf '#define %s 1\n' "$macro"
        cat "$crypto_dir/approval-helper.c"
    } >"$output/source/privilege-$role.c"
done
patch --batch --forward -d "$output/source" -p1 < "$crypto_dir/approval-helper.patch"
options=(--without-pam --without-libedit)
proof_cppflags=()
if [[ $mode == proof ]]; then proof_cppflags=(CPPFLAGS=-DPRIVILEGE_PROOF_PROVIDER=1); options+=(--without-security-key-builtin); else options+=(--with-security-key-builtin); fi
(
    cd "$output/source"
    env "${proof_cppflags[@]}" ./configure "${options[@]}" >"$output/configure.log" 2>&1
    targets=(privilege-sign privilege-verify privilege-broker-sign ssh-keygen ssh-sk-helper)
    if [[ $mode == proof ]]; then targets+=(regress/misc/sk-dummy/sk-dummy.so); fi
    make -j4 "${targets[@]}" >"$output/build.log" 2>&1 || exit $?
)
for name in privilege-sign privilege-verify privilege-broker-sign; do cp "$output/source/$name" "$output/$name"; done
if [[ $mode == production ]] && "$output/privilege-verify" --capabilities | grep -q '"proof_provider":true'; then printf 'production helper contains proof provider\n' >&2; exit 65; fi
sha256sum "$output"/privilege-sign "$output"/privilege-verify "$output"/privilege-broker-sign >"$output/artifacts.sha256"
recipe=$({ printf '%s\n' "$mode"; sha256sum "$crypto_dir/build.sh" "$crypto_dir/upstream.lock" "$crypto_dir/approval-helper.patch" "$crypto_dir/approval-helper.c"; } | sha256sum | awk '{print $1}')
proof=false
if [[ $mode == proof ]]; then proof=true; fi
printf '{"schema":1,"mode":"%s","version":"%s","proof_provider":%s,"source_tree_sha256":"%s","archive_sha256":"%s","recipe_sha256":"%s"}\n' "$mode" "$VERSION" "$proof" "$SOURCE_TREE_SHA256" "$ARCHIVE_SHA256" "$recipe" >"$output/manifest.json"
sha256sum "$output/manifest.json" >>"$output/artifacts.sha256"
