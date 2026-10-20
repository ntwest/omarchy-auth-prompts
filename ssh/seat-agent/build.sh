#!/bin/bash
# Private feasibility build only. Never calls make install.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
source_dir=
output=
while (($#)); do
    case "$1" in
        --source) source_dir=${2:?missing source}; shift 2 ;;
        --output) output=${2:?missing output}; shift 2 ;;
        *) echo "usage: build.sh --source DIR --output DIR" >&2; exit 2 ;;
    esac
done
output=$(realpath -m -- "${output:?missing output}")
case "$output" in
    "$root"/.seat-agent-build/*) ;;
    *) echo 'output must be inside the worktree .seat-agent-build directory' >&2; exit 2 ;;
esac
source_dir=$(realpath -e -- "${source_dir:?missing source}")
case "$source_dir/" in "$output/"*) echo 'source must not be inside output' >&2; exit 2 ;; esac
# shellcheck source=upstream.lock
source "$root/ssh/seat-agent/upstream.lock"
actual=$(cd "$source_dir" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum)
if [[ ${actual%% *} != "$SOURCE_TREE_SHA256" ]] || [[ -n $(find "$source_dir" -type l -print -quit) ]]; then
    echo 'source digest mismatch' >&2; exit 2
fi
for tool in cc make patch; do
    command -v "$tool" >/dev/null || { echo "missing build dependency: $tool" >&2; exit 2; }
done
mkdir -p "$output"
# Resume only when the exact source, patch and builder match this build.
shopt -s nullglob
patches=("$root/ssh/seat-agent/"*.patch)
recipe=$(sha256sum "$root/ssh/seat-agent/build.sh" "$root/ssh/seat-agent/upstream.lock" "${patches[@]}" | sha256sum)
if [[ -f "$output/recipe" && $(cat "$output/recipe") == "$recipe" && -x "$output/omarchy-seat-agent" ]]; then
    exit 0
fi
if [[ -e "$output/source" ]]; then
    echo 'stale build directory; choose a fresh --output directory' >&2; exit 2
fi
cp -a -- "$source_dir" "$output/source"
cd "$output/source"
for change in "$root/ssh/seat-agent/"*.patch; do
    [[ ! -f "$change" ]] || patch --batch --forward -p1 < "$change"
done
./configure --without-pam --without-libedit --without-security-key-builtin > "$output/configure.log" 2>&1
make -j4 ssh-agent ssh-keygen ssh-sk-helper regress/misc/sk-dummy/sk-dummy.so > "$output/build.log" 2>&1
cp ssh-agent "$output/omarchy-seat-agent"
printf '%s\n' "$recipe" > "$output/recipe"
