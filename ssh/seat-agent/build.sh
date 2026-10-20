#!/bin/bash
# Private opt-in proof or production artifacts. Never calls make install.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
source_dir=
output=
mode=
while (($#)); do
    case "$1" in
        --source) source_dir=${2:?missing source}; shift 2 ;;
        --output) output=${2:?missing output}; shift 2 ;;
        --mode) mode=${2:?missing mode}; shift 2 ;;
        *) echo "usage: build.sh --mode proof|production --source DIR --output DIR" >&2; exit 2 ;;
    esac
done
case "$mode" in
    proof|production) ;;
    *) echo 'explicit --mode proof or --mode production is required' >&2; exit 2 ;;
esac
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
touch "$output/.nobackup"
patches=("$root/ssh/seat-agent/context.patch")
options=(--without-pam --without-libedit)
targets=(ssh-agent ssh-sk-helper)
artifacts=(omarchy-seat-agent ssh-sk-helper)
if [[ $mode == proof ]]; then
    patches+=("$root/ssh/seat-agent/test-provider.patch")
    options+=(--without-security-key-builtin)
    targets+=(ssh-keygen regress/misc/sk-dummy/sk-dummy.so)
else
    options+=(--with-security-key-builtin)
    artifacts+=(run-seat-agent)
fi
# Resume only an intact build with the same explicit mode and exact inputs.
recipe=$({
    cd "$root"
    printf '%s\n' "$mode"
    sha256sum ssh/seat-agent/build.sh ssh/seat-agent/upstream.lock ssh/seat-agent/start.py
    for change in "${patches[@]}"; do sha256sum "${change#"$root/"}"; done
} | sha256sum)
if [[ -f "$output/recipe" && $(cat "$output/recipe") == "$recipe" && -x "$output/omarchy-seat-agent" ]]; then
    (cd "$output" && sha256sum --check --status artifacts.sha256) || { echo 'artifact digest mismatch' >&2; exit 2; }
    exit 0
fi
if [[ -e "$output/source" ]]; then
    echo 'stale build directory; choose a fresh --output directory' >&2; exit 2
fi
cp -a -- "$source_dir" "$output/source"
cd "$output/source"
for change in "${patches[@]}"; do
    patch --batch --forward -p1 < "$change"
done
./configure "${options[@]}" > "$output/configure.log" 2>&1
make -j4 "${targets[@]}" > "$output/build.log" 2>&1
cp ssh-agent "$output/omarchy-seat-agent"
cp ssh-sk-helper "$output/ssh-sk-helper"
if [[ $mode == production ]]; then
    cp "$root/ssh/seat-agent/start.py" "$output/run-seat-agent"
    chmod 755 "$output/run-seat-agent"
fi
cd "$output"
sha256sum "${artifacts[@]}" > artifacts.sha256
{
    printf '{"schema":1,"mode":"%s","version":"%s",' "$mode" "$VERSION"
    printf '"source_tree_sha256":"%s","archive_sha256":"%s",' "$SOURCE_TREE_SHA256" "$ARCHIVE_SHA256"
    printf '"recipe_sha256":"%s","patches":{' "${recipe%% *}"
    separator=
    for change in "${patches[@]}"; do
        digest=$(sha256sum "$change")
        printf '%s"%s":"%s"' "$separator" "${change##*/}" "${digest%% *}"
        separator=,
    done
    printf '},"artifacts":{'
    separator=
    while read -r digest name; do
        printf '%s"%s":"%s"' "$separator" "$name" "$digest"
        separator=,
    done < artifacts.sha256
    printf '}}\n'
} > manifest.json
sha256sum manifest.json >> artifacts.sha256
printf '%s\n' "$recipe" > recipe
