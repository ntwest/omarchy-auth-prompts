#!/usr/bin/env bash
# One path-independent recipe digest shared by the helper builder and proof verifier.

privilege_crypto_recipe_digest() (
    set -euo pipefail
    local recipe_dir=${1:?missing crypto directory} recipe_mode=${2:?missing mode}
    case "$recipe_mode" in
        proof|production) ;;
        *) return 64 ;;
    esac
    cd -- "$recipe_dir"
    {
        printf '%s\n' "$recipe_mode"
        sha256sum -- build.sh recipe.sh upstream.lock approval-helper.patch approval-helper.c
    } | sha256sum | awk '{print $1}'
)
