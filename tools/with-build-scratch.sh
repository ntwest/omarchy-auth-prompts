#!/bin/sh
set -eu

if [ "${BUILD_SCRATCH_ROOT+x}" != x ]; then
  exec "$@"
fi

if [ -z "$BUILD_SCRATCH_ROOT" ] || ! root=$(CDPATH='' cd -P -- "$BUILD_SCRATCH_ROOT" 2>/dev/null && pwd -P) || [ ! -w "$root" ]; then
  printf 'BUILD_SCRATCH_ROOT is missing or unwritable: %s\n' "${BUILD_SCRATCH_ROOT:-<empty>}" >&2
  exit 1
fi

if ! run_dir=$(mktemp -d -- "$root/x.XXXXXX"); then
  printf 'Cannot create a build scratch directory under %s\n' "$root" >&2
  exit 1
fi

touch "$run_dir/.nobackup"
export TMPDIR="$run_dir" AUTH_PROMPTS_TEST_SCRATCH="$run_dir"
# Lock the directory inode itself so the systemd-tmpfiles sweep skips this tree.
exec flock -x -n -- "$run_dir" sh -ec "
	: > \"\$1/.omarchy-auth-prompts-build-scratch\"
	shift
	exec \"\$@\"
" sh "$run_dir" "$@"
