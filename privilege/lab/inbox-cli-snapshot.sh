#!/usr/bin/env bash
# Freeze current source into a separate repository without changing the caller's index.
set -euo pipefail
umask 077

inbox_snapshot_main() {
	[[ $# == 1 ]] || return 64
	local destination=$1 repo path before after
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	[[ $destination == /* && ! -e $destination && ! -L $destination ]] || return 65
	local -a roots=(lib privilege tests bin polkit-dialog ssh-askpass ssh Makefile install.py pyproject.toml uv.lock .editorconfig)
	local -a paths=()
	install --directory --mode 0700 "$destination" "$destination/source"
	: >"$destination/.nobackup"
	before="$destination/source-inputs.sha256"
	after="$destination/source-inputs-after.sha256"
	git -C "$repo" rev-parse HEAD >"$destination/parent-commit"
	git --no-optional-locks -C "$repo" status --porcelain=v1 --untracked-files=all -- "${roots[@]}" ':!privilege/native/build' >"$destination/original-status"
	git -C "$repo" ls-files --cached --others --exclude-standard -z -- "${roots[@]}" ':!privilege/native/build' |
		LC_ALL=C sort -zu >"$destination/source-paths.nul"
	mapfile -d '' -t paths <"$destination/source-paths.nul"
	[[ ${#paths[@]} -gt 0 ]]
	local -a existing=()
	for path in "${paths[@]}"; do
		# Deleted tracked paths are intentionally absent from the new snapshot.
		[[ -e $repo/$path || -L $repo/$path ]] || continue
		[[ -f $repo/$path && ! -L $repo/$path ]] || return 65
		existing+=("$path")
	done
	[[ ${#existing[@]} -gt 0 ]]
	(cd -- "$repo" && sha256sum -- "${existing[@]}") >"$before"
	for path in "${existing[@]}"; do
		install --directory --mode 0700 "$(dirname -- "$destination/source/$path")"
		cp --preserve=mode -- "$repo/$path" "$destination/source/$path"
	done
	(cd -- "$repo" && sha256sum -- "${existing[@]}") >"$after"
	cmp -- "$before" "$after"
	(cd -- "$destination/source" && sha256sum --check --status "$before")
	# Record path additions/deletions as well as changed bytes during collection.
	git -C "$repo" ls-files --cached --others --exclude-standard -z -- "${roots[@]}" ':!privilege/native/build' |
		LC_ALL=C sort -zu >"$destination/source-paths-after.nul"
	cmp -- "$destination/source-paths.nul" "$destination/source-paths-after.nul"
	git -C "$destination/source" init --quiet
	printf '/.privilege-build/\n' >>"$destination/source/.git/info/exclude"
	git -C "$destination/source" add --all
	git -C "$destination/source" -c user.name='Isolated inbox lab snapshot' \
		-c user.email='inbox-lab@invalid' -c commit.gpgsign=false -c core.hooksPath=/dev/null \
		commit --quiet --no-verify --message='Frozen uncommitted inbox acceptance source'
	git -C "$destination/source" rev-parse HEAD >"$destination/snapshot-commit"
	[[ -z $(git -C "$destination/source" status --porcelain --untracked-files=all) ]]
	printf '%s\n' "$destination/source"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	inbox_snapshot_main "$@"
fi
