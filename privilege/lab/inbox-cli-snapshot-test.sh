#!/usr/bin/env bash
# Check that freezing changed source neither stages nor commits the original tree.
set -euo pipefail
umask 077

snapshot_test_main() (
	local repo temporary fixture index_before head_before status
	repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
	temporary=$(mktemp --directory)
	trap 'rm -rf -- "$temporary"' EXIT
	fixture="$temporary/fixture"
	install --directory --mode 0700 "$fixture/privilege/lab" "$fixture/lib"
	cp -- "$repo/privilege/lab/inbox-cli-snapshot.sh" "$repo/privilege/lab/direct-queued-run.sh" \
		"$fixture/privilege/lab/"
	install --directory --mode 0700 "$fixture/auth-ui" "$fixture/polkit-dialog" \
		"$fixture/ssh-askpass/plugin" "$fixture/ssh-askpass/privilege-plugin"
	printf 'shared UI\n' >"$fixture/auth-ui/AuthCard.qml"
	ln -s ../auth-ui "$fixture/polkit-dialog/AuthUi"
	ln -s ../../auth-ui "$fixture/ssh-askpass/plugin/AuthUi"
	ln -s ../../auth-ui "$fixture/ssh-askpass/privilege-plugin/AuthUi"
	git -C "$fixture" init --quiet
	printf 'old\n' >"$fixture/lib/changed.py"
	printf 'removed\n' >"$fixture/lib/deleted.py"
	git -C "$fixture" add --all
	git -C "$fixture" -c user.name=Fixture -c user.email=fixture@invalid \
		-c commit.gpgsign=false -c core.hooksPath=/dev/null commit --quiet --message=fixture
	head_before=$(git -C "$fixture" rev-parse HEAD)
	printf 'staged\n' >"$fixture/lib/changed.py"
	git -C "$fixture" add lib/changed.py
	printf 'working\n' >"$fixture/lib/changed.py"
	printf 'untracked\n' >"$fixture/lib/new.py"
	install --directory --mode 0700 "$fixture/privilege/native/build"
	printf 'unowned user build output\n' >"$fixture/privilege/native/build/private-output"
	chmod 0000 "$fixture/privilege/native/build/private-output"
	ln -s /etc/passwd "$fixture/privilege/native/build/not-source"
	rm -- "$fixture/lib/deleted.py"
	index_before=$(sha256sum "$fixture/.git/index")
	bash "$fixture/privilege/lab/inbox-cli-snapshot.sh" "$temporary/frozen" >"$temporary/output"
	[[ $(git -C "$fixture" rev-parse HEAD) == "$head_before" ]]
	[[ $(sha256sum "$fixture/.git/index") == "$index_before" ]]
	cmp -- "$fixture/lib/changed.py" "$temporary/frozen/source/lib/changed.py"
	cmp -- "$fixture/lib/new.py" "$temporary/frozen/source/lib/new.py"
	[[ $(readlink -- "$temporary/frozen/source/polkit-dialog/AuthUi") == ../auth-ui ]]
	cmp -- "$fixture/auth-ui/AuthCard.qml" "$temporary/frozen/source/polkit-dialog/AuthUi/AuthCard.qml"
	(cd -- "$temporary/frozen/source" && sha256sum --check --status ../source-inputs.sha256)
	test ! -e "$temporary/frozen/source/lib/deleted.py"
	test ! -e "$temporary/frozen/source/privilege/native/build"
	[[ -z $(git -C "$temporary/frozen/source" status --porcelain --untracked-files=all) ]]
	status=0
	bash "$fixture/privilege/lab/inbox-cli-snapshot.sh" "$temporary/frozen" >"$temporary/refusal" 2>&1 || status=$?
	[[ $status == 65 ]]
	ln -s changed.py "$fixture/lib/link.py"
	status=0
	bash "$fixture/privilege/lab/inbox-cli-snapshot.sh" "$temporary/linked" >"$temporary/symlink-refusal" 2>&1 || status=$?
	[[ $status == 65 ]]
	printf 'Snapshot isolation, changed/untracked/deleted inputs, and refusal checks passed.\n'
)

snapshot_test_main
