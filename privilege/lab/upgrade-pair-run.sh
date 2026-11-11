#!/usr/bin/env bash
# Prepare pinned paired-guest seeds, or explicitly collect a prepared pair.
set -euo pipefail
umask 077

[[ ${OMARCHY_PRIVILEGE_LAB:-} == 1 && $EUID != 0 ]] || exit 69
case ${1:-} in
prepare | phase2-config | run) ;;
*)
	printf 'usage: upgrade-pair-run.sh prepare CONFIG CONFIG_SHA ATTEMPTS | run PREPARATION RUN_SHA | phase2-config PREPARATION RUN_SHA COLLECTION COLLECTION_SHA OUTPUT SOURCE SOURCE_SHA USER_RELEASE RELEASE_SHA\n' >&2
	exit 64
	;;
esac
script_directory=.
if [[ ${BASH_SOURCE[0]} == */* ]]; then script_directory=${BASH_SOURCE[0]%/*}; fi
# Clear loaders before even starting env/Python; all child settings are explicit.
exec -c /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8 HOME=/nonexistent \
	OMARCHY_PRIVILEGE_LAB=1 /usr/bin/python3 -B -I "$script_directory/upgrade-pair-harness.py" "$@"
