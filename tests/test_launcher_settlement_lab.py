"""Behavioral checks for the disposable guest's launcher ledger attestation."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
GUEST_DRIVER = REPO / "privilege/lab/activation-handoff-guest.sh"
PROVENANCE = REPO / "privilege/lab/provenance.sh"
CHECKS = (
    "active_ledger_loaded_active_instance",
    "active_ledger_runtime_eligibility_captured",
    "active_ledger_actual_route_bound",
    "active_ledger_prepared_before_challenge",
    "active_ledger_authenticating_before_first_poll",
    "active_ledger_settled_after_polkit_receipt",
    "active_ledger_truthful_finished_zero",
    "active_ledger_disposable_guest_compatibility_limited",
)
PHASES = (
    ("prepared", "prepared"),
    ("authenticating", "authenticating"),
    ("settled", "settled"),
)

_HELPER_RUNNER = r"""
set -euo pipefail
driver=$1
mode=$2
input=$3
scratch=$4
state=${5:-}
third=${6:-}
source <(awk '
    /^snapshot_common\(\) \{/ { enabled = 1 }
    enabled && /^run_launcher_probe\(\) \{/ { exit }
    enabled { print }
' "$driver")
mktemp() {
    local template=${1:?template required}
    case $template in
        /run/omarchy-privilege-lab-*) command mktemp "$scratch/${template##*/}" ;;
        *) return 97 ;;
    esac
}
emit() { printf 'OMARCHY_PRIVILEGE_LAB %s\n' "$1"; }
case $mode in
    scratch)
        install() {
            printf 'install-called\n'
            [[ $state != install-failure ]] || return 1
            [[ $# == 8 && $1 == --directory && $2 == --owner && $3 == root && $4 == --group && $5 == root && $6 == --mode && $7 == 0700 ]] || return 97
            command mkdir -- "$8" || return 1
            command chmod 0700 -- "$8"
        }
        stat() {
            [[ $state != stat-failure ]] || return 1
            [[ $# == 3 && $1 == -c && $2 == '%u:%g:%a' ]] || return 97
            local owner=0:0
            if [[ $3 == "${input%/*}" ]]; then
                [[ $state != foreign-parent ]] || owner=1000:1000
            else
                [[ $state != foreign-owner ]] || owner=1000:1000
            fi
            printf '%s:%s\n' "$owner" "$(command stat -c %a -- "$3")"
        }
        if prepare_launcher_signer_scratch "$input"; then
            printf 'scratch=accepted\n'
        else
            printf 'scratch=rejected\n'
        fi
        ;;
    common) snapshot_common "$input" "$state" ;;
    markers) attest_launcher_markers "$input" ;;
    evidence) publish_launcher_evidence "$input" ;;
    immutable)
        if launcher_require_immutable_equal "$input" "$state"; then
            printf 'immutable=accepted\n'
        else
            printf 'immutable=rejected\n'
        fi
        ;;
    process)
        cat() {
            [[ $1 == /proc/73/stat ]] || return 97
            printf '73 (privilege broker) S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 987\n'
        }
        launcher_process_start "$input"
        ;;
    socket-*)
        socket_case=${mode#socket-}
        socket_removed=false
        test() {
            case "$1:$2" in
                -S:*) [[ $socket_case != nonsocket ]] ;;
                !:-L) [[ $socket_case != symlink ]] ;;
                !:-e) [[ $socket_removed == true ]] ;;
                *) builtin test "$@" ;;
            esac
        }
        stat() {
            case $2 in
                %d:%i) [[ $socket_case == mismatch ]] && printf '9:9\n' || printf '7:7\n' ;;
                %U:%G:%a) [[ $socket_case == metadata ]] && printf 'root:wheel:600\n' || printf 'root:wheel:660\n' ;;
                *) return 97 ;;
            esac
        }
        rm() {
            [[ $socket_case != rm-failure ]] || return 1
            socket_removed=true
        }
        if launcher_remove_verified_socket "$input" "$state"; then
            printf 'socket=accepted removed=%s\n' "$socket_removed"
        else
            printf 'socket=rejected removed=%s\n' "$socket_removed"
        fi
        ;;
    empty-bytes) launcher_require_empty_bytes "$input" ;;
    device-tuple) launcher_lock_device_inode "$input" ;;
    ofd) launcher_normalize_ofd_lock_record "$input" "$state" ;;
    locks) launcher_proc_locks_has_record "$input" "$state" ;;
    scope) launcher_verified_job_scope "$input" "$state" "$third" ;;
    *) exit 64 ;;
esac
"""

_PROVENANCE_HELPER_RUNNER = r"""
set -euo pipefail
provenance=$1
mode=$2
input=$3
scratch=$4
source <(awk '
    /^activation_handoff_launcher_evidence\(\) \{/ { enabled = 1 }
    enabled && /^guest_hash_value\(\) \{/ { exit }
    enabled { print }
' "$provenance")
if [[ $mode == extract-observer-fail ]]; then
    activation_handoff_observer_log() { return 1; }
else
    activation_handoff_observer_log() { :; }
fi
case $mode in
    verify)
        if activation_handoff_verify_launcher_evidence "$input"; then
            printf 'host_verify=accepted\n'
        else
            printf 'host_verify=rejected\n'
        fi
        ;;
    extract | extract-observer-fail)
        extracted="$scratch/extracted-evidence"
        if activation_handoff_launcher_evidence "$input" >"$extracted"; then
            printf 'host_extract=accepted\n'
            cat -- "$extracted"
        else
            printf 'host_extract=rejected\n'
        fi
        ;;
    *) exit 64 ;;
esac
"""

_FENCE_HELPER_RUNNER = r"""
set -euo pipefail
provenance=$1
mode=$2
input=$3
scratch=$4
source <(awk '
    /^activation_handoff_launcher_fence_evidence\(\) \(/ { enabled = 1 }
    enabled && /^activation_handoff_launcher_snapshot_common\(\) \(/ { exit }
    enabled { print }
' "$provenance")
if [[ $mode == extract-observer-fail ]]; then
    activation_handoff_observer_log() { return 1; }
else
    activation_handoff_observer_log() { :; }
fi
case $mode in
    verify)
        if activation_handoff_verify_launcher_fence "$input"; then
            printf 'fence_verify=accepted\n'
        else
            printf 'fence_verify=rejected\n'
        fi
        ;;
    extract | extract-observer-fail)
        extracted="$scratch/extracted-fence"
        if activation_handoff_launcher_fence_evidence "$input" >"$extracted"; then
            printf 'fence_extract=accepted\n'
            cat -- "$extracted"
        else
            printf 'fence_extract=rejected\n'
        fi
        ;;
    *) exit 64 ;;
esac
"""


def _snapshot(*, state: str, caller_cgroup: str = "29") -> bytes:
    return (
        "version=1\n"
        "request_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "route_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "scope_id=cccccccccccccccccccccccccccccccc\n"
        "caller_uid=1000\n"
        "caller_pid=4242\n"
        "caller_start_identity=17\n"
        f"caller_cgroup={caller_cgroup}\n"
        "broker_pid=4343\n"
        "broker_start_identity=37\n"
        "boot_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n"
        "profile_epoch=5\n"
        "policy_generation=5\n"
        f"state={state}\n"
    ).encode()


def _record(snapshot: bytes, phase: str) -> tuple[str, str]:
    encoded = base64.b64encode(snapshot).decode("ascii")
    digest = hashlib.sha256(snapshot).hexdigest()
    prefix = f"OMARCHY_PRIVILEGE_LAB active_ledger_{phase}_snapshot"
    return (f"{prefix}_b64={encoded}", f"{prefix}_sha256={digest}")


def _canonical_markers(*, caller_cgroup: str = "29") -> list[str]:
    markers = [f"OMARCHY_PRIVILEGE_LAB {check} passed" for check in CHECKS]
    for phase, state in PHASES:
        markers.extend(
            _record(_snapshot(state=state, caller_cgroup=caller_cgroup), phase)
        )
    return markers


def _write_records(
    tmp_path: Path, records: list[str], *, name: str = "markers"
) -> Path:
    path = tmp_path / name
    path.write_text("\n".join(records) + "\n")
    return path


def _write_raw_records(tmp_path: Path, raw: bytes, *, name: str = "markers") -> Path:
    path = tmp_path / name
    path.write_bytes(raw)
    return path


def _run_helper(
    tmp_path: Path, *, mode: str, input_path: Path, state: str = "", third: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "bash",
            "-c",
            _HELPER_RUNNER,
            "launcher-ledger-test",
            str(GUEST_DRIVER),
            mode,
            str(input_path),
            str(tmp_path),
            state,
            third,
        ),
        cwd=REPO,
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )


def _run_provenance_helper(
    tmp_path: Path, *, mode: str, input_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "bash",
            "-c",
            _PROVENANCE_HELPER_RUNNER,
            "launcher-evidence-host-test",
            str(PROVENANCE),
            mode,
            str(input_path),
            str(tmp_path),
        ),
        cwd=REPO,
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )


def _run_fence_helper(
    tmp_path: Path, *, mode: str, input_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        (
            "bash",
            "-c",
            _FENCE_HELPER_RUNNER,
            "launcher-fence-host-test",
            str(PROVENANCE),
            mode,
            str(input_path),
            str(tmp_path),
        ),
        cwd=REPO,
        capture_output=True,
        check=False,
        text=True,
        timeout=10,
    )


def _phase_snapshot(records: list[str], phase: str) -> bytes:
    prefix = f"OMARCHY_PRIVILEGE_LAB active_ledger_{phase}_snapshot_b64="
    encoded = next(
        record[len(prefix) :] for record in records if record.startswith(prefix)
    )
    return base64.b64decode(encoded, validate=True)


def _replace_phase_snapshot(records: list[str], phase: str, snapshot: bytes) -> None:
    b64_record, hash_record = _record(snapshot, phase)
    b64_prefix = f"OMARCHY_PRIVILEGE_LAB active_ledger_{phase}_snapshot_b64="
    hash_prefix = f"OMARCHY_PRIVILEGE_LAB active_ledger_{phase}_snapshot_sha256="
    for index, record in enumerate(records):
        if record.startswith(b64_prefix):
            records[index] = b64_record
        elif record.startswith(hash_prefix):
            records[index] = hash_record


def _changed_snapshot(snapshot: bytes, *, old: str, new: str) -> bytes:
    lines = snapshot.decode("ascii").splitlines()
    index = lines.index(old)
    lines[index] = new
    return ("\n".join(lines) + "\n").encode("ascii")


def _replace_bound_field(records: list[str], *, old: str, new: str) -> None:
    for phase, _state in PHASES:
        _replace_phase_snapshot(
            records,
            phase,
            _changed_snapshot(_phase_snapshot(records, phase), old=old, new=new),
        )


def _cgroup_for_prepared_padding(padding: str) -> str:
    for number in range(1, 1000):
        cgroup = str(number)
        encoded = base64.b64encode(
            _snapshot(state="prepared", caller_cgroup=cgroup)
        ).decode("ascii")
        actual_padding = (
            "==" if encoded.endswith("==") else "=" if encoded.endswith("=") else ""
        )
        if actual_padding == padding:
            return cgroup
    raise AssertionError(f"could not produce base64 padding {padding!r}")


@pytest.mark.parametrize("padding", ["", "=", "=="])
def test_canonical_marker_set_accepts_all_base64_padding_forms(
    tmp_path: Path, padding: str
) -> None:
    cgroup = _cgroup_for_prepared_padding(padding)
    markers = _canonical_markers(caller_cgroup=cgroup)
    assert len(markers) == 14
    prepared = next(record for record in markers if "prepared_snapshot_b64=" in record)
    encoded = prepared.split("=", maxsplit=1)[1]
    actual_padding = (
        "==" if encoded.endswith("==") else "=" if encoded.endswith("=") else ""
    )
    assert actual_padding == padding

    completed = _run_helper(
        tmp_path, mode="markers", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == [
        f"OMARCHY_PRIVILEGE_LAB handoff_check {check} passed" for check in CHECKS
    ]


def test_snapshot_common_returns_only_the_bound_canonical_fields(
    tmp_path: Path,
) -> None:
    snapshot = _snapshot(state="prepared")
    snapshot_path = tmp_path / "prepared.snapshot"
    snapshot_path.write_bytes(snapshot)

    completed = _run_helper(
        tmp_path, mode="common", input_path=snapshot_path, state="prepared"
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.encode() == snapshot.removesuffix(b"state=prepared\n")


@pytest.mark.parametrize(
    "case",
    [
        "missing-check",
        "duplicate-check",
        "foreign-check",
        "missing-snapshot",
        "duplicate-snapshot",
        "foreign-snapshot",
        "corrupt-digest",
        "malformed-base64",
        "noncanonical-base64",
        "oversized-snapshot",
        "missing-terminal-newline",
        "embedded-nul",
        "wrong-state",
        "field-order",
        "extra-field",
        "missing-field",
        "binding-drift",
        "epoch-mismatch",
    ],
)
def test_rejects_each_untrusted_launcher_attestation_case(
    tmp_path: Path, case: str
) -> None:
    cgroup = (
        _cgroup_for_prepared_padding("==") if case == "noncanonical-base64" else "29"
    )
    markers = _canonical_markers(caller_cgroup=cgroup)

    if case == "missing-check":
        markers.remove(f"OMARCHY_PRIVILEGE_LAB {CHECKS[0]} passed")
    elif case == "duplicate-check":
        markers.append(f"OMARCHY_PRIVILEGE_LAB {CHECKS[0]} passed")
    elif case == "foreign-check":
        markers[0] = "OMARCHY_PRIVILEGE_LAB active_ledger_unrecognized passed"
    elif case == "missing-snapshot":
        markers = [
            record for record in markers if "prepared_snapshot_b64=" not in record
        ]
    elif case == "duplicate-snapshot":
        markers.append(
            next(record for record in markers if "prepared_snapshot_b64=" in record)
        )
    elif case == "foreign-snapshot":
        markers.append("OMARCHY_PRIVILEGE_LAB active_ledger_foreign_snapshot_b64=QQ==")
    elif case == "corrupt-digest":
        digest = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_sha256="
        markers = [
            f"{digest}{'0' * 64}" if record.startswith(digest) else record
            for record in markers
        ]
    elif case == "malformed-base64":
        prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_b64="
        markers = [
            f"{prefix}not_base64" if record.startswith(prefix) else record
            for record in markers
        ]
    elif case == "noncanonical-base64":
        prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_b64="
        index = next(
            index for index, record in enumerate(markers) if record.startswith(prefix)
        )
        encoded = markers[index][len(prefix) :]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        final_character = encoded[-3]
        markers[index] = (
            f"{prefix}{encoded[:-3]}{alphabet[alphabet.index(final_character) | 1]}=="
        )
        assert _phase_snapshot(markers, "prepared") == _snapshot(
            state="prepared", caller_cgroup=cgroup
        )
    elif case == "oversized-snapshot":
        _replace_phase_snapshot(
            markers, "prepared", _snapshot(state="prepared", caller_cgroup="1" * 1000)
        )
    elif case == "missing-terminal-newline":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _snapshot(state="prepared").removesuffix(b"\n"),
        )
    elif case == "embedded-nul":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _snapshot(state="prepared").replace(
                b"caller_pid=4242", b"caller_pid=42\x0042"
            ),
        )
    elif case == "wrong-state":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _changed_snapshot(
                _phase_snapshot(markers, "prepared"),
                old="state=prepared",
                new="state=settled",
            ),
        )
    elif case == "field-order":
        snapshot = _phase_snapshot(markers, "prepared")
        lines = snapshot.decode("ascii").splitlines()
        lines[1], lines[2] = lines[2], lines[1]
        _replace_phase_snapshot(markers, "prepared", ("\n".join(lines) + "\n").encode())
    elif case == "extra-field":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _phase_snapshot(markers, "prepared") + b"unexpected=1\n",
        )
    elif case == "missing-field":
        snapshot = _phase_snapshot(markers, "prepared")
        lines = snapshot.decode("ascii").splitlines()
        _replace_phase_snapshot(
            markers, "prepared", ("\n".join(lines[:-1]) + "\n").encode()
        )
    elif case == "binding-drift":
        _replace_phase_snapshot(
            markers,
            "authenticating",
            _changed_snapshot(
                _phase_snapshot(markers, "authenticating"),
                old="route_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                new="route_id=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            ),
        )
    elif case == "epoch-mismatch":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _changed_snapshot(
                _phase_snapshot(markers, "prepared"),
                old="policy_generation=5",
                new="policy_generation=6",
            ),
        )
    else:
        raise AssertionError(f"unhandled case: {case}")

    completed = _run_helper(
        tmp_path, mode="markers", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode != 0
    assert "OMARCHY_PRIVILEGE_LAB handoff_check " not in completed.stdout


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            "request_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "request_id=gggggggggggggggggggggggggggggggg",
        ),
        (
            "route_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "route_id=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        ),
        (
            "scope_id=cccccccccccccccccccccccccccccccc",
            "scope_id=ccccccccccccccccccccccccccccccc",
        ),
        ("caller_uid=1000", "caller_uid=0"),
        ("caller_uid=1000", "caller_uid=1001"),
        ("caller_pid=4242", "caller_pid=1"),
        ("broker_pid=4343", "broker_pid=non-numeric"),
        ("caller_start_identity=17", "caller_start_identity=0"),
        ("caller_cgroup=29", "caller_cgroup=029"),
        (
            "boot_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "boot_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddq",
        ),
        ("policy_generation=5", "policy_generation=6"),
    ],
)
def test_rejects_resigned_canonical_field_violations(
    tmp_path: Path, old: str, new: str
) -> None:
    markers = _canonical_markers()
    _replace_bound_field(markers, old=old, new=new)

    completed = _run_helper(
        tmp_path, mode="markers", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode != 0
    assert "OMARCHY_PRIVILEGE_LAB handoff_check " not in completed.stdout


def test_publish_launcher_evidence_exports_the_canonical_native_marker_stream(
    tmp_path: Path,
) -> None:
    markers = _canonical_markers()

    completed = _run_helper(
        tmp_path, mode="evidence", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode == 0, completed.stderr
    exported = [
        line
        for line in completed.stdout.splitlines()
        if " handoff_launcher_evidence " in line
    ]
    assert exported == [
        f"OMARCHY_PRIVILEGE_LAB handoff_launcher_evidence {record}"
        for record in markers
    ]


@pytest.mark.parametrize("case", ["unknown", "duplicate", "non-14"])
def test_publish_launcher_evidence_refuses_noncanonical_marker_streams(
    tmp_path: Path, case: str
) -> None:
    markers = _canonical_markers()
    if case == "unknown":
        markers[0] = "OMARCHY_PRIVILEGE_LAB active_ledger_unknown passed"
    elif case == "duplicate":
        markers[1] = markers[0]
    elif case == "non-14":
        markers.pop()
    else:
        raise AssertionError(f"unhandled case: {case}")

    completed = _run_helper(
        tmp_path, mode="evidence", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode != 0
    assert " handoff_launcher_evidence " not in completed.stdout


def test_rejects_snapshot_hash_suffix_after_an_otherwise_valid_digest(
    tmp_path: Path,
) -> None:
    markers = _canonical_markers()
    prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_sha256="
    index = next(
        index for index, record in enumerate(markers) if record.startswith(prefix)
    )
    markers[index] = f"{markers[index]}=suffix"

    completed = _run_helper(
        tmp_path, mode="markers", input_path=_write_records(tmp_path, markers)
    )

    assert completed.returncode != 0
    assert "OMARCHY_PRIVILEGE_LAB handoff_check " not in completed.stdout


def test_rejects_unterminated_foreign_snapshot_extension(tmp_path: Path) -> None:
    markers = _canonical_markers()
    raw = (
        "\n".join(markers)
        + "\nOMARCHY_PRIVILEGE_LAB active_ledger_foreign_snapshot_b64=QQ=="
    ).encode("ascii")

    completed = _run_helper(
        tmp_path,
        mode="markers",
        input_path=_write_raw_records(tmp_path, raw),
    )

    assert completed.returncode != 0
    assert "OMARCHY_PRIVILEGE_LAB handoff_check " not in completed.stdout


def test_host_verifier_accepts_the_canonical_fourteen_record_stream(
    tmp_path: Path,
) -> None:
    completed = _run_provenance_helper(
        tmp_path,
        mode="verify",
        input_path=_write_records(tmp_path, _canonical_markers()),
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "host_verify=accepted\n"


@pytest.mark.parametrize(
    "case",
    [
        "resigned-field",
        "binding-drift",
        "wrong-state",
        "noncanonical-padding",
        "hash-suffix",
        "missing-terminal-newline",
    ],
)
def test_host_verifier_fails_closed_in_conditional_context(
    tmp_path: Path, case: str
) -> None:
    cgroup = (
        _cgroup_for_prepared_padding("==") if case == "noncanonical-padding" else "29"
    )
    markers = _canonical_markers(caller_cgroup=cgroup)
    if case == "resigned-field":
        _replace_bound_field(markers, old="caller_uid=1000", new="caller_uid=1001")
        evidence = _write_records(tmp_path, markers)
    elif case == "binding-drift":
        _replace_phase_snapshot(
            markers,
            "authenticating",
            _changed_snapshot(
                _phase_snapshot(markers, "authenticating"),
                old="route_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                new="route_id=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            ),
        )
        evidence = _write_records(tmp_path, markers)
    elif case == "wrong-state":
        _replace_phase_snapshot(
            markers,
            "prepared",
            _changed_snapshot(
                _phase_snapshot(markers, "prepared"),
                old="state=prepared",
                new="state=settled",
            ),
        )
        evidence = _write_records(tmp_path, markers)
    elif case == "noncanonical-padding":
        prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_b64="
        index = next(
            index for index, record in enumerate(markers) if record.startswith(prefix)
        )
        encoded = markers[index][len(prefix) :]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        final_character = encoded[-3]
        markers[index] = (
            f"{prefix}{encoded[:-3]}{alphabet[alphabet.index(final_character) | 1]}=="
        )
        evidence = _write_records(tmp_path, markers)
    elif case == "hash-suffix":
        prefix = "OMARCHY_PRIVILEGE_LAB active_ledger_prepared_snapshot_sha256="
        index = next(
            index for index, record in enumerate(markers) if record.startswith(prefix)
        )
        markers[index] = f"{markers[index]}=suffix"
        evidence = _write_records(tmp_path, markers)
    elif case == "missing-terminal-newline":
        evidence = _write_raw_records(
            tmp_path,
            ("\n".join(markers) + "\n").removesuffix("\n").encode("ascii"),
        )
    else:
        raise AssertionError(f"unhandled case: {case}")

    completed = _run_provenance_helper(tmp_path, mode="verify", input_path=evidence)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "host_verify=rejected\n"


def _guest_journal_line(*, pid: str, record: str) -> str:
    return f"[2026-10-31T00:00:00Z] omarchy-privilege-lab-guest[{pid}]: {record}"


def _launcher_evidence_journal(
    markers: list[str], *, early: bool = False, foreign: bool = False
) -> str:
    lines = [
        _guest_journal_line(pid="401", record="OMARCHY_PRIVILEGE_LAB proof_seed begin")
    ]
    evidence = [
        f"OMARCHY_PRIVILEGE_LAB handoff_launcher_evidence {record}"
        for record in markers
    ]
    if early:
        lines.append(_guest_journal_line(pid="401", record=evidence.pop(0)))
    lines.append(
        _guest_journal_line(
            pid="401", record="OMARCHY_PRIVILEGE_LAB handoff_observer_log_end"
        )
    )
    lines.extend(_guest_journal_line(pid="401", record=record) for record in evidence)
    if foreign:
        lines.append(_guest_journal_line(pid="909", record=evidence[0]))
    return "\n".join(lines) + "\n"


def test_host_extractor_accepts_evidence_after_the_observer_end_frame(
    tmp_path: Path,
) -> None:
    markers = _canonical_markers()
    journal = _write_raw_records(
        tmp_path, _launcher_evidence_journal(markers).encode("ascii")
    )

    completed = _run_provenance_helper(tmp_path, mode="extract", input_path=journal)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == ["host_extract=accepted", *markers]


def test_host_extractor_rejects_a_failed_observer_verification(tmp_path: Path) -> None:
    journal = _write_raw_records(
        tmp_path, _launcher_evidence_journal(_canonical_markers()).encode("ascii")
    )

    completed = _run_provenance_helper(
        tmp_path, mode="extract-observer-fail", input_path=journal
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "host_extract=rejected\n"


@pytest.mark.parametrize("case", ["early", "foreign"])
def test_host_extractor_rejects_untrusted_pid_evidence(
    tmp_path: Path, case: str
) -> None:
    journal = _write_raw_records(
        tmp_path,
        _launcher_evidence_journal(
            _canonical_markers(), early=case == "early", foreign=case == "foreign"
        ).encode("ascii"),
    )

    completed = _run_provenance_helper(tmp_path, mode="extract", input_path=journal)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "host_extract=rejected\n"


def _canonical_fence_records() -> list[str]:
    digest = "a" * 64
    before = [
        f"before_{name}_sha256={digest}"
        for name in (
            "mode",
            "profile_epoch",
            "activation_ack",
            "authority",
            "witness",
            "root_policy",
            "public_enrollment",
        )
    ]
    after = [record.replace("before_", "after_", 1) for record in before]
    return [
        "version=1",
        "pre_stop_phase=quiesced",
        "broker_pid=73",
        "broker_start=987",
        "broker_exe=/usr/libexec/omarchy-privilege/privilege-broker",
        "outcomes_lock_dev_inode=1:2",
        "broker_socket_dev_inode=3:4",
        "broker_children_empty=true",
        "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF",
        "broker_identity_dead=true",
        "broker_unit_inactive=true",
        "ofd_lock_absent_after=true",
        "old_socket_removed=true",
        'quiesce_status={"active_committed_jobs":0,"admission_closed":true,"scopes_closed":true}',
        "outcomes_entries=outcomes.lock",
        "auth_initialized=version=1",
        "auth_entries=.initialized-v1",
        "scopes_empty=true",
        "cgroup_children_empty=true",
        "cgroup_procs_empty=true",
        *before,
        "before_polkit_pid=44",
        "before_polkit_start=55",
        "post_probe_phase=verified",
        *after,
        "after_polkit_pid=44",
        "after_polkit_start=55",
        "immutable_unchanged=true",
    ]


def _replace_fence_record(records: list[str], *, old: str, new: str) -> None:
    index = records.index(old)
    records[index] = new


def _fence_journal(records: list[str], *, digest: str | None = None) -> str:
    evidence = ("\n".join(records) + "\n").encode("ascii")
    encoded = base64.b64encode(evidence).decode("ascii")
    actual_digest = hashlib.sha256(evidence).hexdigest() if digest is None else digest
    return (
        "\n".join(
            [
                _guest_journal_line(
                    pid="401", record="OMARCHY_PRIVILEGE_LAB proof_seed begin"
                ),
                _guest_journal_line(
                    pid="401", record="OMARCHY_PRIVILEGE_LAB handoff_observer_log_end"
                ),
                _guest_journal_line(
                    pid="401",
                    record=f"OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_b64={encoded}",
                ),
                _guest_journal_line(
                    pid="401",
                    record=f"OMARCHY_PRIVILEGE_LAB handoff_launcher_fence_sha256={actual_digest}",
                ),
            ]
        )
        + "\n"
    )


def test_host_fence_verifier_accepts_the_canonical_owner_fence(tmp_path: Path) -> None:
    records = _canonical_fence_records()
    completed = _run_fence_helper(
        tmp_path, mode="verify", input_path=_write_records(tmp_path, records)
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fence_verify=accepted\n"


@pytest.mark.parametrize(
    ("case", "old", "new"),
    [
        ("wrong-key", "pre_stop_phase=quiesced", "pre_stop=quiesced"),
        ("malformed-pid", "broker_pid=73", "broker_pid=0"),
        (
            "malformed-tuple",
            "outcomes_lock_dev_inode=1:2",
            "outcomes_lock_dev_inode=one:two",
        ),
        ("bad-zero-state", "scopes_empty=true", "scopes_empty=false"),
        (
            "children-present",
            "broker_children_empty=true",
            "broker_children_empty=false",
        ),
        (
            "ofd-wrong-type",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF",
            "ofd_lock_record=POSIX ADVISORY WRITE -1 0:1:2 0 EOF",
        ),
        (
            "ofd-wrong-mode",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF",
            "ofd_lock_record=OFDLCK ADVISORY READ -1 0:1:2 0 EOF",
        ),
        (
            "ofd-wrong-range",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 99",
        ),
        (
            "ofd-wrong-inode",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF",
            "ofd_lock_record=OFDLCK ADVISORY WRITE -1 0:1:9 0 EOF",
        ),
        (
            "ofd-present-after",
            "ofd_lock_absent_after=true",
            "ofd_lock_absent_after=false",
        ),
        (
            "changed-hash",
            f"after_mode_sha256={'a' * 64}",
            f"after_mode_sha256={'b' * 64}",
        ),
        (
            "changed-epoch",
            f"after_profile_epoch_sha256={'a' * 64}",
            f"after_profile_epoch_sha256={'b' * 64}",
        ),
        (
            "changed-ack",
            f"after_activation_ack_sha256={'a' * 64}",
            f"after_activation_ack_sha256={'b' * 64}",
        ),
        (
            "changed-authority",
            f"after_authority_sha256={'a' * 64}",
            f"after_authority_sha256={'b' * 64}",
        ),
        (
            "changed-witness",
            f"after_witness_sha256={'a' * 64}",
            f"after_witness_sha256={'b' * 64}",
        ),
        (
            "changed-root-policy",
            f"after_root_policy_sha256={'a' * 64}",
            f"after_root_policy_sha256={'b' * 64}",
        ),
        (
            "changed-public-enrollment",
            f"after_public_enrollment_sha256={'a' * 64}",
            f"after_public_enrollment_sha256={'b' * 64}",
        ),
        ("changed-polkit-pid", "after_polkit_pid=44", "after_polkit_pid=45"),
        ("changed-polkit-start", "after_polkit_start=55", "after_polkit_start=56"),
    ],
)
def test_host_fence_verifier_rejects_malformed_or_changed_observations(
    tmp_path: Path, case: str, old: str, new: str
) -> None:
    records = _canonical_fence_records()
    _replace_fence_record(records, old=old, new=new)
    if case == "wrong-key":
        records[0], records[1] = records[1], records[0]
    completed = _run_fence_helper(
        tmp_path, mode="verify", input_path=_write_records(tmp_path, records)
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fence_verify=rejected\n"


def test_host_fence_verifier_rejects_a_missing_terminal_newline(tmp_path: Path) -> None:
    evidence = _write_raw_records(
        tmp_path, "\n".join(_canonical_fence_records()).encode("ascii")
    )
    completed = _run_fence_helper(tmp_path, mode="verify", input_path=evidence)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fence_verify=rejected\n"


def test_host_fence_extractor_rejects_a_digest_mismatch(tmp_path: Path) -> None:
    journal = _write_raw_records(
        tmp_path,
        _fence_journal(_canonical_fence_records(), digest="0" * 64).encode("ascii"),
    )
    completed = _run_fence_helper(tmp_path, mode="extract", input_path=journal)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fence_extract=rejected\n"


def test_host_fence_extractor_returns_the_verified_canonical_fence(
    tmp_path: Path,
) -> None:
    records = _canonical_fence_records()
    journal = _write_raw_records(tmp_path, _fence_journal(records).encode("ascii"))

    completed = _run_fence_helper(tmp_path, mode="extract", input_path=journal)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines() == ["fence_extract=accepted", *records]


def test_host_fence_extractor_rejects_a_failed_observer_verification(
    tmp_path: Path,
) -> None:
    journal = _write_raw_records(
        tmp_path, _fence_journal(_canonical_fence_records()).encode("ascii")
    )

    completed = _run_fence_helper(
        tmp_path, mode="extract-observer-fail", input_path=journal
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "fence_extract=rejected\n"


@pytest.mark.parametrize(("pid", "expected"), [("73", "987\n"), ("0", ""), ("pid", "")])
def test_launcher_process_start_requires_a_positive_pid_and_start_time(
    tmp_path: Path, pid: str, expected: str
) -> None:
    completed = _run_helper(tmp_path, mode="process", input_path=Path(pid))

    assert completed.stdout == expected
    assert (completed.returncode == 0) == (pid == "73")


@pytest.mark.parametrize(
    ("after", "expected"), [(b"same\n", "accepted"), (b"changed\n", "rejected")]
)
def test_launcher_immutable_comparison_requires_byte_identity(
    tmp_path: Path, after: bytes, expected: str
) -> None:
    before_path = tmp_path / "before"
    after_path = tmp_path / "after"
    before_path.write_bytes(b"same\n")
    after_path.write_bytes(after)

    completed = _run_helper(
        tmp_path, mode="immutable", input_path=before_path, state=str(after_path)
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == f"immutable={expected}\n"


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("good", "socket=accepted removed=true\n"),
        ("mismatch", "socket=rejected removed=false\n"),
        ("symlink", "socket=rejected removed=false\n"),
        ("metadata", "socket=rejected removed=false\n"),
        ("nonsocket", "socket=rejected removed=false\n"),
    ],
)
def test_launcher_socket_removal_requires_verified_stale_identity(
    tmp_path: Path, case: str, expected: str
) -> None:
    completed = _run_helper(
        tmp_path,
        mode=f"socket-{case}",
        input_path=Path("/safe/test.sock"),
        state="7:7",
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == expected


@pytest.mark.parametrize(
    ("name", "contents", "expected_status"),
    [
        ("empty", b"", 0),
        ("self-stat", Path("/proc/self/stat").read_bytes(), 1),
    ],
    ids=("empty", "self-stat"),
)
def test_launcher_empty_byte_check_reads_content_not_stat_size(
    tmp_path: Path, name: str, contents: bytes, expected_status: int
) -> None:
    path = tmp_path / name
    path.write_bytes(contents)

    completed = _run_helper(tmp_path, mode="empty-bytes", input_path=path)

    assert completed.returncode == expected_status
    assert completed.stdout == ""


def test_launcher_empty_byte_check_rejects_a_read_failure(tmp_path: Path) -> None:
    completed = _run_helper(
        tmp_path, mode="empty-bytes", input_path=tmp_path / "missing"
    )

    assert completed.returncode != 0
    assert completed.stdout == ""


@pytest.mark.parametrize(
    ("record", "expected_status"),
    [
        ("lock:\t1: OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF\n", 0),
        ("lock:\t1: POSIX ADVISORY WRITE -1 00:01:2 0 EOF\n", 1),
        ("lock:\t1: OFDLCK ADVISORY READ -1 00:01:2 0 EOF\n", 1),
        ("lock:\t1: OFDLCK ADVISORY WRITE -1 00:01:2 0 99\n", 1),
        ("lock:\t1: OFDLCK ADVISORY WRITE -1 00:01:9 0 EOF\n", 1),
    ],
)
def test_launcher_ofd_lock_normalization_requires_the_full_linux_record(
    tmp_path: Path, record: str, expected_status: int
) -> None:
    fdinfo = tmp_path / "fdinfo"
    fdinfo.write_text(record)

    completed = _run_helper(tmp_path, mode="ofd", input_path=fdinfo, state="00:01:2")

    assert completed.returncode == expected_status
    assert completed.stdout == (
        "OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF\n" if expected_status == 0 else ""
    )


@pytest.mark.parametrize("tuple_spelling", ["00:01:2", "0:1:2"])
def test_launcher_ofd_lock_normalization_canonicalizes_device_padding(
    tmp_path: Path, tuple_spelling: str
) -> None:
    fdinfo = tmp_path / "fdinfo"
    fdinfo.write_text("lock:\t1: OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF\n")

    completed = _run_helper(
        tmp_path, mode="ofd", input_path=fdinfo, state=tuple_spelling
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "OFDLCK ADVISORY WRITE -1 0:1:2 0 EOF\n"


def test_launcher_lock_device_tuple_uses_regular_file_st_dev(tmp_path: Path) -> None:
    lock_file = tmp_path / "ordinary-lock-file"
    lock_file.write_bytes(b"lock\n")
    metadata = lock_file.stat()
    expected = (
        f"{os.major(metadata.st_dev):x}:{os.minor(metadata.st_dev):x}:{metadata.st_ino}"
    )

    completed = _run_helper(tmp_path, mode="device-tuple", input_path=lock_file)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == f"{expected}\n"


@pytest.mark.parametrize(
    ("records", "expected_status"),
    [
        ("1: OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF\n", 0),
        ("", 1),
        (
            "1: OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF\n"
            "2: OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF\n",
            2,
        ),
        ("1: POSIX ADVISORY WRITE -1 00:01:2 0 EOF\n", 2),
    ],
)
def test_launcher_global_lock_check_requires_one_normalized_record(
    tmp_path: Path, records: str, expected_status: int
) -> None:
    locks = tmp_path / "locks"
    locks.write_text(records)

    completed = _run_helper(
        tmp_path,
        mode="locks",
        input_path=locks,
        state="OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF",
    )

    assert completed.returncode == expected_status
    assert completed.stdout == ""


def test_launcher_global_lock_check_distinguishes_read_failure_from_absence(
    tmp_path: Path,
) -> None:
    completed = _run_helper(
        tmp_path,
        mode="locks",
        input_path=tmp_path / "unreadable-or-missing-locks",
        state="OFDLCK ADVISORY WRITE -1 00:01:2 0 EOF",
    )

    assert completed.returncode == 2
    assert completed.stdout == ""


@pytest.mark.parametrize(
    ("trusted", "native", "fence", "expected"),
    [
        ("true", "true", "true", '{"count":1,"outcome":"finished-zero"}\n'),
        ("false", "true", "true", '{"count":null,"outcome":"unverified"}\n'),
        ("true", "false", "true", '{"count":null,"outcome":"unverified"}\n'),
        ("true", "true", "false", '{"count":null,"outcome":"unverified"}\n'),
    ],
)
def test_launcher_finished_zero_requires_all_verified_evidence(
    tmp_path: Path, trusted: str, native: str, fence: str, expected: str
) -> None:
    completed = _run_helper(
        tmp_path,
        mode="scope",
        input_path=Path(trusted),
        state=native,
        third=fence,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == expected


def test_launcher_stages_the_security_key_provider_at_the_signer_path() -> None:
    driver = GUEST_DRIVER.read_text()
    signer = (REPO / "privilege/lab/authority-one-sign").read_text()
    crypto_root = re.search(r"^\s*local crypto=(\S+)", driver, flags=re.MULTILINE)
    signer_root = re.search(r"^root=(\S+)$", signer, flags=re.MULTILINE)
    staged_provider = re.search(
        r'^\s*stage_launcher_asset "\$mount" sk-dummy\.so "\$crypto/(.+)" 755$',
        driver,
        flags=re.MULTILINE,
    )
    signer_provider = re.search(
        r'^export SSH_SK_PROVIDER="\$root/(.+)"$', signer, flags=re.MULTILINE
    )

    assert crypto_root is not None
    assert signer_root is not None
    assert staged_provider is not None
    assert signer_provider is not None
    assert crypto_root.group(1) == signer_root.group(1)
    assert staged_provider.group(1) == signer_provider.group(1)


@pytest.mark.parametrize(
    ("kind", "state", "accepted", "created"),
    [
        ("absent", "", True, True),
        ("directory", "", True, False),
        ("wrong-mode", "", False, False),
        ("directory", "foreign-owner", False, False),
        ("file", "", False, False),
        ("symlink", "", False, False),
        ("dangling-symlink", "", False, False),
        ("absent", "install-failure", False, True),
        ("directory", "stat-failure", False, False),
    ],
)
def test_launcher_signer_scratch_requires_private_root_directory(
    tmp_path: Path, kind: str, state: str, *, accepted: bool, created: bool
) -> None:
    tmp_path.chmod(0o755)
    scratch = tmp_path / "signer-scratch"
    if kind in {"directory", "wrong-mode", "symlink"}:
        directory = tmp_path / "target" if kind == "symlink" else scratch
        directory.mkdir(mode=0o700)
        if kind == "wrong-mode":
            directory.chmod(0o755)
        if kind == "symlink":
            scratch.symlink_to(directory, target_is_directory=True)
    elif kind == "dangling-symlink":
        scratch.symlink_to(tmp_path / "missing", target_is_directory=True)
    elif kind == "file":
        scratch.write_text("preserved")

    completed = _run_helper(tmp_path, mode="scratch", input_path=scratch, state=state)

    assert completed.returncode == 0, completed.stderr
    assert ("install-called\n" in completed.stdout) == created
    assert completed.stdout.endswith(
        f"scratch={'accepted' if accepted else 'rejected'}\n"
    )
    if accepted:
        assert scratch.is_dir()
        assert not scratch.is_symlink()
        assert scratch.stat().st_mode & 0o777 == 0o700
    elif kind == "file":
        assert scratch.read_text() == "preserved"
    elif kind in {"symlink", "dangling-symlink"}:
        assert scratch.is_symlink()


@pytest.mark.parametrize(
    "parent_kind", ["missing", "symlink", "file", "mode", "owner", "stat-failure"]
)
def test_launcher_signer_scratch_refuses_unsafe_parent(
    tmp_path: Path, parent_kind: str
) -> None:
    parent = tmp_path / "parent"
    state = ""
    if parent_kind == "symlink":
        target = tmp_path / "target"
        target.mkdir(mode=0o755)
        parent.symlink_to(target, target_is_directory=True)
    elif parent_kind == "file":
        parent.write_text("preserved")
    elif parent_kind in {"mode", "owner", "stat-failure"}:
        parent.mkdir(mode=0o777 if parent_kind == "mode" else 0o755)
        parent.chmod(0o777 if parent_kind == "mode" else 0o755)
        if parent_kind == "owner":
            state = "foreign-parent"
        elif parent_kind == "stat-failure":
            state = "stat-failure"

    scratch = parent / "signer-scratch"
    completed = _run_helper(tmp_path, mode="scratch", input_path=scratch, state=state)

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == "scratch=rejected\n"
    assert not scratch.exists()
    if parent_kind == "missing":
        assert not parent.exists()
    elif parent_kind == "symlink":
        assert parent.is_symlink()
    elif parent_kind == "file":
        assert parent.read_text() == "preserved"
    else:
        assert parent.stat().st_mode & 0o777 == (
            0o777 if parent_kind == "mode" else 0o755
        )


def test_launcher_prepares_actual_signer_scratch_before_native() -> None:
    driver = GUEST_DRIVER.read_text()
    signer = (REPO / "privilege/lab/authority-one-sign").read_text()
    scratch_template = re.search(r"^frame=\$\(mktemp (\S+)\)$", signer, re.MULTILINE)
    assert scratch_template is not None
    parent = str(Path(scratch_template.group(1)).parent)
    probe = driver.split("run_launcher_probe() {", 1)[1]
    setup = f"prepare_launcher_signer_scratch {parent} || return 1"

    assert probe.index(setup) < probe.index("launcher_emit_wrapper_diagnostics")
    assert probe.index("launcher_emit_wrapper_diagnostics") < probe.index(
        "/usr/local/libexec/privilege_authority_suite run-active-launcher-ledger"
    )
