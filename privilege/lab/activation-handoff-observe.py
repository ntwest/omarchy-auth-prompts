#!/usr/bin/env python3
"""Observe real production lifecycle boundaries inside a disposable lab guest."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeGuard, override

sys.path.insert(0, str(Path(__file__).parent))
from privilege.packaging import lifecycle

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

STATE = Path("/var/lib/omarchy-privilege")
MODE = STATE / "mode"
EPOCH = STATE / "profile-epoch"
TRANSACTION = STATE / "activation-transaction-v1"
AUTHORITY = Path("/run/omarchy-privilege/authority-instance-v1")
WITNESS = Path("/run/omarchy-privilege-broker/current-policy-witness-v1")
ROOT = Path("/etc/omarchy-privilege/root-policy-v1.json")
PUBLIC = Path("/etc/omarchy-privilege/public-enrollment-v2.json")
BROKER = "/run/omarchy-privilege-broker/broker.sock"
REQUEST_ID = bytes(range(1, 17))
STATUS_REQUEST = b"PRPC\x01\x08" + REQUEST_ID
CLOSED_STATUS = b"PRPS\x01\x08\x00\x00\x00\x02\xff\x01"
CLOSED_CLASSIFY = b"PRPS\x01\x03\x00\x00\x00\x02\xff\x02"
OPEN_STATUS = b"PRPS\x01\x08" + REQUEST_ID + b"\x00\x00\x00\x01\x00"
RECOVERY_POLICY = Path(
    "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy"
)
BOOTSTRAP_RECORD = Path("/run/activation-handoff-bootstrap.json")


def emit(value: str) -> None:
    print("OMARCHY_PRIVILEGE_LAB " + value, flush=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def rooted(path: Path, mode: int) -> bytes:
    details = path.lstat()
    require(stat.S_ISREG(details.st_mode), f"not regular: {path}")
    require(
        details.st_uid == 0 and stat.S_IMODE(details.st_mode) == mode,
        f"unsafe owner/mode: {path}",
    )
    contents = path.read_bytes()
    require(len(contents) <= 65536, f"oversize record: {path}")
    emit(
        f"handoff_record path={path} mode={mode:o} sha256={hashlib.sha256(contents).hexdigest()}"
    )
    return contents


def is_document(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def document(contents: bytes) -> dict[str, object]:
    value: object = json.loads(contents)
    if not is_document(value):
        raise RuntimeError("expected JSON object")
    return value


def recovery_asset(candidate: Path, candidate_sha256: str) -> bytes:
    """Read only the one fixed asset already approved by candidate validation."""
    manifest = candidate / "manifest.json"
    manifest_bytes = rooted(manifest, 0o600)
    require(
        hashlib.sha256(manifest_bytes).hexdigest() == candidate_sha256,
        "bootstrap candidate manifest digest mismatch",
    )
    artifacts = document(manifest_bytes).get("artifacts")
    require(is_document(artifacts), "bootstrap candidate artifacts invalid")
    if not is_document(artifacts):
        raise RuntimeError("bootstrap candidate artifacts invalid")
    asset = artifacts.get("root_recovery_policy")
    if not is_document(asset):
        raise RuntimeError("bootstrap candidate recovery artifact absent")
    require(
        asset.get("path") == "packaging/org.omarchy.privilege.recovery.policy"
        and asset.get("payload") == str(RECOVERY_POLICY)
        and asset.get("owner") == "root"
        and asset.get("mode") == 0o644,
        "bootstrap candidate recovery artifact differs from fixed contract",
    )
    source = candidate / "packaging/org.omarchy.privilege.recovery.policy"
    # Production stage() deliberately keeps non-executables private at 0600.
    contents = rooted(source, 0o600)
    require(
        hashlib.sha256(contents).hexdigest() == asset.get("sha256"),
        "bootstrap candidate recovery artifact digest mismatch",
    )
    return contents


def bootstrap_recovery(operation: str, candidate_sha256: str) -> None:
    """Temporarily stage only an approved artifact; preserve installer O_EXCL."""
    require(
        re.fullmatch(r"[0-9a-f]{64}", candidate_sha256) is not None,
        "bootstrap candidate identifier invalid",
    )
    candidate = Path("/var/lib/omarchy-privilege-staging") / candidate_sha256
    expected = recovery_asset(candidate, candidate_sha256)
    parent = RECOVERY_POLICY.parent.stat()
    require(
        parent.st_uid == 0 and parent.st_mode & 0o022 == 0,
        "bootstrap recovery parent unsafe",
    )
    if operation == "bootstrap-stage":
        with RECOVERY_POLICY.open("xb") as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(expected)
            output.flush()
            os.fsync(output.fileno())
            created = os.fstat(output.fileno())
        with BOOTSTRAP_RECORD.open("x") as record:
            record.write(
                json.dumps(
                    {
                        "candidate": candidate_sha256,
                        "device": created.st_dev,
                        "inode": created.st_ino,
                        "sha256": hashlib.sha256(expected).hexdigest(),
                    }
                )
            )
        emit("handoff_bootstrap recovery_policy_staged")
    elif operation == "bootstrap-release":
        retained = document(BOOTSTRAP_RECORD.read_bytes())
        details = RECOVERY_POLICY.lstat()
        require(
            retained.get("candidate") == candidate_sha256
            and retained.get("device") == details.st_dev
            and retained.get("inode") == details.st_ino
            and retained.get("sha256") == hashlib.sha256(expected).hexdigest()
            and rooted(RECOVERY_POLICY, 0o644) == expected,
            "bootstrap recovery asset changed; refusing removal",
        )
        RECOVERY_POLICY.unlink()
        emit("handoff_bootstrap recovery_policy_released_for_real_enrollment")
    else:
        raise RuntimeError("invalid bootstrap operation")


def rpc(frame: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.settimeout(10)
        client.connect(BROKER)
        client.sendall(frame)
        return client.recv(4096)


def command(argv: Sequence[str]) -> str:
    return subprocess.run(
        argv, check=True, capture_output=True, text=True, env={}, timeout=30
    ).stdout


def wait_for(predicate: Callable[[], bool], message: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise RuntimeError(message)


def validated_outcome_lock() -> bytes | None:
    """Validate the one infrastructure file excluded by native scan_records()."""
    try:
        directory = os.open(
            STATE / "outcomes",
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except FileNotFoundError:
        return None
    try:
        details = os.fstat(directory)
        require(
            details.st_uid == 0 and stat.S_IMODE(details.st_mode) == 0o700,
            "unsafe outcomes directory",
        )
        try:
            descriptor = os.open(
                "outcomes.lock",
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
        except FileNotFoundError:
            return None
        try:
            details = os.fstat(descriptor)
            require(
                stat.S_ISREG(details.st_mode)
                and details.st_uid == 0
                and stat.S_IMODE(details.st_mode) == 0o600
                and details.st_nlink == 1,
                "unsafe native outcomes lock",
            )
            contents = os.read(descriptor, 1)
            require(contents == b"", "native outcomes lock is not empty")
            return contents
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def outcome_snapshot() -> tuple[tuple[str, str], ...]:
    lock = validated_outcome_lock()
    files: list[tuple[str, str]] = []
    for directory in (STATE / "outcomes", STATE / "requester-submissions"):
        if not directory.exists():
            continue
        for path in sorted(directory.rglob("*")):
            relative = str(path.relative_to(STATE))
            if relative == "outcomes/outcomes.lock":
                if lock is None:
                    raise RuntimeError("native outcomes lock changed during snapshot")
                contents = lock
            elif path.is_file():
                contents = path.read_bytes()
            else:
                continue
            files.append((relative, hashlib.sha256(contents).hexdigest()))
    return tuple(files)


def verify_outcome_conservation(
    before: tuple[tuple[str, str], ...],
    after: tuple[tuple[str, str], ...],
    trace: bytes,
) -> None:
    # Preserve exact evidence before any conservation assertion can fail.
    for phase, files in (("before", before), ("after", after)):
        emit(
            "handoff_outcome_inventory=" + json.dumps({"phase": phase, "files": files})
        )
    emit(f"handoff_trace_sha256={hashlib.sha256(trace).hexdigest()} bytes={len(trace)}")
    emit("handoff_trace_base64=" + base64.b64encode(trace).decode("ascii"))
    validated_outcome_lock()
    # outcomes.cpp scan_records() excludes precisely this fixed infrastructure name.
    before_records = tuple(
        item for item in before if item[0] != "outcomes/outcomes.lock"
    )
    after_records = tuple(item for item in after if item[0] != "outcomes/outcomes.lock")
    require(before_records == after_records, "native recovery changed durable outcomes")


@dataclass
class ObservedBackend(lifecycle.SystemBackend):
    """Delegate every production transition; inspect only at returned boundaries."""

    case: str = "success"
    pending_bytes: bytes = b""
    prepared: lifecycle.PreparedActivation | None = None
    negative_proved: bool = False

    @override
    def start(self, unit: str) -> None:
        super().start(unit)
        if unit == "omarchy-privilege-broker.service":
            require(rpc(b"PCST\x01") == b"PCSA\x01", "started broker is not closed")
            emit("handoff_observation broker_closed_ready")

    @override
    def run(self, argv: Sequence[str]) -> str:
        output = super().run(argv)
        if len(argv) > 1 and argv[1] == "prepare":
            self.prepared = lifecycle.parse_prepared_activation(output)
            require(
                rooted(MODE, 0o644) == b"maintenance\n", "prepare published enabled"
            )
            epoch = int(rooted(EPOCH, 0o600))
            require(
                self.prepared.profile_epoch
                == self.prepared.active_instance_generation
                == epoch,
                "prepare generation mismatch",
            )
            authority = rooted(AUTHORITY, 0o600)
            require(
                hashlib.sha256(authority).hexdigest()
                == self.prepared.authority_instance_sha256,
                "prepare authority digest mismatch",
            )
            rooted(ROOT, 0o600)
            rooted(PUBLIC, 0o644)
            emit("handoff_prepare_receipt=" + output.strip())
            emit("handoff_check production_prepare passed")
        return output

    @override
    def begin_activation_transaction(self) -> lifecycle.ActivationTransaction:
        pending = super().begin_activation_transaction()
        self.pending_bytes = rooted(TRANSACTION, 0o600)
        independent = lifecycle.parse_activation_transaction(self.pending_bytes)
        witness = lifecycle.parse_current_policy_witness(rooted(WITNESS, 0o600))
        require(
            pending == independent and pending.state == "pending",
            "pending reread mismatch",
        )
        require(
            {key: value for key, value in asdict(pending).items() if key != "state"}
            == asdict(witness),
            "pending witness mismatch",
        )
        require(rooted(MODE, 0o644) == b"maintenance\n", "pending mode changed")
        require(rpc(b"PCST\x01") == b"PCSA\x01", "runtime is not prepared closed")
        emit("handoff_check closed_witness_pending passed")
        return pending

    @override
    def current_policy_witness(self) -> lifecycle.CurrentPolicyWitness:
        try:
            return super().current_policy_witness()
        except lifecycle.LifecycleError:
            for path in (WITNESS.parent, WITNESS):
                try:
                    details = path.lstat()
                except OSError as error:
                    emit(f"handoff_startup_path path={path} unavailable={error.errno}")
                else:
                    emit(
                        f"handoff_startup_path path={path} uid={details.st_uid} mode={stat.S_IMODE(details.st_mode):o}"
                    )
            for argv in (
                (
                    "/usr/bin/systemctl",
                    "show",
                    "--property=ActiveState,SubState,MainPID,Result",
                    "omarchy-privilege-broker.service",
                ),
                (
                    "/usr/bin/journalctl",
                    "--no-pager",
                    "--output=cat",
                    "--lines=16",
                    "--unit=omarchy-privilege-broker.service",
                ),
            ):
                try:
                    output = command(argv)
                except (OSError, subprocess.SubprocessError) as error:
                    emit("handoff_startup_diagnostic_error=" + str(error))
                else:
                    for line in output.splitlines():
                        emit("handoff_startup_diagnostic=" + line)
            raise

    @override
    def write_enabled(self, path: Path) -> None:
        super().write_enabled(path)
        require(rooted(MODE, 0o644) == b"enabled\n", "enabled publication failed")
        require(
            rooted(TRANSACTION, 0o600) == self.pending_bytes, "enabled rewrote pending"
        )
        require(
            rpc(STATUS_REQUEST) == CLOSED_STATUS, "enabled alone admitted public status"
        )
        emit("handoff_check enabled_stays_closed passed")

    def drift(self) -> None:
        path = {"root": ROOT, "public": PUBLIC, "authority": AUTHORITY}[self.case]
        before = path.read_bytes()
        # Append a valid JSON whitespace byte or an invalid authority line. Keep ownership/mode.
        with path.open("ab") as stream:
            stream.write(b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        require(path.read_bytes() == before + b"\n", "drift injection failed")
        emit(
            f"handoff_drift path={path} before={hashlib.sha256(before).hexdigest()} after={hashlib.sha256(path.read_bytes()).hexdigest()}"
        )

    @override
    def admission_handoff(self) -> None:
        if self.case in {"root", "public", "authority"}:
            self.drift()
            try:
                super().admission_handoff()
            except lifecycle.LifecycleError:
                require(
                    rooted(TRANSACTION, 0o600) == self.pending_bytes,
                    "drift acknowledged",
                )
                require(
                    rpc(STATUS_REQUEST) == CLOSED_STATUS, "drift opened public status"
                )
                emit(f"handoff_check drift_{self.case} passed")
                self.negative_proved = True
                raise
            raise RuntimeError("drift handoff unexpectedly succeeded")
        if self.case == "send-failure":
            self.reply_failure()
            raise lifecycle.LifecycleError("observed genuine native PAHA send failure")
        super().admission_handoff()
        acknowledged = super().activation_transaction()
        require(acknowledged.state == "acknowledged", "handoff not acknowledged")
        expected = lifecycle.parse_activation_transaction(self.pending_bytes)
        require(
            asdict(acknowledged) | {"state": "pending"} == asdict(expected),
            "ack binding changed",
        )
        ack_bytes = rooted(TRANSACTION, 0o600)
        require(
            rpc(STATUS_REQUEST) == OPEN_STATUS,
            "public status unavailable after handoff",
        )
        require(
            "profile=active "
            in command(
                ("/usr/libexec/omarchy-privilege/policy-image-preparer", "status")
            ),
            "active authority verification failed",
        )
        emit("handoff_check root_peer_success passed")
        try:
            super().admission_handoff()
        except lifecycle.LifecycleError:
            require(
                rooted(TRANSACTION, 0o600) == ack_bytes,
                "duplicate rewrote acknowledgement",
            )
            require(rpc(STATUS_REQUEST) == OPEN_STATUS, "duplicate changed admission")
            emit("handoff_check sequential_duplicate passed")
        else:
            raise RuntimeError("duplicate handoff succeeded")

    def reply_failure(self) -> None:
        """Queue a real root request while its verified receiver is stopped."""
        pid = int(
            command(
                (
                    "/usr/bin/systemctl",
                    "show",
                    "--value",
                    "--property",
                    "MainPID",
                    "omarchy-privilege-broker.service",
                )
            ).strip()
        )
        require(pid > 1, "invalid guest broker PID")
        require(
            Path(f"/proc/{pid}/exe").resolve()
            == Path("/usr/libexec/omarchy-privilege/privilege-broker"),
            "guest broker identity mismatch",
        )
        require(
            "omarchy-privilege-broker.service"
            in Path(f"/proc/{pid}/cgroup").read_text(),
            "guest broker ownership mismatch",
        )
        before_epoch = EPOCH.read_bytes()
        before_outcomes = outcome_snapshot()
        trace = Path("/run/activation-handoff-send.trace")
        pidfd = os.pidfd_open(pid)
        stopped = False
        tracer = subprocess.Popen(
            (
                "/usr/bin/strace",
                "-qq",
                "-f",
                "-s",
                "128",
                "-e",
                "trace=sendto,sendmsg",
                "-p",
                str(pid),
                "-o",
                str(trace),
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env={},
        )
        try:
            wait_for(
                lambda: (
                    f"TracerPid:\t{tracer.pid}\n"
                    in Path(f"/proc/{pid}/status").read_text()
                ),
                "guest strace did not attach",
            )
            signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
            stopped = True
            wait_for(
                lambda: (
                    re.search(
                        r"^State:\s+[tT]", Path(f"/proc/{pid}/status").read_text(), re.M
                    )
                    is not None
                ),
                "guest broker did not stop",
            )
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(10)
                client.connect(BROKER)
                client.sendall(b"PAHT\x01")
                client.shutdown(socket.SHUT_RD)
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                stopped = False
                wait_for(
                    lambda: (
                        trace.exists()
                        and re.search(
                            r'sendto\([^\n]*"PAHA\\1"[^\n]*= -1 EPIPE',
                            trace.read_text(),
                        )
                        is not None
                    ),
                    "actual PAHA EPIPE was not observed",
                )
                wait_for(
                    lambda: MODE.read_bytes() == b"maintenance\n",
                    "native recovery did not publish maintenance",
                )
                # A round trip joins the broker dispatch boundary after its failed-send recovery.
                classification = rpc(b"PRPC\x01\x03")
                after_outcomes = outcome_snapshot()
                verify_outcome_conservation(
                    before_outcomes, after_outcomes, trace.read_bytes()
                )
                require(
                    classification == CLOSED_CLASSIFY,
                    "native recovery admitted route classification",
                )
                require(
                    EPOCH.read_bytes() == before_epoch, "native recovery changed epoch"
                )
                record = lifecycle.parse_activation_transaction(
                    rooted(TRANSACTION, 0o600)
                )
                require(
                    record.state == "acknowledged",
                    "native recovery discarded acknowledgement",
                )
                require(
                    asdict(record) | {"state": "pending"}
                    == asdict(
                        lifecycle.parse_activation_transaction(self.pending_bytes)
                    ),
                    "native recovery changed acknowledgement binding",
                )
                emit(
                    f"handoff_native_recovery epoch={before_epoch.decode().strip()} outcomes={sum(name != 'outcomes/outcomes.lock' for name, _ in before_outcomes)} acknowledged=preserved"
                )
                for line in trace.read_text().splitlines():
                    emit("handoff_trace=" + line)
                emit("handoff_check send_failure_native_recovery passed")
                self.negative_proved = True
        finally:
            if stopped:
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)
            os.close(pidfd)
            tracer.terminate()
            _, diagnostics = tracer.communicate(timeout=10)
            if diagnostics:
                emit(
                    "handoff_strace_diagnostic="
                    + diagnostics.decode(errors="replace").strip()
                )


def main() -> None:
    require(os.getuid() == os.geteuid() == 0, "guest root required")
    require(
        Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        == "omarchy-privilege-lab-v1",
        "not a lab guest",
    )
    require(
        Path("/sys/class/dmi/id/product_name").read_text().strip() == "PrivilegeLab",
        "wrong guest identity",
    )
    suite = sys.argv[1]
    if suite in {"bootstrap-stage", "bootstrap-release"}:
        bootstrap_recovery(suite, sys.argv[2])
        return
    case = suite.removeprefix("activation-handoff-")
    require(
        case in {"success", "root", "public", "authority", "send-failure"},
        "invalid proof case",
    )
    require(
        not any(path.name != "lo" for path in Path("/sys/class/net").iterdir()),
        "network present",
    )
    require(not Path("/sys/bus/usb/devices/usb1").exists(), "USB present")
    emit(f"handoff_case={case} topology=laptop/laptop/main")
    measured = command(
        ("/usr/libexec/omarchy-privilege/policy-image-preparer", "measure-sources")
    ).strip()
    enrollment = (STATE / "policy/policy.enrollment").read_text()
    captured_sources = [
        line
        for line in enrollment.splitlines()
        if line.startswith("source_tree_sha256=")
    ]
    require(len(captured_sources) == 1, "native enrollment source digest is ambiguous")
    emit("handoff_live_sources=" + measured)
    emit("handoff_captured_sources=" + captured_sources[0])
    profile_manifest = document((STATE / "policy/profile-manifest.json").read_bytes())
    require(
        measured == captured_sources[0], "live sources differ from enrolled snapshot"
    )
    require(
        measured
        == "source_tree_sha256=" + str(profile_manifest.get("source_tree_sha256")),
        "live sources differ from captured profile manifest",
    )
    bootstrap = document(BOOTSTRAP_RECORD.read_bytes())
    candidate_sha256 = bootstrap.get("candidate")
    require(isinstance(candidate_sha256, str), "bootstrap candidate missing")
    if not isinstance(candidate_sha256, str):
        raise RuntimeError("bootstrap candidate missing")
    expected_policy = recovery_asset(
        Path("/var/lib/omarchy-privilege-staging") / candidate_sha256, candidate_sha256
    )
    require(
        rooted(RECOVERY_POLICY, 0o644) == expected_policy,
        "real enrollment did not republish the pinned recovery policy",
    )
    emit("handoff_check captured_enrolled_live_sources_equal passed")
    backend = ObservedBackend(case=case)
    observe_lifecycle(backend)
    emit(f"handoff_case_complete={case}")


def observe_lifecycle(backend: ObservedBackend) -> None:
    """Propagate failures before the exact expected negative handoff boundary."""
    try:
        lifecycle.Lifecycle(backend).initial_activate()
    except lifecycle.LifecycleError as error:
        if backend.case == "success" or not backend.negative_proved:
            raise
        emit("handoff_outer_cleanup_epoch=" + EPOCH.read_text().strip())
        emit("handoff_expected_lifecycle_error=" + str(error))
    else:
        require(backend.case == "success", "negative case did not fail")


if __name__ == "__main__":
    main()
