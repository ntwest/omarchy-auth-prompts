#!/usr/bin/python3 -I
"""Fixed root-only recovery of main's freshly reviewed policy profile.

The production plan pins one reviewed replacement profile and epoch-2 state.
The default check reads state; only ``--apply`` changes the installed profile.
"""

from __future__ import annotations

import argparse
import contextlib
import grp
import hashlib
import json
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final, TypeGuard

if TYPE_CHECKING:
    from collections.abc import Sequence


_BROKER: Final = "omarchy-privilege-broker.service"
_SEAT: Final = "omarchy-privilege-seat.service"
_SYSTEMCTL: Final = "/usr/bin/systemctl"
_CONTROL: Final = "/usr/libexec/omarchy-privilege/broker-control.py"
_PREPARER: Final = "/usr/libexec/omarchy-privilege/policy-image-preparer"
_MAINTENANCE: Final = (_PREPARER, "maintenance")
_OLD_POLICY_SHA256: Final = (
    "4f82584ee5f95c78c049b470320b0aec464ff601af5dd31f4fbad69cdcf4c887"
)
_OLD_PROFILE: Final = (
    "28619fa3da6a2facb6c3048351d3af38cb3e897f8352cc9730fe6be317d5de068"
    "f887aeb9c42a5ea58aca92383b7c3ee2734175152f3f4e64b72e5899131c0e1"
)
_ARTIFACTS: Final = {
    Path(
        "/usr/libexec/omarchy-privilege/privilege-broker"
    ): "0fa500ae35c76661b3c76867e26a6dd6db7b126fc21cb92e7d59a458d9be1091",
    Path(
        "/usr/libexec/omarchy-privilege/privilege-seat-popup-service"
    ): "d029d70f780abfe550a36fd0ebc1f761850a517ef5637e4eb5062187ed0cffa4",
    Path(_PREPARER): "f4d4b876a11d9306c0f8f07a16fb611165f626e9e5d5cd40662154a952fbb12a",
    Path(_CONTROL): "9551fb76dac3274c4d8e9229b5b8ee5be5d2e235fa8f6da44f06b0a8cddea9c8",
}


class RecoveryError(ValueError):
    """A fixed recovery check or transition failed."""


@dataclass(frozen=True, slots=True)
class ServiceSocket:
    path: Path
    unit: str
    parent_group: int
    parent_mode: int
    group: int
    mode: int


def _service_sockets() -> tuple[ServiceSocket, ...]:
    wheel = grp.getgrnam("wheel").gr_gid
    return (
        ServiceSocket(
            Path("/run/omarchy-privilege-broker/broker.sock"),
            _BROKER,
            wheel,
            0o750,
            wheel,
            0o660,
        ),
        *(
            ServiceSocket(
                Path("/run/omarchy-privilege-seat") / name, _SEAT, 0, 0o711, 0, 0o666
            )
            for name in ("admission.sock", "signing.sock", "verifier-context.sock")
        ),
    )


def _socket_details(spec: ServiceSocket) -> os.stat_result:
    parent = spec.path.parent.lstat()
    if (
        not _secure_ancestors(spec.path)
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != 0
        or parent.st_gid != spec.parent_group
        or stat.S_IMODE(parent.st_mode) != spec.parent_mode
    ):
        raise RecoveryError("service socket parent differs from its fixed identity")
    details = spec.path.lstat()
    if (
        not stat.S_ISSOCK(details.st_mode)
        or details.st_uid != 0
        or details.st_gid != spec.group
        or stat.S_IMODE(details.st_mode) != spec.mode
    ):
        raise RecoveryError("service socket differs from its fixed identity")
    return details


def _service_pid(unit: str, *, active: bool) -> int:
    result = subprocess.run(
        (_SYSTEMCTL, "show", "--property=ActiveState", "--property=MainPID", unit),
        check=True,
        capture_output=True,
        text=True,
        env={},
        timeout=10,
    )
    values = dict(line.split("=", 1) for line in result.stdout.splitlines())
    pid = int(values.get("MainPID", "-1"))
    expected = "active" if active else "inactive"
    if values.get("ActiveState") != expected or (pid <= 0 if active else pid != 0):
        raise RecoveryError("service process has not reached the required state")
    return pid


def remove_dead_service_socket(spec: ServiceSocket) -> None:
    """Unlink only an unchanged socket after its stopped unit has no listener."""
    _service_pid(spec.unit, active=False)
    try:
        before = _socket_details(spec)
    except FileNotFoundError:
        return
    with socket.socket(
        socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
    ) as peer:
        peer.settimeout(1)
        try:
            peer.connect(str(spec.path))
        except ConnectionRefusedError:
            after = _socket_details(spec)
            if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                raise RecoveryError(
                    "dead service socket changed before cleanup"
                ) from None
            spec.path.unlink()
            _fsync_parent(spec.path)
        else:
            raise RecoveryError("stopped service socket still has a listener")


def _require_socket_peer(spec: ServiceSocket, pid: int) -> None:
    _socket_details(spec)
    with socket.socket(
        socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC
    ) as peer:
        peer.settimeout(1)
        peer.connect(str(spec.path))
        observed_pid, uid, _ = struct.unpack(
            "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid != 0 or observed_pid != pid:
            raise RecoveryError("service socket peer differs from systemd MainPID")


def _require_broker_reply(pid: int) -> None:
    # Match the already reviewed updater's unprivileged PRPC list handshake.
    program = """
import socket
import struct
import sys
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
    peer.settimeout(2)
    peer.connect('/run/omarchy-privilege-broker/broker.sock')
    pid, uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    request = bytes.fromhex('505250430107')
    if uid != 0 or peer.send(request) != len(request) or peer.recv(64) != bytes.fromhex('5052505301070000000400000000'):
        raise SystemExit(2)
    print(pid)
"""
    result = subprocess.run(
        (
            "/usr/bin/setpriv",
            "--reuid=1000",
            "--regid=1000",
            "--init-groups",
            "/usr/bin/python3",
            "-I",
            "-c",
            program,
        ),
        check=True,
        capture_output=True,
        text=True,
        env={},
        timeout=3,
    )
    if result.stdout.strip() != str(pid):
        raise RecoveryError("broker readiness reply came from a different process")


@dataclass(frozen=True, slots=True)
class Plan:
    """The independently reviewed new profile and fixed root staging inputs."""

    source_sha256: str
    review_sha256: str
    profile_id: str
    image_sha256: str
    enrollment_sha256: str
    review_evidence_sha256: str
    manifest_sha256: str


# Replace only after the new inventory and reviewed profile have fixed all seven values.
_PLAN: Final[Plan | None] = Plan(
    source_sha256="ecc19da2e3ccfae20fa00fdb20147aabcfd09c9fdf7d48fc9160e5f2a938c8e1",
    review_sha256="2ffe7310a0ea21778ff43e1d01aa3ceec1ac850bce6b3d393723a9274557283f",
    profile_id=(
        "79c2cab2b0274f1ea9d1358d80f693080342e44749c6f843b269ab647d456cd7"
        "bfe2dab60986a46b0bdc5d3db1c4bd71cfbfd9a0af6948293cfb97c7b8378246"
    ),
    image_sha256="79c2cab2b0274f1ea9d1358d80f693080342e44749c6f843b269ab647d456cd7",
    enrollment_sha256="42b86c3507a7f8777c77a63bf30354dd38031f97ec2101a3ef7787982dd07df8",
    review_evidence_sha256="2ffe7310a0ea21778ff43e1d01aa3ceec1ac850bce6b3d393723a9274557283f",
    manifest_sha256="1b15668911edb6b327599a567760019eb591416c75ea82f62447e691e9ee0f37",
)


@dataclass(frozen=True, slots=True)
class Paths:
    etc: Path = Path("/etc/omarchy-privilege")
    state: Path = Path("/var/lib/omarchy-privilege")
    staging: Path = Path("/var/lib/omarchy-privilege-staging")

    @property
    def mode(self) -> Path:
        return self.state / "mode"

    @property
    def epoch(self) -> Path:
        return self.state / "profile-epoch"

    @property
    def policy(self) -> Path:
        return self.etc / "root-policy-v1.json"

    @property
    def public(self) -> Path:
        return self.etc / "public-enrollment-v2.json"

    @property
    def image(self) -> Path:
        return self.state / "policy/profile.squashfs"

    @property
    def enrollment(self) -> Path:
        return self.state / "policy/policy.enrollment"

    @property
    def review(self) -> Path:
        return self.state / "policy/policy.review"

    @property
    def manifest(self) -> Path:
        return self.state / "policy/profile-manifest.json"

    @property
    def scopes(self) -> Path:
        return self.state / "scopes"

    @property
    def cgroup(self) -> Path:
        return Path("/sys/fs/cgroup/omarchy-privilege")

    def staged_profile(self, plan: Plan) -> Path:
        return (
            self.staging
            / "profiles/main"
            / f"{plan.source_sha256}-{plan.review_sha256}"
        )

    @property
    def backup(self) -> Path:
        return self.staging / "recovery-backups/main-epoch2-4f82584ee5f95c78"


def _sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _hex(value: str, length: int) -> bool:
    return len(value) == length and all(
        character in "0123456789abcdef" for character in value
    )


class Backend:
    """System boundary; tests replace this small fixed operation set."""

    def clean_stopped_sockets(self) -> None:
        for spec in _service_sockets():
            remove_dead_service_socket(spec)

    def wait_ready(self) -> None:
        deadline = time.monotonic() + 10
        last_error: BaseException | None = None
        while time.monotonic() < deadline:
            try:
                pids = {
                    unit: _service_pid(unit, active=True) for unit in (_BROKER, _SEAT)
                }
                for spec in _service_sockets():
                    _require_socket_peer(spec, pids[spec.unit])
                _require_broker_reply(pids[_BROKER])
                if any(
                    _service_pid(unit, active=True) != pid for unit, pid in pids.items()
                ):
                    raise RecoveryError(
                        "service process changed during readiness verification"
                    )
                return
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                last_error = error
                time.sleep(0.1)
        raise RecoveryError(
            f"service readiness did not verify: {last_error}"
        ) from last_error

    def require_apply_context(self) -> None:
        if os.getuid() != 0 or os.geteuid() != 0:
            raise RecoveryError("--apply requires real and effective root")
        for name in ("mnt", "cgroup"):
            try:
                current = (Path("/proc/self/ns") / name).stat().st_ino
                initial = (Path("/proc/1/ns") / name).stat().st_ino
            except OSError as error:
                raise RecoveryError("PID 1 namespaces are unavailable") from error
            if current != initial:
                raise RecoveryError("--apply must run in PID 1 namespaces")
        if os.uname().nodename != "omarchy-main":
            raise RecoveryError("--apply is only valid on omarchy-main")

    def read(self, path: Path) -> bytes:
        _secure_regular(path)
        try:
            return path.read_bytes()
        except OSError as error:
            raise RecoveryError(f"cannot read {path}") from error

    def replace(self, destination: Path, contents: bytes) -> None:
        _secure_regular(destination)
        try:
            mode = stat.S_IMODE(destination.stat(follow_symlinks=False).st_mode)
        except OSError as error:
            raise RecoveryError(f"cannot inspect {destination}") from error
        temporary = destination.with_name(f".{destination.name}.{os.getpid()}")
        try:
            descriptor = os.open(
                temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC, mode
            )
            try:
                os.fchmod(descriptor, mode)
                offset = 0
                while offset < len(contents):
                    offset += os.write(descriptor, contents[offset:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            temporary.replace(destination)
            _fsync_parent(destination)
        except OSError as error:
            temporary.unlink(missing_ok=True)
            raise RecoveryError(f"cannot replace {destination}") from error

    def link_replace(self, destination: Path, source: Path) -> None:
        """Atomically retain the staged image inode and its fs-verity descriptor."""
        _secure_regular(destination)
        _secure_regular(source)
        temporary = destination.with_name(f".{destination.name}.{os.getpid()}")
        try:
            os.link(source, temporary, follow_symlinks=False)
            temporary.replace(destination)
            _fsync_parent(destination)
        except OSError as error:
            temporary.unlink(missing_ok=True)
            raise RecoveryError("cannot retain the staged fs-verity image") from error

    def backup(self, destination: Path, sources: tuple[Path, ...]) -> None:
        if destination.exists() or destination.is_symlink():
            raise RecoveryError("recovery backup already exists")
        _secure_directory(destination.parent.parent, create=True)
        _secure_directory(destination.parent, create=True)
        try:
            temporary = Path(
                tempfile.mkdtemp(prefix=".main-epoch2.", dir=destination.parent)
            )
            temporary.chmod(0o700)
            records: dict[str, str] = {}
            for source in sources:
                _secure_regular(source)
                target = temporary / source.name
                if source.name == "profile.squashfs":
                    os.link(source, target, follow_symlinks=False)
                else:
                    descriptor = os.open(
                        target,
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC,
                        0o600,
                    )
                    try:
                        contents = self.read(source)
                        offset = 0
                        while offset < len(contents):
                            offset += os.write(descriptor, contents[offset:])
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                records[source.name] = self.digest(target)
            with (temporary / "sha256.json").open("xb") as record:
                record.write(json.dumps(records, sort_keys=True).encode())
                record.flush()
                os.fsync(record.fileno())
            descriptor = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            temporary.replace(destination)
            descriptor = os.open(
                destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            )
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError as error:
            raise RecoveryError("cannot publish durable recovery backup") from error

    def digest(self, path: Path) -> str:
        return _sha256(self.read(path))

    def run(self, argv: Sequence[str]) -> str:
        command = tuple(argv)
        allowed = {
            (_CONTROL,),
            (_SYSTEMCTL, "stop", _SEAT),
            (_SYSTEMCTL, "stop", _BROKER),
            (_SYSTEMCTL, "start", _BROKER),
            (_SYSTEMCTL, "start", _SEAT),
            (_PREPARER, "status"),
            _MAINTENANCE,
        }
        if (
            command not in allowed
            and not (len(command) == 5 and command[:2] == (_PREPARER, "inspect"))
            and not (len(command) == 5 and command[:2] == (_PREPARER, "activate"))
        ):
            raise RecoveryError("recovery command is not approved")
        try:
            result = subprocess.run(
                command, check=True, capture_output=True, text=True, env={}, timeout=240
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise RecoveryError(f"recovery command failed: {command[0]}") from error
        return result.stdout

    def active(self, unit: str) -> bool:
        try:
            return (
                subprocess.run(
                    (_SYSTEMCTL, "is-active", "--quiet", unit),
                    check=False,
                    env={},
                    timeout=10,
                ).returncode
                == 0
            )
        except OSError as error:
            raise RecoveryError("cannot inspect service state") from error

    def loaded_digest(self, unit: str) -> str:
        try:
            result = subprocess.run(
                (_SYSTEMCTL, "show", "--value", "--property=MainPID", unit),
                check=True,
                capture_output=True,
                text=True,
                env={},
                timeout=10,
            )
            pid = int(result.stdout.strip())
            if pid <= 0:
                raise ValueError
            return digest_loaded_executable(
                Path("/proc") / str(pid) / "exe", required_uid=0
            )
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise RecoveryError(
                "cannot verify the loaded service executable"
            ) from error

    def scopes_empty(self, path: Path) -> bool:
        try:
            return not any(path.iterdir())
        except OSError as error:
            raise RecoveryError("scope state is unavailable") from error

    def cgroup_settled(self, path: Path) -> bool:
        try:
            entries = list(path.iterdir())
            events = (path / "cgroup.events").read_text(encoding="ascii")
        except OSError as error:
            raise RecoveryError("scope cgroup state is unavailable") from error
        return (
            all(not entry.is_dir() for entry in entries) and "populated 0\n" in events
        )


def _secure_regular(path: Path) -> None:
    try:
        details = path.lstat()
    except OSError as error:
        raise RecoveryError(f"required file is unavailable: {path}") from error
    if (
        not _secure_ancestors(path)
        or path.is_symlink()
        or not stat.S_ISREG(details.st_mode)
        or details.st_uid != 0
        or details.st_mode & 0o022
    ):
        raise RecoveryError(f"required file is unsafe: {path}")


def _fsync_parent(path: Path) -> None:
    try:
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RecoveryError(f"cannot synchronize {path.parent}") from error


def digest_loaded_executable(path: Path, *, required_uid: int) -> str:
    """Hash a kernel proc-exe link after verifying the opened executable inode."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError as error:
        raise RecoveryError("loaded executable is unavailable") from error
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_uid != required_uid:
            raise RecoveryError("loaded executable is unsafe")
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65_536):
            digest.update(chunk)
        return digest.hexdigest()
    except OSError as error:
        raise RecoveryError("loaded executable is unreadable") from error
    finally:
        os.close(descriptor)


def _secure_ancestors(path: Path) -> bool:
    current = path.parent
    while current != current.parent:
        try:
            details = current.lstat()
        except OSError:
            return False
        if (
            current.is_symlink()
            or not stat.S_ISDIR(details.st_mode)
            or details.st_uid != 0
            or details.st_mode & 0o022
        ):
            return False
        current = current.parent
    return True


def _secure_directory(path: Path, *, create: bool) -> None:
    if create and not path.exists():
        _secure_directory(path.parent, create=True)
        with contextlib.suppress(FileExistsError):
            path.mkdir(mode=0o700)
    try:
        details = path.lstat()
    except OSError as error:
        raise RecoveryError(f"required directory is unavailable: {path}") from error
    if (
        path.is_symlink()
        or not stat.S_ISDIR(details.st_mode)
        or details.st_uid != 0
        or details.st_mode & 0o022
    ):
        raise RecoveryError(f"required directory is unsafe: {path}")


def _plan_or_refuse(plan: Plan | None) -> Plan:
    if plan is None or not all(
        _hex(value, length)
        for value, length in (
            (plan.source_sha256, 64),
            (plan.review_sha256, 64),
            (plan.profile_id, 128),
            (plan.image_sha256, 64),
            (plan.enrollment_sha256, 64),
            (plan.review_evidence_sha256, 64),
            (plan.manifest_sha256, 64),
        )
    ):
        raise RecoveryError("new reviewed profile pins are not finalized")
    return plan


def _policy(contents: bytes, *, profile: str, generation: int) -> dict[str, object]:
    try:
        value = json.loads(contents)
    except json.JSONDecodeError as error:
        raise RecoveryError("root policy is not JSON") from error
    if (
        not _object(value)
        or value.get("version") != 1
        or value.get("profile") != profile
        or value.get("policy_generation") != generation
    ):
        raise RecoveryError("root policy does not match the expected state")
    return value


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _settled_broker(output: str) -> None:
    try:
        status = json.loads(output)
    except json.JSONDecodeError as error:
        raise RecoveryError("broker maintenance status is invalid") from error
    if status != {
        "admission_closed": True,
        "scopes_closed": True,
        "active_committed_jobs": 0,
    }:
        raise RecoveryError("broker has not settled safely")


def _inspect_line(plan: Plan) -> str:
    return (
        f"profile=verified profile_id={plan.profile_id} "
        f"source_tree_sha256={plan.source_sha256} image_sha256={plan.image_sha256} "
        f"verity_sha256={plan.profile_id[64:]}\n"
    )


def _active_line(plan: Plan) -> str:
    return f"profile=active profile_id={plan.profile_id}\n"


@dataclass(slots=True)
class Recovery:
    backend: Backend
    plan: Plan | None = _PLAN
    paths: Paths = Paths()

    def check(self) -> Plan:
        plan = _plan_or_refuse(self.plan)
        for artifact, expected in _ARTIFACTS.items():
            if self.backend.digest(artifact) != expected:
                raise RecoveryError(f"installed artifact differs: {artifact}")
        if (
            self.backend.read(self.paths.mode) != b"disabled\n"
            or self.backend.read(self.paths.epoch) != b"2\n"
        ):
            raise RecoveryError("main is not in the expected disabled epoch-2 state")
        if self.backend.digest(self.paths.policy) != _OLD_POLICY_SHA256:
            raise RecoveryError(
                "root policy differs from the pinned pre-recovery policy"
            )
        _policy(
            self.backend.read(self.paths.policy), profile=_OLD_PROFILE, generation=1
        )
        if not self.backend.scopes_empty(self.paths.scopes):
            raise RecoveryError("scope state is not empty")
        if not self.backend.cgroup_settled(self.paths.cgroup):
            raise RecoveryError("scope cgroup is not settled")
        staged = self.paths.staged_profile(plan)
        for name, expected in (
            ("policy.squashfs", plan.image_sha256),
            ("policy.enrollment", plan.enrollment_sha256),
            ("policy.review", plan.review_evidence_sha256),
            ("manifest.json", plan.manifest_sha256),
        ):
            if self.backend.digest(staged / name) != expected:
                raise RecoveryError(f"staged profile differs: {name}")
        return plan

    def apply(self) -> None:
        self.backend.require_apply_context()
        plan = self.check()
        staged = self.paths.staged_profile(plan)
        _settled_broker(self.backend.run((_CONTROL,)))
        if not self.backend.scopes_empty(
            self.paths.scopes
        ) or not self.backend.cgroup_settled(self.paths.cgroup):
            raise RecoveryError("scope state changed before recovery")
        inspected = self.backend.run(
            (
                _PREPARER,
                "inspect",
                str(staged / "policy.squashfs"),
                str(staged / "policy.enrollment"),
                str(staged / "policy.review"),
            )
        )
        if inspected != _inspect_line(plan):
            raise RecoveryError("staged native profile inspection did not verify")
        self.backend.run((_SYSTEMCTL, "stop", _SEAT))
        self.backend.run((_SYSTEMCTL, "stop", _BROKER))
        if (
            self.backend.active(_SEAT)
            or self.backend.active(_BROKER)
            or not self.backend.scopes_empty(self.paths.scopes)
            or not self.backend.cgroup_settled(self.paths.cgroup)
        ):
            raise RecoveryError("services or scopes did not settle after stop")
        self.backend.clean_stopped_sockets()
        old = {
            path: self.backend.read(path)
            for path in (
                self.paths.image,
                self.paths.enrollment,
                self.paths.review,
                self.paths.manifest,
                self.paths.policy,
            )
        }
        self.backend.backup(self.paths.backup, tuple(old))
        activation_attempted = False
        activated = False
        try:
            self.backend.link_replace(self.paths.image, staged / "policy.squashfs")
            for destination, source in (
                (self.paths.enrollment, staged / "policy.enrollment"),
                (self.paths.review, staged / "policy.review"),
                (self.paths.manifest, staged / "manifest.json"),
            ):
                self.backend.replace(destination, self.backend.read(source))
            policy = _policy(old[self.paths.policy], profile=_OLD_PROFILE, generation=1)
            policy["profile"] = plan.profile_id
            policy["policy_generation"] = 2
            self.backend.replace(
                self.paths.policy,
                json.dumps(policy, sort_keys=True, separators=(",", ":")).encode(),
            )
            self.backend.replace(self.paths.mode, b"maintenance\n")
            activation_attempted = True
            output = self.backend.run(
                (
                    _PREPARER,
                    "activate",
                    str(self.paths.image),
                    str(self.paths.enrollment),
                    str(self.paths.review),
                )
            )
            activated = output == _active_line(plan)
            if not activated or self.backend.run((_PREPARER, "status")) != output:
                raise RecoveryError("native profile activation did not verify")
            self.backend.run((_SYSTEMCTL, "start", _BROKER))
            self.backend.run((_SYSTEMCTL, "start", _SEAT))
            self.backend.wait_ready()
            if not self.backend.active(_BROKER) or not self.backend.active(_SEAT):
                raise RecoveryError("recovered services are not active")
            if (
                self.backend.loaded_digest(_BROKER)
                != _ARTIFACTS[Path("/usr/libexec/omarchy-privilege/privilege-broker")]
                or self.backend.loaded_digest(_SEAT)
                != _ARTIFACTS[
                    Path("/usr/libexec/omarchy-privilege/privilege-seat-popup-service")
                ]
            ):
                raise RecoveryError("recovered service loaded an unexpected executable")
        except BaseException as error:
            for command in ((_SYSTEMCTL, "stop", _SEAT), (_SYSTEMCTL, "stop", _BROKER)):
                try:
                    self.backend.run(command)
                except BaseException as cleanup:
                    error.add_note(f"recovery cleanup failed: {cleanup}")
            try:
                if activation_attempted:
                    self.backend.run(_MAINTENANCE)
                else:
                    self.backend.replace(self.paths.mode, b"disabled\n")
            except BaseException as cleanup:
                error.add_note(f"recovery fail-closed transition failed: {cleanup}")
            raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parsed = parser.parse_args(argv)
    try:
        recovery = Recovery(Backend())
        if parsed.apply:
            recovery.apply()
            print("main approval profile recovered")
        else:
            recovery.check()
            print("main approval recovery preconditions hold")
    except RecoveryError as error:
        print(f"recover-main-approval: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
