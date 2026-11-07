#!/usr/bin/env python3
"""Stage authenticated lab upgrades and collect bounded native observations."""

from __future__ import annotations

import ast
import errno
import fcntl
import hashlib
import importlib
import json
import os
import re
import select
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import FrameType, ModuleType
    from typing import TypeGuard

INVENTORY_SHA256 = "afc3cbce34e02123c1cbcfb52b523aca753d587088e71c2188be3d788d973fc4"
HASH = re.compile(r"[0-9a-f]{64}")
STAGING = Path("/var/lib/omarchy-privilege-staging")
UNSUPPORTED = (
    "unbound full-upgrade fixture entry refused: use the pinned host runner with external compatibility approval "
    "bound to an actual baseline report at /var/lib/omarchy-privilege/upgrades/compatibility/"
    "<inventory-sha>.profile with fixtures/<sha>.manifest and reports/<sha>.json; "
    "also requires authenticated guest target/target-manifest.json "
    "and UpgradePlan for the fixed native guard interface; no approval or ACK is synthesized"
)


@dataclass(frozen=True)
class Artifact:
    role: str
    destination: Path
    present: bool
    mode: int
    sha256: str


def digest(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def read_regular(path: Path, limit: int = 64 * 1024 * 1024) -> bytes:
    """Read bounded single-link bytes without following a final symlink."""
    descriptor = os.open(
        path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
            raise ValueError(f"unsafe regular file: {path}")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            contents = stream.read(limit + 1)
        if len(contents) > limit:
            raise ValueError(f"oversized file: {path}")
        return contents
    finally:
        os.close(descriptor)


def is_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def invalid_constant(value: str) -> object:
    raise ValueError(f"invalid JSON constant: {value}")


def document(contents: bytes) -> dict[str, object]:
    value: object = json.loads(
        contents, object_pairs_hook=unique_object, parse_constant=invalid_constant
    )
    if not is_object(value):
        raise ValueError("expected JSON object")
    return value


def canonical(value: dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
    )


def inventory(
    contents: bytes, expected: str = INVENTORY_SHA256
) -> tuple[Artifact, ...]:
    if HASH.fullmatch(expected) is None or digest(contents) != expected:
        raise ValueError("legacy inventory digest mismatch")
    lines = contents.decode("ascii").splitlines()
    if (
        not lines
        or lines[0] != "version=1"
        or contents != ("\n".join(lines) + "\n").encode("ascii")
    ):
        raise ValueError("noncanonical legacy inventory")
    artifacts: list[Artifact] = []
    roles: set[str] = set()
    destinations: set[Path] = set()
    for line in lines[1:]:
        match = re.fullmatch(
            r"artifact=([a-z][a-z0-9_]*)\|(/[^|\s]+)\|(present|absent)\|0\|0\|([0-7]{4})\|([0-9a-f]{64}|-)",
            line,
        )
        if match is None:
            raise ValueError("invalid legacy inventory record")
        role, target, presence, mode_text, sha = match.groups()
        destination = Path(target)
        mode = int(mode_text, 8)
        present = presence == "present"
        if (
            role in roles
            or destination in destinations
            or ".." in destination.parts
            or not target.startswith(
                ("/usr/lib/", "/usr/libexec/", "/usr/share/", "/usr/bin/")
            )
            or (present and (sha == "-" or mode not in {0o644, 0o755}))
            or (not present and (sha != "-" or mode != 0))
        ):
            raise ValueError("unsafe or duplicate inventory role")
        roles.add(role)
        destinations.add(destination)
        artifacts.append(Artifact(role, destination, present, mode, sha))
    if not artifacts or [item.role for item in artifacts] != sorted(roles):
        raise ValueError("empty or unordered inventory")
    return tuple(artifacts)


def validate_fixture(
    root: Path, expected: str = INVENTORY_SHA256
) -> tuple[Artifact, ...]:
    records = inventory(read_regular(root / "inventory", 16384), expected)
    capture = document(read_regular(root / "capture.json", 16384))
    if capture != {
        "complete": True,
        "inventory_sha256": expected,
        "unreadable_roles": [],
    }:
        raise ValueError("incomplete legacy capture")
    for item in records:
        path = root / item.role
        if item.present:
            if digest(read_regular(path)) != item.sha256:
                raise ValueError(f"captured bytes changed: {item.role}")
        elif path.exists() or path.is_symlink():
            raise ValueError(f"recorded absence has bytes: {item.role}")
    return records


def candidate_artifacts(root: Path, expected: str) -> dict[str, object]:
    contents = read_regular(root / "manifest.json", 1_000_000)
    if HASH.fullmatch(expected) is None or digest(contents) != expected:
        raise ValueError("candidate manifest digest mismatch")
    manifest = document(contents)
    if (
        manifest.get("version") != 1
        or manifest.get("proof_provider") is not False
        or manifest.get("state") != "inactive-unavailable"
    ):
        raise ValueError("candidate is not an inactive production payload")
    artifacts = manifest.get("artifacts")
    if not is_object(artifacts):
        raise ValueError("candidate artifacts missing")
    paths: set[str] = set()
    for role, value in artifacts.items():
        if not is_object(value):
            raise ValueError(f"invalid candidate artifact: {role}")
        relative, sha, mode = value.get("path"), value.get("sha256"), value.get("mode")
        if (
            not isinstance(relative, str)
            or not relative
            or Path(relative).is_absolute()
            or ".." in Path(relative).parts
        ):
            raise ValueError("unsafe candidate artifact path")
        if (
            relative in paths
            or not isinstance(sha, str)
            or HASH.fullmatch(sha) is None
            or type(mode) is not int
            or mode not in {0o644, 0o755}
        ):
            raise ValueError("invalid candidate artifact metadata")
        paths.add(relative)
        path = root / relative
        if any(parent.is_symlink() for parent in path.parents if parent != root.parent):
            raise ValueError("candidate symlink parent")
        if (
            digest(read_regular(path)) != sha
            or stat.S_IMODE(path.stat().st_mode) & 0o022
        ):
            raise ValueError(f"candidate artifact changed: {role}")
    # Copy only the manifest-declared tree; reject undeclared private or substituted inputs.
    files = {
        str(path.relative_to(root)) for path in root.rglob("*") if not path.is_dir()
    }
    if ".nobackup" in files:
        if read_regular(root / ".nobackup", 0) != b"":
            raise ValueError("invalid candidate backup marker")
        files.remove(".nobackup")
    if files != paths | {"manifest.json"} or any(
        path.is_symlink() for path in root.rglob("*")
    ):
        raise ValueError("candidate contains undeclared files or symlinks")
    return manifest


def legacy_candidate(current: Path, expected: str, fixture: Path, output: Path) -> str:
    records = validate_fixture(fixture)
    manifest = candidate_artifacts(current, expected)
    artifacts = manifest["artifacts"]
    if not is_object(artifacts):
        raise ValueError("candidate artifacts missing")
    if output.exists() or output.is_symlink():
        raise ValueError("legacy candidate destination exists")
    output.mkdir(mode=0o700)
    (output / ".nobackup").touch()
    for role, value in artifacts.items():
        if not is_object(value) or not isinstance(value.get("path"), str):
            raise ValueError("invalid candidate artifact")
        relative = value["path"]
        if not isinstance(relative, str):
            raise ValueError("invalid candidate path")
        target = output / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(current / relative, target)
        mode = value.get("mode")
        if type(mode) is not int:
            raise ValueError("invalid candidate mode")
        target.chmod(mode)
        recorded = next((item for item in records if item.role == role), None)
        if recorded is not None and recorded.present:
            if value.get("payload") != str(recorded.destination):
                raise ValueError("legacy destination differs from candidate")
            target.write_bytes(read_regular(fixture / role))
            target.chmod(recorded.mode)
            value["sha256"], value["mode"] = recorded.sha256, recorded.mode
    for item in records:
        if item.present and item.role not in artifacts:
            raise ValueError(f"candidate missing captured role: {item.role}")
    contents = canonical(manifest)
    (output / "manifest.json").write_bytes(contents)
    candidate_artifacts(output, digest(contents))
    return digest(contents)


def require_guest() -> None:
    if (
        os.getuid() != 0
        or os.geteuid() != 0
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or Path("/sys/class/dmi/id/product_name").read_text().strip() != "PrivilegeLab"
        or Path("/sys/class/dmi/id/product_serial").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or not Path("/var/lib/omarchy-privilege-lab-prepared").is_file()
        or {path.name for path in Path("/sys/class/net").iterdir()} != {"lo"}
        or any(Path("/sys/bus/usb/devices").glob("usb*"))
    ):
        raise ValueError("refusing outside isolated prepared guest")


def legacy_plan(
    candidate: str, original: str, *, guest_guard: Callable[[], None] | None = None
) -> str:
    (require_guest if guest_guard is None else guest_guard)()
    if HASH.fullmatch(candidate) is None or HASH.fullmatch(original) is None:
        raise ValueError("invalid enrollment pins")
    directory = STAGING / "enrollment/main" / original
    plan_bytes = read_regular(directory / "plan.json", 1_000_000)
    if digest(plan_bytes) != original:
        raise ValueError("enrollment plan pin differs")
    plan = document(plan_bytes)
    if plan.get("candidate_sha256") != candidate:
        raise ValueError("enrollment candidate differs")
    public_bytes = read_regular(directory / "public-enrollment-v2.json", 1_000_000)
    if digest(public_bytes) != plan.get("public_enrollment_sha256"):
        raise ValueError("public enrollment pin differs")
    public = document(public_bytes)
    if public.get("version") != 3 or public.get("policy_generation") != 1:
        raise ValueError("unexpected fixture public schema")
    public["version"] = 2
    del public["policy_generation"]
    public_bytes = canonical(public)
    plan["public_enrollment_sha256"] = digest(public_bytes)
    del plan["seat_inbox_configuration_sha256"]
    converted = canonical(plan)
    new_sha = digest(converted)
    output = directory.parent / new_sha
    output.mkdir(mode=0o700, exist_ok=False)
    (output / ".nobackup").touch()
    for name in (
        "administrator-enrollment-v1",
        "root-policy-v1.json",
        "owner-0406",
        "owner-0407",
    ):
        target = output / name
        target.write_bytes(read_regular(directory / name))
        target.chmod(0o600)
    for name, contents in (
        ("plan.json", converted),
        ("public-enrollment-v2.json", public_bytes),
    ):
        (output / name).write_bytes(contents)
        (output / name).chmod(0o600)
    return new_sha


def verify_installed(fixture: Path) -> None:
    require_guest()
    for item in validate_fixture(fixture):
        if not item.present:
            if item.destination.exists() or item.destination.is_symlink():
                raise ValueError(f"legacy recorded absence installed: {item.role}")
            continue
        details = item.destination.lstat()
        if (
            details.st_uid != 0
            or details.st_gid != 0
            or stat.S_IMODE(details.st_mode) != item.mode
            or digest(read_regular(item.destination)) != item.sha256
        ):
            raise ValueError(f"installed legacy role mismatch: {item.role}")


def command(*arguments: str) -> str:
    return subprocess.run(
        arguments,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": "/usr/bin:/bin"},
    ).stdout.strip()


PRESERVED_PATHS = (
    "/etc/omarchy-privilege/public-enrollment-v2.json",
    "/etc/omarchy-privilege/root-policy-v1.json",
    "/etc/omarchy-privilege/administrator-enrollment-v1",
    "/etc/omarchy-privilege/handles/0406",
    "/etc/omarchy-privilege/handles/0407",
    "/var/lib/omarchy-privilege/identity/target-broker-ed25519",
    "/var/lib/omarchy-privilege/identity/seat-broker-ed25519",
    "/var/lib/omarchy-privilege/profile-epoch",
    "/var/lib/omarchy-privilege/policy/profile-manifest.json",
)
LIMITATIONS = (
    "fresh empty outcomes only",
    "no legacy authentication settlement proof",
    "no upgrade, resume, rollback or peer-generation proof",
    "staging helpers are current measured inputs, not captured legacy runtime",
)
UINT64_MAX = (1 << 64) - 1
EPOCH_MAX = (1 << 63) - 2
OFD_RECORD = re.compile(
    r"lock:[ \t]+([1-9][0-9]*):[ \t]+OFDLCK ADVISORY[ \t]+WRITE -1 "
    r"([0-9a-f]+):([0-9a-f]+):([1-9][0-9]*) 0 EOF"
)
PMNT_ZERO: dict[str, object] = {
    "active_committed_jobs": 0,
    "admission_closed": True,
    "scopes_closed": True,
}


def preserved_state() -> dict[str, str]:
    return {path: digest(read_regular(Path(path))) for path in PRESERVED_PATHS}


def is_array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def strict_equal(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if is_object(expected):
        return (
            is_object(actual)
            and set(actual) == set(expected)
            and all(strict_equal(actual[key], value) for key, value in expected.items())
        )
    if is_array(expected):
        return (
            is_array(actual)
            and len(actual) == len(expected)
            and all(
                strict_equal(left, right)
                for left, right in zip(actual, expected, strict=True)
            )
        )
    return actual == expected


def bounded_integer(value: object, maximum: int, *, minimum: int = 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("report binding has invalid integer")
    return value


def decimal_identity(value: object, maximum: int) -> int:
    if not isinstance(value, str) or re.fullmatch(r"[1-9][0-9]{0,19}", value) is None:
        raise ValueError("report binding has invalid decimal identity")
    return bounded_integer(int(value), maximum)


def validate_state_map(value: object) -> dict[str, object]:
    if not is_object(value) or set(value) != set(PRESERVED_PATHS):
        raise ValueError("report binding lacks complete preserved state")
    for sha in value.values():
        if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
            raise ValueError("report binding has invalid preserved-state digest")
    return value


def validate_lock(record: object, device: int, inode: int) -> None:
    if not isinstance(record, str) or len(record) > 256:
        raise ValueError("report binding has invalid OFD kernel record")
    match = OFD_RECORD.fullmatch(record)
    if match is None:
        raise ValueError("report binding lacks native whole-file OFD evidence")
    ordinal, major, minor, recorded_inode = match.groups()
    decimal_identity(ordinal, UINT64_MAX)
    decimal_identity(recorded_inode, UINT64_MAX)
    if (int(major, 16), int(minor, 16), int(recorded_inode)) != (
        os.major(device),
        os.minor(device),
        inode,
    ):
        raise ValueError("report binding OFD device/inode differs")


def validate_observation(
    report: dict[str, object],
    source: str,
    seed: str,
    legacy: str,
    current: str,
) -> None:
    if any(HASH.fullmatch(pin) is None for pin in (source, seed, legacy, current)):
        raise ValueError("report binding has invalid expected digest")
    expected: dict[str, object] = {
        "version": 1,
        "case": "legacy-compatibility",
        "accepted": False,
        "source_manifest_sha256": source,
        "seed_manifest_sha256": seed,
        "legacy_candidate_sha256": legacy,
        "current_candidate_sha256": current,
        "legacy_inventory_sha256": INVENTORY_SHA256,
        "authentication_settlement_proven": False,
        "upgrade_proven": False,
        "native_acknowledgement_proven": False,
        "pmnt": PMNT_ZERO,
        "outcomes_entries": ["outcomes.lock"],
        "outcomes_entries_before": ["outcomes.lock"],
        "limitations": list(LIMITATIONS),
    }
    evidence = {
        "broker_pid",
        "broker_start",
        "broker_start_after",
        "outcomes_lock_device",
        "outcomes_lock_inode",
        "outcomes_lock_record",
        "outcomes_lock_after_device",
        "outcomes_lock_after_inode",
        "outcomes_lock_after_record",
        "profile_epoch",
        "profile_epoch_after",
        "preserved_state_sha256",
        "preserved_state_after_sha256",
    }
    if set(report) != set(expected) | evidence:
        raise ValueError("report binding requires exact complete observation schema")
    for key, value in expected.items():
        if not strict_equal(report[key], value):
            raise ValueError(f"report binding differs: {key}")
    bounded_integer(report["broker_pid"], (1 << 31) - 1, minimum=2)
    decimal_identity(report["broker_start"], UINT64_MAX)
    decimal_identity(report["profile_epoch"], EPOCH_MAX)
    for before, after in (
        ("broker_start", "broker_start_after"),
        ("profile_epoch", "profile_epoch_after"),
        ("outcomes_lock_device", "outcomes_lock_after_device"),
        ("outcomes_lock_inode", "outcomes_lock_after_inode"),
        ("outcomes_lock_record", "outcomes_lock_after_record"),
        ("preserved_state_sha256", "preserved_state_after_sha256"),
    ):
        if not strict_equal(report[before], report[after]):
            raise ValueError(f"report binding changed across PMNT: {before}")
    device = bounded_integer(report["outcomes_lock_device"], UINT64_MAX, minimum=0)
    inode = bounded_integer(report["outcomes_lock_inode"], UINT64_MAX)
    validate_lock(report["outcomes_lock_record"], device, inode)
    before_state = validate_state_map(report["preserved_state_sha256"])
    validate_state_map(report["preserved_state_after_sha256"])
    if before_state["/var/lib/omarchy-privilege/profile-epoch"] != digest(
        (str(report["profile_epoch"]) + "\n").encode("ascii")
    ):
        raise ValueError("report binding epoch differs from preserved bytes")


def validate_report(
    path: Path, source: str, seed: str, legacy: str, current: str
) -> None:
    validate_observation(
        document(read_regular(path, 256 * 1024)), source, seed, legacy, current
    )


def observe(fixture: Path, source_sha: str, seed_sha: str) -> dict[str, object]:
    require_guest()
    verify_installed(fixture)
    if HASH.fullmatch(source_sha) is None or HASH.fullmatch(seed_sha) is None:
        raise ValueError("invalid observer provenance")
    pid = int(
        command(
            "/usr/bin/systemctl",
            "show",
            "--property=MainPID",
            "--value",
            "omarchy-privilege-broker.service",
        )
    )
    if pid <= 1:
        raise ValueError("legacy broker is not running")
    proc = Path(f"/proc/{pid}")
    before = (proc / "stat").read_bytes()
    start = before.rsplit(b")", 1)[1].split()[19]
    broker = next(
        item for item in validate_fixture(fixture) if item.role == "native_broker"
    )
    if digest((proc / "exe").read_bytes()) != broker.sha256:
        raise ValueError("running broker differs from captured executable")
    preserved = preserved_state()
    pidfd = os.pidfd_open(pid)
    try:
        lock_path = Path("/var/lib/omarchy-privilege/outcomes/outcomes.lock")
        lock = lock_path.lstat()
        if (
            read_regular(lock_path) != b""
            or lock.st_uid != 0
            or lock.st_gid != 0
            or stat.S_IMODE(lock.st_mode) != 0o600
        ):
            raise ValueError("unsafe original OutcomeStore lock")
        locks: list[str] = []
        lock_fd = ""
        for fd in (proc / "fd").iterdir():
            details = fd.stat()
            if (details.st_dev, details.st_ino) == (lock.st_dev, lock.st_ino):
                for line in (proc / "fdinfo" / fd.name).read_text().splitlines():
                    match = re.fullmatch(
                        r"lock:\s+\d+:\s+OFDLCK ADVISORY\s+WRITE -1 ([0-9a-f]+):([0-9a-f]+):(\d+) 0 EOF",
                        line,
                    )
                    if match is not None and tuple(
                        int(value, base)
                        for value, base in zip(
                            match.groups(), (16, 16, 10), strict=True
                        )
                    ) == (os.major(lock.st_dev), os.minor(lock.st_dev), lock.st_ino):
                        locks.append(line)
                        lock_fd = fd.name
        entries_before = sorted(path.name for path in lock_path.parent.iterdir())
        if entries_before != ["outcomes.lock"]:
            raise ValueError("baseline requires fresh empty original OutcomeStore")
        if len(locks) != 1:
            raise ValueError("broker does not retain exactly one original OFD lock")
        epoch = read_regular(Path("/var/lib/omarchy-privilege/profile-epoch"), 128)
        deadline = time.monotonic() + 15
        while True:
            reply = document(
                command(
                    "/usr/bin/python3",
                    "-B",
                    "-I",
                    "/usr/libexec/omarchy-privilege/broker-control.py",
                ).encode()
            )
            if (
                type(reply.get("active_committed_jobs")) is not int
                or reply.get("active_committed_jobs") != 0
            ):
                raise ValueError("legacy PMNT refuses positive or unknown job count")
            if (
                reply.get("admission_closed") is True
                and reply.get("scopes_closed") is True
            ):
                break
            if time.monotonic() >= deadline:
                raise ValueError("legacy PMNT closure deadline expired")
            time.sleep(0.05)
        if not strict_equal(reply, PMNT_ZERO):
            raise ValueError("legacy PMNT did not prove closed zero-job state")
        after_epoch = read_regular(
            Path("/var/lib/omarchy-privilege/profile-epoch"), 128
        )
        if after_epoch != epoch:
            raise ValueError("PMNT changed epoch")
        poll = select.poll()
        poll.register(pidfd, select.POLLIN)
        after_start = (proc / "stat").read_bytes().rsplit(b")", 1)[1].split()[19]
        if poll.poll(0) or after_start != start:
            raise ValueError("legacy broker identity changed")
        entries = sorted(path.name for path in lock_path.parent.iterdir())
        if entries != ["outcomes.lock"]:
            raise ValueError("baseline requires fresh empty original OutcomeStore")
        after_lock = lock_path.lstat()
        after_record = next(
            (
                line
                for line in (proc / "fdinfo" / lock_fd).read_text().splitlines()
                if line == locks[0]
            ),
            "",
        )
        if (after_lock.st_dev, after_lock.st_ino) != (
            lock.st_dev,
            lock.st_ino,
        ) or after_record != locks[0]:
            raise ValueError("PMNT changed the original OutcomeStore lock")
        verify_installed(fixture)
        preserved_after = preserved_state()
        if preserved_after != preserved:
            raise ValueError("PMNT changed preserved enrollment or identities")
        report: dict[str, object] = {
            "version": 1,
            "case": "legacy-compatibility",
            "accepted": False,
            "legacy_inventory_sha256": INVENTORY_SHA256,
            "source_manifest_sha256": source_sha,
            "seed_manifest_sha256": seed_sha,
            "legacy_candidate_sha256": read_regular(
                fixture.parent / "legacy-candidate-sha256", 128
            )
            .decode("ascii")
            .strip(),
            "current_candidate_sha256": read_regular(
                fixture.parent / "current-candidate-sha256", 128
            )
            .decode("ascii")
            .strip(),
            "preserved_state_sha256": preserved,
            "preserved_state_after_sha256": preserved_after,
            "broker_start_after": after_start.decode("ascii"),
            "profile_epoch_after": after_epoch.decode("ascii").strip(),
            "outcomes_entries_before": entries_before,
            "outcomes_lock_after_device": after_lock.st_dev,
            "outcomes_lock_after_inode": after_lock.st_ino,
            "outcomes_lock_after_record": after_record,
            "broker_pid": pid,
            "broker_start": start.decode("ascii"),
            "outcomes_lock_device": lock.st_dev,
            "outcomes_lock_inode": lock.st_ino,
            "outcomes_lock_record": locks[0],
            "outcomes_entries": entries,
            "pmnt": reply,
            "profile_epoch": epoch.decode("ascii").strip(),
            "authentication_settlement_proven": False,
            "upgrade_proven": False,
            "native_acknowledgement_proven": False,
            "limitations": list(LIMITATIONS),
        }
        legacy_pin = report["legacy_candidate_sha256"]
        current_pin = report["current_candidate_sha256"]
        if not isinstance(legacy_pin, str) or not isinstance(current_pin, str):
            raise ValueError("invalid candidate provenance")
        validate_observation(report, source_sha, seed_sha, legacy_pin, current_pin)
        return report
    finally:
        os.close(pidfd)


def terminate_collector_child(
    process: subprocess.Popen[bytes], kill_after: float
) -> None:
    """Terminate the isolated process group, including a TERM-ignoring child."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    # A graceful exit may already remove the group; otherwise escalate after the deadline.
    with suppress(subprocess.TimeoutExpired):
        process.wait(timeout=kill_after)
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=5)


class CollectorInterrupted(RuntimeError):
    def __init__(self, signum: int) -> None:
        super().__init__(f"serial collector interrupted by signal {signum}")
        self.signum: int = signum


def interrupt_collector(signum: int, _frame: FrameType | None) -> None:
    raise CollectorInterrupted(signum)


def collect_serial(
    output: Path,
    arguments: list[str],
    *,
    limit: int = 16 * 1024 * 1024,
    timeout: float = 900,
    kill_after: float = 10,
    network_fd: int | None = None,
) -> int:
    """Bound cleanup; consume an optional anonymous pair FD only after child spawn."""
    old_handlers = {
        signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)
    }
    try:
        for signum in old_handlers:
            signal.signal(signum, interrupt_collector)
        return collect_serial_child(
            output,
            arguments,
            limit=limit,
            timeout=timeout,
            kill_after=kill_after,
            network_fd=network_fd,
        )
    except CollectorInterrupted as error:
        return 128 + error.signum
    finally:
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)


def collect_serial_child(
    output: Path,
    arguments: list[str],
    *,
    limit: int = 16 * 1024 * 1024,
    timeout: float = 900,
    kill_after: float = 10,
    network_fd: int | None = None,
) -> int:
    """Bound serial bytes and child lifetime without limiting disk-overlay writes."""
    if not arguments or limit <= 0 or timeout <= 0 or kill_after <= 0:
        raise ValueError("invalid serial collection bounds")
    inherited: tuple[int, ...] = ()
    if network_fd is not None:
        if (
            type(network_fd) is not int
            or network_fd < 3
            or arguments.count("-netdev") != 1
        ):
            raise ValueError("invalid pair network descriptor")
        index = arguments.index("-netdev")
        if (
            index + 1 >= len(arguments)
            or arguments[index + 1] != f"socket,id=pair,fd={network_fd}"
        ):
            raise ValueError("pair descriptor does not match the sole backend")
        with socket.socket(fileno=os.dup(network_fd)) as endpoint:
            if (
                endpoint.family != socket.AF_UNIX
                or endpoint.type != socket.SOCK_STREAM
                or endpoint.getsockname()
                or endpoint.getpeername()
            ):
                raise ValueError(
                    "pair descriptor must be an anonymous connected Unix stream"
                )
        inherited = (network_fd,)
    with output.open("xb") as stream:
        process = subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            start_new_session=True,
            pass_fds=inherited,
        )
        try:
            if network_fd is not None:
                os.close(network_fd)
            if process.stdout is None:
                raise ValueError("serial stdout pipe is unavailable")
            deadline = time.monotonic() + timeout
            count = 0
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining_time = deadline - time.monotonic()
                    if remaining_time <= 0:
                        terminate_collector_child(process, kill_after)
                        return 124
                    if not selector.select(min(remaining_time, 0.1)):
                        continue
                    chunk = os.read(
                        process.stdout.fileno(), min(65536, limit - count + 1)
                    )
                    if not chunk:
                        try:
                            status = process.wait(
                                timeout=max(0.001, deadline - time.monotonic())
                            )
                        except subprocess.TimeoutExpired:
                            terminate_collector_child(process, kill_after)
                            return 124
                        return status if status >= 0 else 128 - status
                    available = min(len(chunk), limit - count)
                    stream.write(chunk[:available])
                    # Interactive QMP observers must see small readiness records now.
                    stream.flush()
                    count += available
                    if available != len(chunk):
                        stream.flush()
                        terminate_collector_child(process, kill_after)
                        return 65
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            # The leader may have exited while another group member still owns a pipe.
            terminate_collector_child(process, kill_after)
            if process.stdout is not None:
                process.stdout.close()


def copy_candidate(current: Path, expected: str, output: Path) -> None:
    manifest = candidate_artifacts(current, expected)
    artifacts = manifest["artifacts"]
    if not is_object(artifacts):
        raise ValueError("candidate artifacts missing")
    if output.exists() or output.is_symlink():
        raise ValueError("candidate destination exists")
    output.mkdir(mode=0o700)
    (output / ".nobackup").touch()
    for value in artifacts.values():
        if not is_object(value) or not isinstance(value.get("path"), str):
            raise ValueError("invalid candidate artifact")
        relative = value["path"]
        if not isinstance(relative, str):
            raise ValueError("invalid candidate path")
        target = output / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(read_regular(current / relative))
        target.chmod(0o600)
    (output / "manifest.json").write_bytes(read_regular(current / "manifest.json"))
    (output / "manifest.json").chmod(0o600)
    candidate_artifacts(output, expected)


def approval_bundle(root: Path, expected: str, candidate: str) -> dict[str, bytes]:
    """Read externally approved bytes. This function never creates an approval."""
    if (
        HASH.fullmatch(expected) is None
        or HASH.fullmatch(candidate) is None
        or root.is_symlink()
    ):
        raise ValueError("invalid approval pins")
    name = INVENTORY_SHA256 + ".profile"
    profile = read_regular(root / name, 16384)
    if digest(profile) != expected:
        raise ValueError("approval profile pin differs")
    lines = profile.decode("ascii").splitlines()
    fields = (
        "version",
        "inventory_sha256",
        "fixture_sha256",
        "guest_report_sha256",
        "candidate_sha256",
    )
    if len(lines) != len(fields) or profile != ("\n".join(lines) + "\n").encode(
        "ascii"
    ):
        raise ValueError("invalid approval profile encoding")
    values: dict[str, str] = {}
    for key, line in zip(fields, lines, strict=True):
        if not line.startswith(key + "="):
            raise ValueError("invalid approval profile fields")
        values[key] = line[len(key) + 1 :]
    if (
        values["version"] != "1"
        or values["inventory_sha256"] != INVENTORY_SHA256
        or values["candidate_sha256"] != candidate
        or any(HASH.fullmatch(values[key]) is None for key in fields[1:])
    ):
        raise ValueError("approval profile binding differs")
    fixture_name = "fixtures/" + values["fixture_sha256"] + ".manifest"
    report_name = "reports/" + values["guest_report_sha256"] + ".json"
    if any((root / parent).is_symlink() for parent in ("fixtures", "reports")):
        raise ValueError("unsafe approval companion directory")
    fixture_bytes = read_regular(root / fixture_name, 1_000_000)
    report_bytes = read_regular(root / report_name, 256 * 1024)
    if (
        digest(fixture_bytes) != values["fixture_sha256"]
        or digest(report_bytes) != values["guest_report_sha256"]
    ):
        raise ValueError("approval companion digest differs")
    report = document(report_bytes)
    pins = [
        report.get(key)
        for key in (
            "source_manifest_sha256",
            "seed_manifest_sha256",
            "legacy_candidate_sha256",
            "current_candidate_sha256",
        )
    ]
    if not all(isinstance(pin, str) for pin in pins):
        raise ValueError("approval report has invalid provenance")
    source, seed, legacy, current = pins
    if (
        not isinstance(source, str)
        or not isinstance(seed, str)
        or not isinstance(legacy, str)
        or not isinstance(current, str)
    ):
        raise ValueError("approval report has invalid provenance")
    if current != candidate:
        raise ValueError(
            "approval report candidate differs from the externally pinned candidate"
        )
    validate_observation(report, source, seed, legacy, candidate)
    return {name: profile, fixture_name: fixture_bytes, report_name: report_bytes}


def copy_approval(root: Path, expected: str, candidate: str, output: Path) -> None:
    bundle = approval_bundle(root, expected, candidate)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / ".nobackup").touch()
    for name, contents in bundle.items():
        path = output / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())


def checkpoint_matches(
    checkpoint: str, method: str, phase: str, reconciliation: str
) -> bool:
    if checkpoint == "native-acknowledged":
        return method == "acknowledge" and reconciliation == "acknowledged"
    return (
        checkpoint
        in {
            "modern-settled",
            "backed-up",
            "artifacts-installed",
            "profile-prepared",
            "user-aligned",
        }
        and method == "_publish"
        and phase == checkpoint
    )


FULL_CHECKPOINTS = {
    "none",
    "modern-settled",
    "backed-up",
    "artifacts-installed",
    "profile-prepared",
    "user-aligned",
    "native-acknowledged",
}
LAB_STATE = Path("/var/lib/omarchy-privilege/upgrades/lab")
type TraceFunction = Callable[[FrameType, str, object], TraceFunction | None]


def candidate_module(candidate: str, name: str) -> ModuleType:
    require_guest()
    root = STAGING / candidate
    candidate_artifacts(root, candidate)
    archive = root / "root/upgrade.py"
    sys.path.insert(0, str(archive))
    try:
        module = importlib.import_module("privilege.packaging." + name)
    except ImportError as error:
        raise ValueError(
            f"candidate root/upgrade.py omits production module {name}"
        ) from error
    if module.__file__ is None or not module.__file__.startswith(str(archive) + "/"):
        raise ValueError(
            "production module was not loaded from the pinned candidate zipapp"
        )
    return module


def publish_guest(path: Path, contents: bytes, *, replace: bool = False) -> None:
    require_guest()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new") if replace else path
    with temporary.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())
    if replace:
        temporary.replace(path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def bootstrap_current(candidate: Path, sha: str, bootstrap: Path) -> None:
    require_guest()
    manifest = candidate_artifacts(candidate, sha)
    artifacts = manifest["artifacts"]
    if not is_object(artifacts) or not is_object(
        artifacts.get("root_lifecycle_executor")
    ):
        raise ValueError("candidate root stager is missing")
    installer = artifacts["root_lifecycle_executor"]
    if not is_object(installer) or not isinstance(installer.get("sha256"), str):
        raise ValueError("candidate root stager is invalid")
    installer_sha = installer["sha256"]
    if not isinstance(installer_sha, str):
        raise ValueError("invalid stager digest")
    tree = ast.parse(read_regular(bootstrap, 1_000_000))
    programs = [
        node.value.value
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "ROOT_PROGRAM"
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    ]
    if len(programs) != 1:
        raise ValueError("pinned bootstrap lacks its fixed root stdlib program")
    subprocess.run(
        [
            "/usr/bin/python3",
            "-B",
            "-I",
            "-c",
            programs[0],
            str(candidate),
            sha,
            installer_sha,
        ],
        check=True,
        env={},
        timeout=120,
    )
    candidate_module(sha, "upgrade_plan")


def review_target(seed: Path, source: str) -> str:
    require_guest()
    if HASH.fullmatch(source) is None:
        raise ValueError("invalid preview policy source")
    root = STAGING / "lab-target-review"
    root.mkdir(mode=0o700, exist_ok=False)
    (root / ".nobackup").touch()
    target = root / "policy/main" / source
    target.parent.mkdir(mode=0o700, parents=True)
    shutil.copytree(STAGING / "policy/main" / source, target)
    output = command(
        "/usr/bin/python3",
        "-B",
        "-I",
        str(seed / "install-image-fixture.py"),
        "review",
        "--root",
        str(root),
        "--source-sha256",
        source,
    )
    match = re.fullmatch(r"review_sha256=([0-9a-f]{64})", output)
    if match is None:
        raise ValueError("real policy review helper returned an invalid pin")
    sha = match[1]
    contents = read_regular(root / "policy-reviews/main" / (sha + ".json"))
    if digest(contents) != sha:
        raise ValueError("target review digest differs")
    publish_guest(STAGING / "policy-reviews/main" / (sha + ".json"), contents)
    return sha


def stage_user_release(candidate: str, release: str) -> str:
    require_guest()
    if re.fullmatch(r"[0-9a-f]{7,40}", release) is None:
        raise ValueError("invalid frozen user release ID")
    source = STAGING / candidate
    manifest = candidate_artifacts(source, candidate)
    artifacts = manifest["artifacts"]
    if not is_object(artifacts):
        raise ValueError("candidate user artifacts missing")
    for parent in (
        "/home/ntw/.local",
        "/home/ntw/.local/share",
        "/home/ntw/.local/share/omarchy-auth-prompts",
        "/home/ntw/.local/share/omarchy-auth-prompts/releases",
    ):
        path = Path(parent)
        if path.is_symlink():
            raise ValueError("unsafe user release parent")
        path.mkdir(mode=0o755, exist_ok=True)
        os.chown(path, 1000, 1000, follow_symlinks=False)
        path.chmod(0o755)
    directory = Path("/home/ntw/.local/share/omarchy-auth-prompts/releases") / release
    directory.mkdir(mode=0o755, parents=True, exist_ok=False)
    files: dict[str, object] = {}
    for value in artifacts.values():
        if not is_object(value) or value.get("owner") != "ntw":
            continue
        relative, mode = value.get("path"), value.get("mode")
        if (
            not isinstance(relative, str)
            or not relative.startswith("user/")
            or type(mode) is not int
        ):
            raise ValueError("invalid user release artifact")
        name = relative.removeprefix("user/")
        destination = directory / name
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        contents = read_regular(source / relative)
        destination.write_bytes(contents)
        destination.chmod(mode)
        files[name] = digest(contents)
    if not files:
        raise ValueError("candidate has no real user release artifacts")
    contents = canonical(files)
    (directory / "RELEASE.json").write_bytes(contents)
    (directory / "RELEASE.json").chmod(0o644)
    # No user pointer changes until the real coordinator reaches PROFILE_PREPARED.
    for entry in (directory, *directory.rglob("*")):
        os.chown(entry, 1000, 1000, follow_symlinks=False)
    return digest(contents)


def prepare_full_plan(
    candidate: str,
    source: str,
    review: str,
    image: str,
    release: str,
    release_manifest: str,
    generation: int,
    *,
    modern: bool = False,
) -> str:
    require_guest()
    producer = candidate_module(candidate, "upgrade_plan")
    records = candidate_module(candidate, "upgrade_records")
    expected_inventory = INVENTORY_SHA256
    if modern:
        observed = records.capture_inventory(candidate, "main")
        if not isinstance(observed, bytes):
            raise ValueError("modern inventory capture did not return bytes")
        expected_inventory = verify_current_inventory(
            observed,
            candidate_artifacts(STAGING / candidate, candidate),
            records.RUNTIME_DESTINATIONS,
        )
    prepared = producer.prepare_upgrade_plan(
        candidate,
        "main",
        reviewed_policy=producer.ReviewedPolicyInputs(source, review, image),
        target_release=producer.TargetUserRelease(release, release_manifest),
        target_generation=generation,
    )
    pin: object = prepared.plan_sha256
    if not isinstance(pin, str) or HASH.fullmatch(pin) is None:
        raise ValueError("production plan producer did not return a canonical plan pin")
    records = candidate_module(candidate, "upgrade_records")
    path = STAGING / "upgrades/main" / pin
    encoded = read_regular(path / "plan", 16384)
    plan = records.decode_plan(encoded)
    if (
        digest(encoded) != pin
        or plan.candidate_sha256 != candidate
        or plan.legacy_inventory_sha256 != expected_inventory
        or plan.target_generation != generation
    ):
        raise ValueError(
            "production plan is not bound to the approved guest fixture and generation"
        )
    return pin


def align_guest_user(candidate: str, pin: str) -> None:
    require_guest()
    records = candidate_module(candidate, "upgrade_records")
    directory = STAGING / "upgrades/main" / pin
    plan = records.decode_plan(read_regular(directory / "plan", 16384))
    encoded = read_regular(directory / "target/target-manifest.json", 16384)
    if digest(encoded) != plan.target_manifest_sha256:
        raise ValueError("user alignment target changed")
    target = records.decode_target_manifest(encoded)
    if (
        read_regular(Path("/var/lib/omarchy-privilege/mode"))
        not in {b"maintenance\n", b"disabled\n"}
        or command(
            "/usr/bin/systemctl",
            "show",
            "--property=MainPID",
            "--value",
            "omarchy-privilege-broker.service",
        )
        != "0"
    ):
        raise ValueError("user alignment requires real closed, stopped runtime")
    release: object = target.user_release
    if not isinstance(release, str):
        raise ValueError("invalid pinned user release")
    publish_guest(
        Path("/home/ntw/.local/share/omarchy-auth-prompts/current"),
        (release + "\n").encode("ascii"),
        replace=True,
    )
    pointer = Path("/home/ntw/.local/share/omarchy-auth-prompts/current")
    os.chown(pointer, 1000, 1000, follow_symlinks=False)
    pointer.chmod(0o644)


def run_coordinator(candidate: str, pin: str, operation: str, checkpoint: str) -> None:
    require_guest()
    if (
        HASH.fullmatch(candidate) is None
        or HASH.fullmatch(pin) is None
        or operation not in {"upgrade", "resume", "rollback"}
        or checkpoint not in FULL_CHECKPOINTS
    ):
        raise ValueError("invalid real coordinator invocation")
    coordinator = candidate_module(candidate, "upgrade")

    def trace(frame: FrameType, event: str, value: object) -> TraceFunction | None:
        if (
            event == "exception"
            and frame.f_globals.get("__name__") == coordinator.__name__
            and frame.f_code.co_name in {"_run_guard", "acknowledge"}
        ):
            completed = frame.f_locals.get("completed")
            diagnostic = getattr(completed, "stderr", None)
            if isinstance(diagnostic, bytes):
                for line in diagnostic[:4096].splitlines():
                    if re.fullmatch(
                        rb"(?:OMARCHY_UPGRADE_GUARD (?:close_stage|stage)=[a-z-]+|omarchy-privilege-lifecycle: [ -~]{1,512})",
                        line,
                    ):
                        print(line.decode("ascii"), file=sys.stderr, flush=True)
        if (
            event == "call"
            and frame.f_globals.get("__name__") == coordinator.__name__
            and frame.f_code.co_name == "_run_guard"
        ):
            native_operation = frame.f_locals.get("operation")
            if isinstance(native_operation, str) and native_operation in {
                "inspect",
                "reconcile",
                "close",
                "advance",
                "cold",
                "retire",
            }:
                print(
                    "OMARCHY_UPGRADE native_operation=" + native_operation,
                    file=sys.stderr,
                    flush=True,
                )
        if (
            event == "return"
            and frame.f_globals.get("__name__") == coordinator.__name__
        ):
            method = frame.f_code.co_name
            phase = getattr(getattr(value, "phase", None), "value", "")
            reconciliation = getattr(
                getattr(value, "receipt", None), "reconciliation", ""
            )
            if (
                method == "_publish"
                and phase == "profile-prepared"
                and operation != "rollback"
            ):
                align_guest_user(candidate, pin)
            if (
                isinstance(phase, str)
                and isinstance(reconciliation, str)
                and checkpoint_matches(checkpoint, method, phase, reconciliation)
            ):
                publish_guest(
                    LAB_STATE / ("crash-" + checkpoint + ".json"),
                    canonical(
                        {
                            "checkpoint": checkpoint,
                            "plan_sha256": pin,
                            "phase": phase,
                            "reconciliation": reconciliation,
                        }
                    ),
                )
                os._exit(86)
        return trace

    sys.settrace(trace)
    try:
        coordinator.UpgradeCoordinator().run(operation, candidate, pin, "main")
    finally:
        sys.settrace(None)


def preservation_snapshot() -> dict[str, object]:
    require_guest()
    state = preserved_state()
    immutable = {
        path: sha
        for path, sha in state.items()
        if path
        not in {
            "/etc/omarchy-privilege/public-enrollment-v2.json",
            "/etc/omarchy-privilege/root-policy-v1.json",
            "/var/lib/omarchy-privilege/profile-epoch",
            "/var/lib/omarchy-privilege/policy/profile-manifest.json",
        }
    }
    documents: dict[str, object] = {}
    for path in (
        "/etc/omarchy-privilege/public-enrollment-v2.json",
        "/etc/omarchy-privilege/root-policy-v1.json",
    ):
        value = document(read_regular(Path(path)))
        documents[path] = {
            key: item
            for key, item in value.items()
            if key not in {"version", "policy_generation", "profile", "boot_identity"}
        }
    outcomes = {
        path.name: digest(read_regular(path))
        for path in Path("/var/lib/omarchy-privilege/outcomes").iterdir()
        if path.name != "outcomes.lock"
    }
    return {"identities": immutable, "documents": documents, "outcomes": outcomes}


def full_report(candidate: str, pin: str, case: str, before: Path) -> dict[str, object]:
    require_guest()
    records = candidate_module(candidate, "upgrade_records")
    journals = candidate_module(candidate, "upgrade_journal")
    encoded = read_regular(STAGING / "upgrades/main" / pin / "plan", 16384)
    plan = records.decode_plan(encoded)
    if digest(encoded) != pin:
        raise ValueError("full report plan digest differs")
    journal_path = Path("/var/lib/omarchy-privilege/upgrades") / pin / "journal"
    journal_bytes = read_regular(journal_path, 1_000_000)
    journal = journals.decode_journal(journal_bytes)
    after = preservation_snapshot()
    if not strict_equal(document(read_regular(before)), after):
        raise ValueError(
            "real upgrade changed preserved identities, routes, grants or outcome bytes"
        )
    rollback = case.startswith("rollback")
    if (
        journal.phase.value != ("rolled-back" if rollback else "acknowledged")
        or type(journal.ever_acknowledged) is not bool
        or journal.ever_acknowledged is rollback
    ):
        raise ValueError(
            "real journal has not reached the required native-backed terminal phase"
        )
    receipts: list[object] = []
    store = records.NativeReceiptStore()
    for event in journal.events:
        if isinstance(event, journals.ReceiptEvent):
            receipt = store.read_receipt(plan, pin, event.sha256)
            receipts.append(
                {
                    "sha256": event.sha256,
                    "operation": receipt.operation,
                    "proof_kind": receipt.proof_kind,
                    "reconciliation": receipt.reconciliation,
                    "after_epoch": receipt.after_epoch,
                    "evidence_sha256": receipt.evidence_sha256,
                }
            )
    if not receipts:
        raise ValueError("full report has no verified native receipts")
    epoch = (
        read_regular(Path("/var/lib/omarchy-privilege/profile-epoch"), 128)
        .decode("ascii")
        .strip()
    )
    if decimal_identity(epoch, EPOCH_MAX) != plan.target_generation:
        raise ValueError("observed epoch differs from target generation")
    if rollback and read_regular(Path("/var/lib/omarchy-privilege/mode")) not in {
        b"maintenance\n",
        b"disabled\n",
    }:
        raise ValueError("rollback did not remain closed")
    seed_root = Path("/run/omarchy-privilege-lab-upgrade-seed")
    settlement = (
        ""
        if rollback or case == "modern"
        else read_regular(Path("/run/upgrade-modern-settlement"), 4096).decode("ascii")
    )
    if (
        not rollback
        and case != "modern"
        and settlement != "settlement=complete active_committed_jobs=0\n"
    ):
        raise ValueError("real modern settlement did not complete")
    return {
        "source_manifest_sha256": read_regular(
            seed_root / "source-manifest-sha256", 128
        )
        .decode("ascii")
        .strip(),
        "seed_manifest_sha256": digest(
            read_regular(seed_root / "direct-queued-seed.sha256")
        ),
        "compatibility_profile_sha256": read_regular(
            seed_root / "approval-profile-sha256", 128
        )
        .decode("ascii")
        .strip(),
        "modern_settlement_stdout": settlement,
        "version": 1,
        "case": "full-upgrade",
        "scenario": case,
        "accepted": False,
        "candidate_sha256": candidate,
        "plan_sha256": pin,
        "legacy_inventory_sha256": plan.legacy_inventory_sha256,
        "journal_sha256": digest(journal_bytes),
        "journal_phase": journal.phase.value,
        "ever_acknowledged": journal.ever_acknowledged,
        "profile_epoch": epoch,
        "verified_native_receipts": receipts,
        "preserved_state": after,
        "limitations": [
            "fresh empty outcome store unless a genuine job producer is provided",
            "unit IO tests do not establish guest acceptance",
            "native pending-step crash recovery may refuse closed",
            "single main guest; remote participant and interactive UI are not exercised",
            "rollback restores runtime bytes and stays closed; legacy reactivation is not proven",
        ],
    }


def positive_job_blocker(candidate: str, pin: str) -> dict[str, object]:
    require_guest()
    coordinator = candidate_module(candidate, "upgrade")
    records = candidate_module(candidate, "upgrade_records")
    plan = records.decode_plan(
        read_regular(STAGING / "upgrades/main" / pin / "plan", 16384)
    )
    before = document(
        command(
            "/usr/bin/python3",
            "-B",
            "-I",
            "/usr/libexec/omarchy-privilege/broker-control.py",
        ).encode()
    )
    count = before.get("active_committed_jobs")
    if type(count) is not int or count <= 0:
        raise ValueError(
            "positive-job producer missing: headless guest has no authenticated PAP2/Wayland command submission producer; no committed outcome will be fabricated"
        )
    state = preservation_snapshot()
    epoch = read_regular(Path("/var/lib/omarchy-privilege/profile-epoch"), 128)
    backend = coordinator.ProductionBackend()
    inspected = backend.inspect(plan, pin)
    try:
        backend.close(plan, pin)
    except coordinator.UpgradeError:
        after = document(
            command(
                "/usr/bin/python3",
                "-B",
                "-I",
                "/usr/libexec/omarchy-privilege/broker-control.py",
            ).encode()
        )
        if (
            after.get("active_committed_jobs") != count
            or preservation_snapshot() != state
            or read_regular(Path("/var/lib/omarchy-privilege/profile-epoch"), 128)
            != epoch
        ):
            raise ValueError(
                "positive committed blocker changed jobs, identities, outcomes or epoch"
            ) from None
        current = (
            Path("/var/lib/omarchy-privilege/upgrades") / pin / "native/current/close"
        )
        if current.exists():
            raise ValueError(
                "blocked native close published a success pointer"
            ) from None
        seed_root = Path("/run/omarchy-privilege-lab-upgrade-seed")
        return {
            "version": 1,
            "case": "full-upgrade",
            "scenario": "positive-job",
            "accepted": False,
            "source_manifest_sha256": read_regular(
                seed_root / "source-manifest-sha256", 128
            )
            .decode("ascii")
            .strip(),
            "seed_manifest_sha256": digest(
                read_regular(seed_root / "direct-queued-seed.sha256")
            ),
            "compatibility_profile_sha256": read_regular(
                seed_root / "approval-profile-sha256", 128
            )
            .decode("ascii")
            .strip(),
            "candidate_sha256": candidate,
            "plan_sha256": pin,
            "legacy_inventory_sha256": INVENTORY_SHA256,
            "inspect_receipt_sha256": inspected.sha256,
            "active_committed_jobs_before": count,
            "active_committed_jobs_after": after["active_committed_jobs"],
            "profile_epoch_before": epoch.decode("ascii").strip(),
            "profile_epoch_after": read_regular(
                Path("/var/lib/omarchy-privilege/profile-epoch"), 128
            )
            .decode("ascii")
            .strip(),
            "native_close_refused": True,
            "preserved_state_unchanged": True,
        }
    raise ValueError("native close unexpectedly accepted a positive committed count")


def validate_full_report(
    path: Path,
    source: str,
    seed: str,
    candidate: str,
    scenario: str,
    approval: str,
    *,
    candidate_root: Path | None = None,
) -> None:
    report = document(read_regular(path, 256 * 1024))
    if scenario == "modern":
        if candidate_root is None:
            raise ValueError(
                "modern report requires the pinned candidate inventory context"
            )
        validate_modern_report(
            report, source, seed, candidate, approval, candidate_root
        )
    else:
        validate_full_observation(report, source, seed, candidate, scenario, approval)


def validate_full_observation(
    report: dict[str, object],
    source: str,
    seed: str,
    candidate: str,
    scenario: str,
    approval: str,
    *,
    inventory_sha: str = INVENTORY_SHA256,
) -> None:
    if any(
        HASH.fullmatch(pin) is None
        for pin in (source, seed, candidate, approval, inventory_sha)
    ):
        raise ValueError("invalid expected full report provenance pin")
    if scenario == "positive-job":
        fixed_positive: dict[str, object] = {
            "version": 1,
            "case": "full-upgrade",
            "scenario": scenario,
            "accepted": False,
            "source_manifest_sha256": source,
            "seed_manifest_sha256": seed,
            "candidate_sha256": candidate,
            "compatibility_profile_sha256": approval,
            "legacy_inventory_sha256": INVENTORY_SHA256,
            "native_close_refused": True,
            "preserved_state_unchanged": True,
        }
        if set(report) != set(fixed_positive) | {
            "plan_sha256",
            "inspect_receipt_sha256",
            "active_committed_jobs_before",
            "active_committed_jobs_after",
            "profile_epoch_before",
            "profile_epoch_after",
        } or any(
            not strict_equal(report.get(key), value)
            for key, value in fixed_positive.items()
        ):
            raise ValueError("positive blocker report binding differs")
        bounded_integer(report["active_committed_jobs_before"], 16)
        if not strict_equal(
            report["active_committed_jobs_before"],
            report["active_committed_jobs_after"],
        ) or not strict_equal(
            report["profile_epoch_before"], report["profile_epoch_after"]
        ):
            raise ValueError("positive blocker changed committed work or the epoch")
        decimal_identity(report["profile_epoch_before"], EPOCH_MAX)
        for key in ("plan_sha256", "inspect_receipt_sha256"):
            sha = report[key]
            if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
                raise ValueError("invalid positive blocker evidence pin")
        return
    fixed: dict[str, object] = {
        "version": 1,
        "case": "full-upgrade",
        "accepted": False,
        "source_manifest_sha256": source,
        "seed_manifest_sha256": seed,
        "candidate_sha256": candidate,
        "scenario": scenario,
        "compatibility_profile_sha256": approval,
        "legacy_inventory_sha256": inventory_sha,
        "journal_phase": "rolled-back"
        if scenario.startswith("rollback")
        else "acknowledged",
        "ever_acknowledged": not scenario.startswith("rollback"),
        "modern_settlement_stdout": ""
        if scenario.startswith("rollback") or scenario == "modern"
        else "settlement=complete active_committed_jobs=0\n",
    }
    expected_keys = set(fixed) | {
        "plan_sha256",
        "journal_sha256",
        "profile_epoch",
        "verified_native_receipts",
        "preserved_state",
        "limitations",
    }
    if set(report) != expected_keys or any(
        not strict_equal(report.get(key), value) for key, value in fixed.items()
    ):
        raise ValueError("full report binding differs")
    for key in ("plan_sha256", "journal_sha256"):
        sha = report[key]
        if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
            raise ValueError("invalid full report digest")
    state = report["preserved_state"]
    if not is_object(state) or set(state) != {"identities", "documents", "outcomes"}:
        raise ValueError("full report lacks complete preservation evidence")
    identities, documents, outcomes = (
        state["identities"],
        state["documents"],
        state["outcomes"],
    )
    expected_identities = {
        path
        for path in PRESERVED_PATHS
        if path.endswith(
            (
                "0406",
                "0407",
                "administrator-enrollment-v1",
                "target-broker-ed25519",
                "seat-broker-ed25519",
            )
        )
    }
    if (
        not is_object(identities)
        or set(identities) != expected_identities
        or not is_object(documents)
        or set(documents)
        != {
            "/etc/omarchy-privilege/public-enrollment-v2.json",
            "/etc/omarchy-privilege/root-policy-v1.json",
        }
        or not all(is_object(value) for value in documents.values())
        or not is_object(outcomes)
    ):
        raise ValueError("full report preservation schema differs")
    for sha in (*identities.values(), *outcomes.values()):
        if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
            raise ValueError("invalid full report preservation digest")
    decimal_identity(report["profile_epoch"], EPOCH_MAX)
    receipts = report["verified_native_receipts"]
    if not is_array(receipts) or not receipts:
        raise ValueError("full report lacks verified native receipts")
    acknowledged = False
    for item in receipts:
        if not is_object(item) or set(item) != {
            "sha256",
            "operation",
            "proof_kind",
            "reconciliation",
            "after_epoch",
            "evidence_sha256",
        }:
            raise ValueError("invalid native receipt summary")
        for key in ("sha256", "evidence_sha256"):
            sha = item[key]
            if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
                raise ValueError("invalid native receipt summary digest")
        if (
            item["operation"]
            not in {"inspect", "close", "advance", "cold", "retire", "reconcile"}
            or item["proof_kind"]
            not in {
                "inventory",
                "modern_settlement",
                "legacy_closure",
                "epoch_transition",
                "legacy_adoption",
                "historical_retirement",
                "reconciliation",
            }
            or item["reconciliation"]
            not in {
                "not_applicable",
                "old_closed",
                "old_active",
                "prepared",
                "acknowledged",
            }
        ):
            raise ValueError("unknown native receipt summary operation or proof")
        bounded_integer(item["after_epoch"], EPOCH_MAX)
        acknowledged = acknowledged or (
            item["operation"] == "reconcile"
            and item["reconciliation"] == "acknowledged"
        )
    if not scenario.startswith("rollback") and not acknowledged:
        raise ValueError("full report lacks native acknowledgement reconciliation")


def verify_current_inventory(
    contents: bytes, manifest: dict[str, object], destinations: Mapping[str, str]
) -> str:
    """Require the complete current runtime catalogue to match the measured candidate."""
    sha = digest(contents)
    entries = inventory(contents, sha)
    artifacts = manifest.get("artifacts")
    if (
        not is_object(artifacts)
        or len(entries) != 37
        or len(destinations) != 37
        or {entry.role for entry in entries} != set(destinations)
    ):
        raise ValueError("modern inventory must contain all 37 current runtime roles")
    for entry in entries:
        artifact = artifacts.get(entry.role)
        if (
            not is_object(artifact)
            or not entry.present
            or str(entry.destination) != destinations[entry.role]
            or artifact.get("payload") != destinations[entry.role]
            or artifact.get("owner") != "root"
            or type(artifact.get("mode")) is not int
            or artifact["mode"] != entry.mode
            or artifact.get("sha256") != entry.sha256
        ):
            raise ValueError(f"modern inventory differs from candidate: {entry.role}")
    return sha


MASK_ROLES = ("broker", "seat")


def read_absent_masks(root: Path) -> dict[str, object]:
    result: dict[str, object] = {}
    for role in MASK_ROLES:
        paths = (
            root / "run/systemd/system" / f"omarchy-privilege-{role}.service",
            root / "run/omarchy-privilege/runtime-masks" / (role + ".ownership"),
        )
        for path in paths:
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            raise ValueError(
                f"runtime mask or ownership record unexpectedly present: {role}"
            )
        result[role] = {"mask": "absent", "ownership": "absent"}
    return result


def decode_mask_record(
    contents: bytes,
    unit: str,
    device: int,
    inode: int,
    boot: str,
    epoch: int,
    generation: int,
    policy: str,
) -> None:
    expected = (
        f"version=1\nunit={unit}\ndevice={device}\ninode={inode}\nepoch={epoch}\npolicy_generation={generation}\nboot_sha256={boot}\npolicy_sha256={policy}\n"
    ).encode("ascii")
    if contents != expected:
        raise ValueError(
            "owned runtime mask record does not match kernel identity and plan fence"
        )


def read_owned_masks(
    root: Path,
    boot: str,
    epoch: int,
    generation: int,
    policy: str,
    *,
    required_uid: int = 0,
) -> dict[str, object]:
    result: dict[str, object] = {}
    for role in MASK_ROLES:
        unit = f"omarchy-privilege-{role}.service"
        mask = root / "run/systemd/system" / unit
        ownership = root / "run/omarchy-privilege/runtime-masks" / (role + ".ownership")
        link = mask.lstat()
        metadata = ownership.lstat()
        if (
            not stat.S_ISLNK(link.st_mode)
            or link.st_uid != required_uid
            or mask.readlink() != Path("/dev/null")
            or metadata.st_uid != required_uid
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError("owned runtime mask metadata is invalid")
        contents = read_regular(ownership, 16384)
        decode_mask_record(
            contents, unit, link.st_dev, link.st_ino, boot, epoch, generation, policy
        )
        result[role] = {
            "device": link.st_dev,
            "inode": link.st_ino,
            "record": contents.decode("ascii"),
        }
    return result


def guest_masks_absent() -> dict[str, object]:
    require_guest()
    return read_absent_masks(Path("/"))


def policy_image_observation(
    candidate: str, source: str, review: str, image: str
) -> dict[str, object]:
    require_guest()
    producer = candidate_module(candidate, "upgrade_plan")
    profile = STAGING / "profiles/main" / f"{source}-{review}"
    staged = profile / "policy.squashfs"
    live = Path("/var/lib/omarchy-privilege/policy/profile.squashfs")
    staged_measurement = producer.PRODUCTION_BACKEND.measure_policy_image(
        staged, required_uid=0
    )
    live_measurement = producer.PRODUCTION_BACKEND.measure_policy_image(
        live, required_uid=0
    )
    before, installed = staged.lstat(), live.lstat()
    manifest = document(read_regular(profile / "manifest.json"))
    live_manifest = document(
        read_regular(Path("/var/lib/omarchy-privilege/policy/profile-manifest.json"))
    )
    staged_profile, live_profile = manifest.get("profile"), live_manifest.get("profile")
    if (
        not is_object(staged_profile)
        or not is_object(live_profile)
        or not isinstance(staged_profile.get("profile_id"), str)
        or staged_profile["profile_id"] != live_profile.get("profile_id")
        or staged_measurement.image_sha256 != image
        or live_measurement.image_sha256 != image
        or staged_measurement.verity_sha256 != live_measurement.verity_sha256
        or (before.st_dev, before.st_ino) != (installed.st_dev, installed.st_ino)
    ):
        raise ValueError(
            "policy image reuse lacks matching real fs-verity and inode evidence"
        )
    return {
        "device": before.st_dev,
        "inode": before.st_ino,
        "image_sha256": image,
        "verity_sha256": staged_measurement.verity_sha256,
        "profile_id": staged_profile["profile_id"],
    }


def modern_upgrade(
    candidate: str,
    first_pin: str,
    source: str,
    review: str,
    image: str,
    release: str,
    release_manifest: str,
) -> dict[str, object]:
    """Run a second real upgrade, pausing only at a durable modern closure."""
    require_guest()
    before = Path("/run/upgrade-before.json")
    first_report = full_report(candidate, first_pin, "normal", before)
    records = candidate_module(candidate, "upgrade_records")
    journals = candidate_module(candidate, "upgrade_journal")
    coordinator = candidate_module(candidate, "upgrade")
    first_plan = records.decode_plan(
        read_regular(STAGING / "upgrades/main" / first_pin / "plan", 16384)
    )
    first_epoch = bounded_integer(first_plan.target_generation, EPOCH_MAX - 1)
    masks_before = guest_masks_absent()
    profile_before = policy_image_observation(candidate, source, review, image)
    pin = prepare_full_plan(
        candidate,
        source,
        review,
        image,
        release,
        release_manifest,
        first_epoch + 1,
        modern=True,
    )
    directory = STAGING / "upgrades/main" / pin
    encoded_plan = read_regular(directory / "plan", 16384)
    plan = records.decode_plan(encoded_plan)
    inventory_bytes = read_regular(directory / "inventory", 16384)
    modern_inventory = verify_current_inventory(
        inventory_bytes,
        candidate_artifacts(STAGING / candidate, candidate),
        records.RUNTIME_DESTINATIONS,
    )
    if (
        digest(encoded_plan) != pin
        or plan.old_epoch != first_epoch
        or plan.target_generation != first_epoch + 1
        or plan.legacy_inventory_sha256 != modern_inventory
        or modern_inventory == INVENTORY_SHA256
    ):
        raise ValueError(
            "second production plan does not bind current runtime and old+1 generation"
        )
    approval_path = Path("/var/lib/omarchy-privilege/upgrades/compatibility") / (
        modern_inventory + ".profile"
    )
    if approval_path.exists() or approval_path.is_symlink():
        raise ValueError(
            "modern scenario requires no compatibility approval for its current inventory"
        )
    old_policy = document(
        read_regular(Path("/etc/omarchy-privilege/root-policy-v1.json"))
    )
    generation = bounded_integer(old_policy.get("policy_generation"), EPOCH_MAX)
    completed = subprocess.run(
        [
            "/usr/bin/python3",
            "-B",
            "-I",
            str(Path(__file__).resolve()),
            "coordinator-run",
            candidate,
            pin,
            "upgrade",
            "modern-settled",
        ],
        check=False,
        env={},
        timeout=900,
    )
    if completed.returncode != 86:
        raise ValueError(
            f"modern close did not reach its real durable checkpoint: {completed.returncode}"
        )
    journal = journals.decode_journal(
        read_regular(
            Path("/var/lib/omarchy-privilege/upgrades") / pin / "journal", 1_000_000
        )
    )
    if (
        journal.phase.value != "modern-settled"
        or journal.ever_acknowledged is not False
    ):
        raise ValueError(
            "second plan has not reached native modern settlement before advance"
        )
    store = records.NativeReceiptStore()
    closes = [
        store.read_receipt(plan, pin, event.sha256)
        for event in journal.events
        if isinstance(event, journals.ReceiptEvent) and event.operation == "close"
    ]
    if (
        not closes
        or closes[-1].proof_kind != "modern_settlement"
        or closes[-1].after_epoch != first_epoch
    ):
        raise ValueError("second plan did not consume a genuine modern close receipt")
    owned_masks = read_owned_masks(
        Path("/"), plan.boot_sha256, first_epoch, generation, plan.old_policy_sha256
    )
    reconciled = coordinator.ProductionBackend().reconcile(plan, pin)
    if (
        reconciled.receipt.reconciliation != "old_closed"
        or reconciled.receipt.after_epoch != first_epoch
    ):
        raise ValueError(
            "real modern reconciliation did not remain closed at the old fence"
        )
    run_coordinator(candidate, pin, "resume", "none")
    profile_after = policy_image_observation(candidate, source, review, image)
    if not strict_equal(profile_before, profile_after):
        raise ValueError(
            "second upgrade rebuilt or replaced the unchanged fs-verity profile"
        )
    report = full_report(candidate, pin, "modern", before)
    # Both plans' native receipts were re-read through the production content-addressed store.
    receipt_summaries = report["verified_native_receipts"]
    if not is_array(receipt_summaries) or not any(
        is_object(item)
        and item.get("operation") == "advance"
        and item.get("proof_kind") == "epoch_transition"
        and item.get("after_epoch") == first_epoch + 1
        for item in receipt_summaries
    ):
        raise ValueError(
            "second upgrade has no real exactly-once epoch advancement receipt"
        )
    report.update(
        {
            "first_upgrade": first_report,
            "modern_inventory": inventory_bytes.decode("ascii"),
            "modern_reconciliation": {
                "sha256": reconciled.sha256,
                "operation": reconciled.receipt.operation,
                "proof_kind": reconciled.receipt.proof_kind,
                "reconciliation": reconciled.receipt.reconciliation,
                "after_epoch": reconciled.receipt.after_epoch,
                "evidence_sha256": reconciled.receipt.evidence_sha256,
            },
            "profile_reuse": {"before": profile_before, "after": profile_after},
            "mask_observations": {
                "initial": document(
                    read_regular(Path("/run/upgrade-modern-masks-initial.json"))
                ),
                "before_second": masks_before,
                "owned_during_close": owned_masks,
                "after_second": guest_masks_absent(),
            },
        }
    )
    validate_modern_receipt_sequence(
        report["verified_native_receipts"], report["modern_reconciliation"], first_epoch
    )
    return report


def backing_identity(path: Path) -> dict[str, object]:
    """Measure only the supplied backing file; never enable verity or write it."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("data backing is not a regular file")
        measured: dict[str, object] | None = None
        buffer = bytearray(struct.pack("=HH", 0, 64) + bytes(64))
        try:
            fcntl.ioctl(descriptor, 0xC0046686, buffer, True)
        except OSError as error:
            if error.errno not in {
                errno.ENODATA,
                errno.ENOTTY,
                errno.EOPNOTSUPP,
                errno.ENOSYS,
            }:
                raise
        else:
            algorithm, size = struct.unpack("=HH", buffer[:4])
            if (algorithm, size) not in {(1, 32), (2, 64)}:
                raise ValueError("invalid backing fs-verity measurement")
            measured = {
                "algorithm": algorithm,
                "digest": bytes(buffer[4 : 4 + size]).hex(),
            }
        sha = hashlib.sha256()
        while chunk := os.read(descriptor, 1024 * 1024):
            sha.update(chunk)
        after = os.fstat(descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise ValueError("data backing changed during measurement")
        return {
            "device": before.st_dev,
            "inode": before.st_ino,
            "size": before.st_size,
            "mode": stat.S_IMODE(before.st_mode),
            "sha256": sha.hexdigest(),
            "verity": measured,
        }
    finally:
        os.close(descriptor)


def validate_modern_receipt_sequence(
    receipts: object, reconciliation: object, old_epoch: int
) -> None:
    if (
        not is_array(receipts)
        or not is_object(reconciliation)
        or set(reconciliation)
        != {
            "sha256",
            "operation",
            "proof_kind",
            "reconciliation",
            "after_epoch",
            "evidence_sha256",
        }
    ):
        raise ValueError("modern sequence lacks complete native receipt observations")
    expected: dict[str, object] = {
        "operation": "reconcile",
        "proof_kind": "reconciliation",
        "reconciliation": "old_closed",
        "after_epoch": old_epoch,
    }
    if any(
        not strict_equal(reconciliation.get(key), value)
        for key, value in expected.items()
    ):
        raise ValueError("modern reconciliation is not a real closed old-fence result")
    for key in ("sha256", "evidence_sha256"):
        sha = reconciliation[key]
        if not isinstance(sha, str) or HASH.fullmatch(sha) is None:
            raise ValueError("invalid modern reconciliation digest")
    closes: list[int] = []
    advances: list[int] = []
    acknowledgements: list[int] = []
    for index, item in enumerate(receipts):
        if not is_object(item):
            raise ValueError("invalid modern native receipt observation")
        if (
            item.get("operation") == "close"
            and item.get("proof_kind") == "modern_settlement"
            and type(item.get("after_epoch")) is int
            and item["after_epoch"] == old_epoch
        ):
            closes.append(index)
        if item.get("operation") == "advance":
            if (
                item.get("proof_kind") != "epoch_transition"
                or type(item.get("after_epoch")) is not int
                or item["after_epoch"] != old_epoch + 1
            ):
                raise ValueError("modern advance is not exactly old+1")
            advances.append(index)
        if (
            item.get("operation") == "reconcile"
            and item.get("reconciliation") == "acknowledged"
            and type(item.get("after_epoch")) is int
            and item["after_epoch"] == old_epoch + 1
        ):
            acknowledgements.append(index)
    if (
        not closes
        or len(advances) != 1
        or not acknowledgements
        or not closes[-1] < advances[0] < acknowledgements[-1]
    ):
        raise ValueError(
            "modern sequence must close, reconcile, advance once, and acknowledge"
        )


def validate_modern_report(
    report: dict[str, object],
    source: str,
    seed: str,
    candidate: str,
    approval: str,
    candidate_root: Path,
) -> None:
    extras = {
        "first_upgrade",
        "modern_inventory",
        "modern_reconciliation",
        "profile_reuse",
        "mask_observations",
    }
    if not extras.issubset(report):
        raise ValueError("modern report lacks both upgrade and kernel observations")
    first = report["first_upgrade"]
    if not is_object(first):
        raise ValueError("modern report lacks first acknowledged legacy upgrade")
    validate_full_observation(first, source, seed, candidate, "normal", approval)
    old_epoch = decimal_identity(first["profile_epoch"], EPOCH_MAX - 1)
    manifest = candidate_artifacts(candidate_root, candidate)
    catalogue = inventory(
        read_regular(candidate_root.parent / "legacy-fixture/inventory", 16384)
    )
    destinations = {entry.role: str(entry.destination) for entry in catalogue}
    encoded = report["modern_inventory"]
    if not isinstance(encoded, str):
        raise ValueError("modern inventory is not canonical text")
    inventory_sha = verify_current_inventory(
        encoded.encode("ascii"), manifest, destinations
    )
    if inventory_sha == INVENTORY_SHA256:
        raise ValueError("modern runtime is still bound to the legacy fixture")
    second = {key: value for key, value in report.items() if key not in extras}
    validate_full_observation(
        second, source, seed, candidate, "modern", approval, inventory_sha=inventory_sha
    )
    if (
        decimal_identity(second["profile_epoch"], EPOCH_MAX) != old_epoch + 1
        or first["plan_sha256"] == second["plan_sha256"]
        or not strict_equal(first["preserved_state"], second["preserved_state"])
    ):
        raise ValueError(
            "modern upgrade changed preserved state or did not advance exactly once"
        )
    validate_modern_receipt_sequence(
        second["verified_native_receipts"], report["modern_reconciliation"], old_epoch
    )
    reuse = report["profile_reuse"]
    if (
        not is_object(reuse)
        or set(reuse) != {"before", "after"}
        or not strict_equal(reuse["before"], reuse["after"])
    ):
        raise ValueError("modern image inode or fs-verity identity changed")
    profile = reuse["before"]
    if not is_object(profile) or set(profile) != {
        "device",
        "inode",
        "image_sha256",
        "verity_sha256",
        "profile_id",
    }:
        raise ValueError("modern profile reuse evidence is incomplete")
    bounded_integer(profile["device"], UINT64_MAX)
    bounded_integer(profile["inode"], UINT64_MAX)
    for key, width in (
        ("image_sha256", 64),
        ("verity_sha256", 64),
        ("profile_id", 128),
    ):
        value = profile[key]
        if (
            not isinstance(value, str)
            or re.fullmatch(r"[0-9a-f]{" + str(width) + "}", value) is None
        ):
            raise ValueError("invalid modern fs-verity reuse evidence")
    masks = report["mask_observations"]
    if not is_object(masks) or set(masks) != {
        "initial",
        "before_second",
        "owned_during_close",
        "after_second",
    }:
        raise ValueError("modern mask observations are incomplete")
    absent = {role: {"mask": "absent", "ownership": "absent"} for role in MASK_ROLES}
    if any(
        not strict_equal(masks[key], absent)
        for key in ("initial", "before_second", "after_second")
    ):
        raise ValueError(
            "modern masks were pre-existing or not released after activation"
        )
    owned = masks["owned_during_close"]
    if not is_object(owned) or set(owned) != set(MASK_ROLES):
        raise ValueError("modern closure did not observe both native-owned masks")
    fence: tuple[str, str] | None = None
    for role in MASK_ROLES:
        observed = owned[role]
        if not is_object(observed) or set(observed) != {"device", "inode", "record"}:
            raise ValueError("invalid modern mask identity observation")
        device = bounded_integer(observed["device"], UINT64_MAX)
        inode = bounded_integer(observed["inode"], UINT64_MAX)
        record = observed["record"]
        if not isinstance(record, str):
            raise ValueError("invalid modern mask ownership record")
        lines = record.splitlines()
        if len(lines) != 8:
            raise ValueError("invalid modern mask ownership field count")
        boot = lines[6].removeprefix("boot_sha256=")
        policy = lines[7].removeprefix("policy_sha256=")
        if (
            HASH.fullmatch(boot) is None
            or HASH.fullmatch(policy) is None
            or (fence is not None and fence != (boot, policy))
        ):
            raise ValueError("modern mask ownership fences disagree")
        decode_mask_record(
            record.encode("ascii"),
            f"omarchy-privilege-{role}.service",
            device,
            inode,
            boot,
            old_epoch,
            old_epoch,
            policy,
        )
        fence = (boot, policy)


def main(arguments: list[str]) -> int:
    try:
        if arguments and arguments[0] in {
            "bootstrap-current",
            "prepare-full",
            "coordinator-run",
            "full-report",
            "modern-upgrade",
        }:
            require_guest()
        match arguments:
            case ["backing-identity", path]:
                print(canonical(backing_identity(Path(path))).decode("ascii"), end="")
            case ["masks-absent"]:
                print(canonical(guest_masks_absent()).decode("ascii"), end="")
            case [
                "modern-upgrade",
                candidate,
                first_pin,
                source,
                review,
                image,
                release,
                release_manifest,
            ]:
                print(
                    canonical(
                        modern_upgrade(
                            candidate,
                            first_pin,
                            source,
                            review,
                            image,
                            release,
                            release_manifest,
                        )
                    ).decode("ascii"),
                    end="",
                )
            case ["bootstrap-current", current, sha, bootstrap]:
                bootstrap_current(Path(current), sha, Path(bootstrap))
            case ["review-target", seed, source]:
                print(review_target(Path(seed), source))
            case ["stage-user-release", candidate, release]:
                print(stage_user_release(candidate, release))
            case [
                "prepare-full",
                candidate,
                source,
                review,
                image,
                release,
                release_manifest,
                generation,
            ]:
                print(
                    prepare_full_plan(
                        candidate,
                        source,
                        review,
                        image,
                        release,
                        release_manifest,
                        int(generation),
                    )
                )
            case ["coordinator-run", candidate, pin, operation, checkpoint]:
                run_coordinator(candidate, pin, operation, checkpoint)
            case ["preservation-snapshot"]:
                print(canonical(preservation_snapshot()).decode("ascii"), end="")
            case ["positive-job-blocker", candidate, pin]:
                print(
                    canonical(positive_job_blocker(candidate, pin)).decode("ascii"),
                    end="",
                )
            case [
                "validate-full-report",
                path,
                source,
                seed,
                candidate,
                scenario,
                approval,
                candidate_root,
            ]:
                validate_full_report(
                    Path(path),
                    source,
                    seed,
                    candidate,
                    scenario,
                    approval,
                    candidate_root=Path(candidate_root),
                )
            case [
                "validate-full-report",
                path,
                source,
                seed,
                candidate,
                scenario,
                approval,
            ]:
                validate_full_report(
                    Path(path), source, seed, candidate, scenario, approval
                )
            case ["full-report", candidate, pin, scenario, before]:
                print(
                    canonical(
                        full_report(candidate, pin, scenario, Path(before))
                    ).decode("ascii"),
                    end="",
                )
            case ["copy-candidate", current, sha, output]:
                copy_candidate(Path(current), sha, Path(output))
            case ["validate-approval", root, sha, candidate]:
                approval_bundle(Path(root), sha, candidate)
            case ["copy-approval", root, sha, candidate, output]:
                copy_approval(Path(root), sha, candidate, Path(output))
            case ["collect-serial-pair-fd", output, descriptor, *command_arguments]:
                if (
                    not descriptor.isascii()
                    or not descriptor.isdecimal()
                    or str(int(descriptor)) != descriptor
                ):
                    raise ValueError("invalid pair descriptor encoding")
                return collect_serial(
                    Path(output), command_arguments, network_fd=int(descriptor)
                )
            case ["collect-serial", output, *command_arguments]:
                return collect_serial(Path(output), command_arguments)
            case ["legacy-candidate", current, sha, fixture, output]:
                print(legacy_candidate(Path(current), sha, Path(fixture), Path(output)))
            case ["validate-candidate", candidate, sha]:
                candidate_artifacts(Path(candidate), sha)
            case ["validate-fixture", fixture]:
                validate_fixture(Path(fixture))
            case ["legacy-plan", candidate, original]:
                print(legacy_plan(candidate, original))
            case ["verify-installed", fixture]:
                verify_installed(Path(fixture))
            case ["observe", fixture, source, seed]:
                print(
                    canonical(observe(Path(fixture), source, seed)).decode("ascii"),
                    end="",
                )
            case ["validate-report", path, source, seed, legacy, current]:
                validate_report(Path(path), source, seed, legacy, current)
            case ["full-upgrade", *_]:
                raise ValueError(UNSUPPORTED)
            case _:
                return 64
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"upgrade-fixture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
