"""Prepare a real upgrade and observe its refusal around a genuine paired guest job.

The OAPR reader is evidence only. Only production broker/native operations provide
counts and decide whether replacement is permitted. This helper never writes outcomes.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import importlib.util
import json
import os
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import ModuleType
    from typing import TypeGuard

SEED = Path("/run/omarchy-privilege-lab-pair-seed")
STATE = Path("/var/lib/omarchy-privilege-lab-pair/blocker")
STAGING = Path("/var/lib/omarchy-privilege-staging")
OUTCOMES = Path("/var/lib/omarchy-privilege/outcomes")
INVENTORY = "afc3cbce34e02123c1cbcfb52b523aca753d587088e71c2188be3d788d973fc4"
RELEASE = "fb2b2dd"
RELEASE_SHA = "0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4"
PRESERVE = (
    "/etc/omarchy-privilege/public-enrollment-v2.json",
    "/etc/omarchy-privilege/root-policy-v1.json",
    "/etc/omarchy-privilege/administrator-enrollment-v1",
    "/etc/omarchy-privilege/handles/0406",
    "/etc/omarchy-privilege/handles/0407",
    "/var/lib/omarchy-privilege/identity/target-broker-ed25519",
    "/var/lib/omarchy-privilege/identity/seat-broker-ed25519",
    "/var/lib/omarchy-privilege/profile-epoch",
    "/var/lib/omarchy-privilege/policy/profile-manifest.json",
    "/home/ntw/.local/share/omarchy-auth-prompts/current",
)


class BlockerError(ValueError):
    """The actual observed guest cannot establish the required evidence."""


class Guard(Protocol):
    def require_guest(self, role: str, nonce: str, network: str) -> None: ...


class ApprovalReader(Protocol):
    def candidate_artifacts(self, root: Path, expected: str) -> dict[str, object]: ...
    def verify_current_inventory(
        self,
        contents: bytes,
        manifest: dict[str, object],
        destinations: Mapping[str, str],
    ) -> str: ...

    def approval_bundle(
        self, root: Path, expected: str, candidate: str
    ) -> dict[str, bytes]: ...


class ReceiptEvent(Protocol):
    operation: str
    sha256: str


class Phase(Protocol):
    value: str


class Journal(Protocol):
    phase: Phase
    ever_acknowledged: bool
    events: tuple[object, ...]


class JournalModule(Protocol):
    ReceiptEvent: type[ReceiptEvent]

    def decode_journal(self, contents: bytes) -> Journal: ...


class NativeReceipt(Protocol):
    operation: str
    before_epoch: int
    after_epoch: int


class ReceiptStore(Protocol):
    def read_receipt(self, plan: object, pin: str, receipt: str) -> NativeReceipt: ...


class Plan(Protocol):
    candidate_sha256: str
    legacy_inventory_sha256: str
    old_epoch: int
    target_generation: int


class RecordModule(Protocol):
    RUNTIME_DESTINATIONS: Mapping[str, str]

    NativeReceiptStore: Callable[[], ReceiptStore]

    def decode_plan(self, contents: bytes) -> Plan: ...


@dataclass(frozen=True)
class Owner:
    route: bytes
    scope: bytes
    scope_cgroup: int
    broker_key: bytes
    caller_uid: int
    original_uid: int
    original_pid: int
    original_start: int


@dataclass(frozen=True)
class Child:
    pid: int
    start: int
    namespace_device: int
    namespace_inode: int


@dataclass(frozen=True)
class Outcome:
    request_id: bytes
    state: int
    code: int
    boot: bytes
    owner: Owner
    child: Child | None
    retention_times: tuple[int, int, int, int]


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def digest(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _list_items(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _objects(value: object) -> TypeGuard[list[dict[str, object]]]:
    return _list_items(value) and all(_object(item) for item in value)


def _guard(module: ModuleType) -> TypeGuard[Guard]:
    return callable(getattr(module, "require_guest", None))


def _approval(module: ModuleType) -> TypeGuard[ApprovalReader]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "approval_bundle",
            "candidate_artifacts",
            "verify_current_inventory",
        )
    )


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise BlockerError("duplicate JSON field")
        result[key] = value
    return result


def document(contents: bytes) -> dict[str, object]:
    value: object = json.loads(contents, object_pairs_hook=_unique)
    if not _object(value):
        raise BlockerError("JSON document is not an object")
    return value


def pin(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch("[0-9a-f]{64}", value) is None:
        raise BlockerError("invalid external digest")
    return value


def config_record(contents: bytes, expected: str) -> dict[str, object]:
    if len(contents) > 8192 or digest(contents) != pin(expected):
        raise BlockerError("blocker input digest differs")
    config = document(contents)
    if (
        set(config)
        != {
            "version",
            "candidate_sha256",
            "installer_sha256",
            "bootstrap_sha256",
            "approval_sha256",
            "source_sha256",
            "user_release",
            "user_release_manifest_sha256",
            "target_generation",
        }
        or config["version"] != 1
        or type(config["version"]) is not int
    ):
        raise BlockerError("unknown blocker inputs")
    for name in (
        "candidate_sha256",
        "installer_sha256",
        "bootstrap_sha256",
        "approval_sha256",
        "source_sha256",
        "user_release_manifest_sha256",
    ):
        pin(config[name])
    if (
        config["user_release"] != RELEASE
        or config["user_release_manifest_sha256"] != RELEASE_SHA
        or type(config["target_generation"]) is not int
        or config["target_generation"] != 2
        or canonical(config) != contents
    ):
        raise BlockerError(
            "actual full release and initial generation advance are required"
        )
    return config


def _safe(path: Path) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(item.is_symlink() for item in (path, *path.parents))
    ):
        raise BlockerError("unsafe fixed guest path")


def read_root(path: Path, limit: int = 1024 * 1024, *, expected_uid: int = 0) -> bytes:
    _safe(path)
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    )
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != expected_uid
            or before.st_mode & 0o022
            or not 0 <= before.st_size <= limit
        ):
            raise BlockerError("root evidence file metadata differs")
        contents = os.pread(descriptor, limit + 1, 0)
        after = os.fstat(descriptor)
        if len(contents) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns):
            raise BlockerError("root evidence changed while reading")
        return contents
    finally:
        os.close(descriptor)


def publish(path: Path, value: object) -> None:
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(canonical(value))
        stream.flush()
        os.fsync(stream.fileno())
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _load_seed(name: str) -> ModuleType:
    path = SEED / name
    contents = read_root(path)
    spec = importlib.util.spec_from_loader(
        "pair_blocker_" + name.replace("-", "_"), loader=None
    )
    if spec is None:
        raise BlockerError("guest helper module specification absent")
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(contents, str(path), "exec"), module.__dict__)
    return module


def require_guest(nonce: str, network: str) -> None:
    if (
        os.getuid() != 0
        or os.geteuid() != 0
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or Path("/sys/class/dmi/id/product_name").read_text().strip() != "PrivilegeLab"
        or Path("/sys/class/dmi/id/product_serial").read_text().strip()
        != "omarchy-privilege-lab-v1"
    ):
        raise BlockerError("blocker requires actual disposable root guest")
    module = _load_seed("upgrade-pair-enrollment.py")
    if not _guard(module):
        raise BlockerError("paired guard is absent")
    module.require_guest("main", pin(nonce), pin(network))


def inputs(expected: str) -> dict[str, object]:
    config = config_record(read_root(SEED / "blocker-inputs.json", 8192), expected)
    if (
        read_root(SEED / "source-manifest-sha256", 128).strip().decode("ascii")
        != config["source_sha256"]
    ):
        raise BlockerError("external source provenance differs")
    return config


def command(
    arguments: tuple[str, ...], label: str, *, timeout: float = 180
) -> tuple[int, bytes, bytes]:
    """Bound and retain real fixed-command output; never substitute command results."""
    directory = STATE / "commands"
    directory.mkdir(mode=0o700, exist_ok=True)
    stdout = directory / (label + ".stdout")
    stderr = directory / (label + ".stderr")
    with (
        stdout.open("xb") as out,
        stderr.open("xb") as err,
        subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            env={},
            start_new_session=True,
        ) as child,
    ):
        deadline = time.monotonic() + timeout
        while child.poll() is None:
            if (
                time.monotonic() >= deadline
                or stdout.stat().st_size > 1024 * 1024
                or stderr.stat().st_size > 1024 * 1024
            ):
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                raise BlockerError("actual command exceeded its bounded collection")
            time.sleep(0.05)
        status = child.returncode
    return status, read_root(stdout), read_root(stderr)


def successful(arguments: tuple[str, ...], label: str) -> bytes:
    status, stdout, stderr = command(arguments, label)
    if status != 0:
        raise BlockerError(
            "actual " + label + " refused: " + stderr[:2048].decode("utf-8", "replace")
        )
    return stdout


def _installer(candidate: str) -> tuple[str, ...]:
    return (
        "/usr/bin/python3",
        "-B",
        "-I",
        str(STAGING / "upgrade-bootstrap" / candidate / "install-root.py"),
    )


def _boot() -> bytes:
    return uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()).bytes


def _start(pid: int) -> int:
    fields = Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[19])


def _broker() -> tuple[int, int, str]:
    result = subprocess.run(
        (
            "/usr/bin/systemctl",
            "show",
            "omarchy-privilege-broker.service",
            "--property=MainPID",
            "--property=ControlGroup",
        ),
        capture_output=True,
        check=True,
        timeout=5,
        env={},
    )
    fields = dict(
        line.split("=", 1) for line in result.stdout.decode("ascii").splitlines()
    )
    pid, cgroup = int(fields["MainPID"]), fields["ControlGroup"]
    if pid <= 1 or not cgroup.startswith("/") or ".." in Path(cgroup).parts:
        raise BlockerError("actual broker service identity is absent")
    return pid, _start(pid), cgroup


def outcome_names() -> list[str]:
    _safe(OUTCOMES)
    metadata = OUTCOMES.stat()
    if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise BlockerError("actual outcomes directory metadata differs")
    names = sorted(
        path.name for path in OUTCOMES.iterdir() if path.name != "outcomes.lock"
    )
    if len(names) > 256 or any(
        re.fullmatch("o-[0-9a-f]{32}", name) is None for name in names
    ):
        raise BlockerError("unexpected or excessive outcome records")
    return names


def snapshot() -> dict[str, object]:
    pid, start, group = _broker()
    return {
        "preserved": {
            name: digest(
                read_root(
                    Path(name),
                    expected_uid=1000
                    if name == "/home/ntw/.local/share/omarchy-auth-prompts/current"
                    else 0,
                )
            )
            for name in PRESERVE
        },
        "broker_pid": pid,
        "broker_start": start,
        "broker_cgroup": group,
        "outcomes": {
            name: digest(read_root(OUTCOMES / name, 8192)) for name in outcome_names()
        },
    }


def _config_pin(config: dict[str, object], name: str) -> str:
    return pin(config[name])


def classify_inventory(
    contents: bytes,
    manifest: dict[str, object],
    destinations: Mapping[str, str],
    fixture: ApprovalReader,
) -> dict[str, object]:
    """Classify actual capture; modern authorization requires every exact role."""
    actual_sha = digest(contents)
    if actual_sha == INVENTORY:
        return {
            "kind": "approved-captured-legacy",
            "inventory_sha256": actual_sha,
            "compatibility_approval": "used-for-captured-legacy-inventory",
        }
    verified = fixture.verify_current_inventory(contents, manifest, destinations)
    if verified != actual_sha:
        raise BlockerError("strict current inventory verifier returned another digest")
    return {
        "kind": "exact-current-37-role-catalogue",
        "inventory_sha256": actual_sha,
        "roles": 37,
        "compatibility_approval": "verified-unused-non-authorizing",
    }


def production_records(candidate: str) -> RecordModule:
    archive = STAGING / candidate / "root/upgrade.py"
    sys.path.insert(0, str(archive))
    module = importlib.import_module("privilege.packaging.upgrade_records")
    if (
        module.__file__ is None
        or not module.__file__.startswith(str(archive) + "/")
        or not _records(module)
    ):
        raise BlockerError("actual production inventory catalogue is unavailable")
    return module


def review_reuse(existing: bytes | None, reviewed: bytes, expected: str) -> str:
    if digest(reviewed) != pin(expected) or (
        existing is not None and existing != reviewed
    ):
        raise BlockerError(
            "existing review is not byte-identical to the actual fresh review"
        )
    return "new" if existing is None else "reused-byte-identical"


def verify_reused_profile(
    encoded: bytes,
    source: str,
    review: str,
    image: bytes,
    recovery: bytes,
    expected_recovery: bytes,
) -> dict[str, object]:
    manifest = document(encoded)
    profile = manifest.get("profile")
    if (
        manifest.get("state") != "pending-activation"
        or manifest.get("source_tree_sha256") != source
        or manifest.get("review_sha256") != review
        or not _object(profile)
        or profile.get("source_tree_sha256") != source
        or profile.get("profile") != "inspected"
    ):
        raise BlockerError("existing content-addressed profile source/review differs")
    if digest(image) != profile.get("image_sha256"):
        raise BlockerError("existing actual policy image differs from its profile")
    if recovery != expected_recovery:
        raise BlockerError(
            "existing profile source omits the exact candidate recovery policy"
        )
    return manifest


def prepare(expected: str, nonce: str, network: str) -> None:
    require_guest(nonce, network)
    config = inputs(expected)
    candidate = _config_pin(config, "candidate_sha256")
    _safe(STATE)
    STATE.mkdir(mode=0o700, exist_ok=False)
    (STATE / ".nobackup").touch(mode=0o600)
    if read_root(Path("/var/lib/omarchy-privilege/profile-epoch"), 64) != b"1\n":
        raise BlockerError("blocker requires actual initial epoch1")
    successful(
        ("/usr/libexec/omarchy-privilege/policy-image-preparer", "status"),
        "active-native-status",
    )
    if any(_record(name).state not in {4, 5} for name in outcome_names()):
        raise BlockerError(
            "idle plan requires no pending, committed or unknown outcomes"
        )
    # No maintenance RPC is called while awaiting the real desktop operation.
    before = snapshot()
    bootstrap_bytes = read_root(SEED / "bootstrap-upgrade.py")
    if (
        digest(bootstrap_bytes) != config["bootstrap_sha256"]
        or digest(read_root(SEED / "current-candidate/root/install-root.py"))
        != config["installer_sha256"]
        or digest(read_root(SEED / "current-candidate/manifest.json")) != candidate
    ):
        raise BlockerError("external candidate/bootstrap/installer pin differs")
    programs = [
        node.value.value
        for node in ast.parse(bootstrap_bytes).body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "ROOT_PROGRAM"
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    ]
    if len(programs) != 1:
        raise BlockerError("actual production bootstrap program absent")
    successful(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            "-c",
            programs[0],
            str(SEED / "current-candidate"),
            candidate,
            _config_pin(config, "installer_sha256"),
        ),
        "bootstrap",
    )
    fixture = _load_seed("upgrade-fixture.py")
    if not _approval(fixture):
        raise BlockerError("actual external approval validator absent")
    bundle = fixture.approval_bundle(
        SEED / "approval", _config_pin(config, "approval_sha256"), candidate
    )
    actual_inventory = successful(
        (
            *_installer(candidate),
            "upgrade-check",
            "--candidate-sha256",
            candidate,
            "--machine",
            "main",
        ),
        "inventory-before",
    )
    catalogue = fixture.candidate_artifacts(STAGING / candidate, candidate)
    records = production_records(candidate)
    inventory_class = classify_inventory(
        actual_inventory, catalogue, records.RUNTIME_DESTINATIONS, fixture
    )
    if inventory_class["kind"] == "approved-captured-legacy":
        approval_root = Path("/var/lib/omarchy-privilege/upgrades/compatibility")
        approval_root.mkdir(mode=0o700, parents=True, exist_ok=False)
        for name, contents in bundle.items():
            path = approval_root / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as output:
                os.fchmod(output.fileno(), 0o600)
                output.write(contents)
                output.flush()
                os.fsync(output.fileno())
    provenance: dict[str, str] = {}
    frozen_inventory: bytes | None = None
    if inventory_class["kind"] == "exact-current-37-role-catalogue":
        measured_live = successful(
            (
                str(STAGING / candidate / "native/policy-image-preparer"),
                "measure-sources",
            ),
            "fresh-live-source-measurement",
        )
        live_match = re.fullmatch(
            rb"source_tree_sha256=([0-9a-f]{64})\n", measured_live
        )
        if live_match is None:
            raise BlockerError("actual fresh native source measurement absent")
        live_source = live_match[1].decode("ascii")
        existing = STAGING / "policy/main" / live_source / "inventory.json"
        if existing.exists():
            frozen_inventory = read_root(existing)
            if document(frozen_inventory).get("source_tree_sha256") != live_source:
                raise BlockerError(
                    "existing frozen source differs from fresh native measurement"
                )
            provenance["source"] = "reused-after-fresh-live-native-measurement"
    if frozen_inventory is None:
        frozen_inventory = successful(
            (
                "/usr/bin/python3",
                "-B",
                "-I",
                str(STAGING / candidate / "root/prepare-policy.py"),
                "collect-preview",
                "--candidate-sha256",
                candidate,
                "--machine",
                "main",
            ),
            "collect-preview",
        )
        provenance["source"] = "collected-preview"
    collected = document(frozen_inventory)
    source = pin(collected.get("source_tree_sha256"))
    if collected.get("state") != "pending-review":
        raise BlockerError("actual frozen source inventory is not pending review")
    review_root = STAGING / "pair-blocker-review"
    review_root.mkdir(mode=0o700, exist_ok=False)
    (review_root / ".nobackup").touch(mode=0o600)
    review_policy = review_root / "policy/main" / source
    review_policy.parent.mkdir(mode=0o700, parents=True)
    shutil.copytree(STAGING / "policy/main" / source, review_policy)
    review_output = successful(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(SEED / "install-image-fixture.py"),
            "review",
            "--root",
            str(review_root),
            "--source-sha256",
            source,
            "--output-proof",
            "--postcommit-proof",
        ),
        "review",
    )
    match = re.fullmatch(rb"review_sha256=([0-9a-f]{64})\n", review_output)
    if match is None:
        raise BlockerError("actual reviewed source digest absent")
    review = match[1].decode("ascii")
    reviewed = read_root(review_root / "policy-reviews/main" / (review + ".json"))
    if digest(reviewed) != review:
        raise BlockerError("actual review bytes differ")
    reviews = STAGING / "policy-reviews/main"
    reviews.mkdir(mode=0o700, parents=True, exist_ok=True)
    review_path = reviews / (review + ".json")
    existing_review = read_root(review_path) if review_path.exists() else None
    provenance["review"] = review_reuse(existing_review, reviewed, review)
    if existing_review is None:
        with review_path.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(reviewed)
            output.flush()
            os.fsync(output.fileno())
    profile_path = STAGING / "profiles/main" / (source + "-" + review)
    _safe(profile_path)
    if profile_path.exists():
        if (
            profile_path.stat().st_uid != 0
            or stat.S_IMODE(profile_path.stat().st_mode) != 0o700
        ):
            raise BlockerError("existing profile directory metadata differs")
        profile = verify_reused_profile(
            read_root(profile_path / "manifest.json"),
            source,
            review,
            read_root(profile_path / "policy.squashfs", 128 * 1024 * 1024),
            read_root(
                STAGING
                / "policy/main"
                / source
                / "tree/6/org.omarchy.privilege.recovery.policy"
            ),
            read_root(
                STAGING / candidate / "packaging/org.omarchy.privilege.recovery.policy"
            ),
        )
        if (
            profile.get("inventory_sha256") != digest(frozen_inventory)
            or read_root(profile_path / "policy.review") != reviewed
        ):
            raise BlockerError(
                "existing profile inventory/review differs from freshly checked inputs"
            )
        provenance["image"] = "reused-identical-content-addressed-profile"
    else:
        successful(
            (
                "/usr/bin/python3",
                "-B",
                "-I",
                str(STAGING / candidate / "root/build-policy-image.py"),
                "--candidate-sha256",
                candidate,
                "--source-sha256",
                source,
                "--review-sha256",
                review,
                "--machine",
                "main",
                "--source-preview",
            ),
            "build-preview",
        )
        profile = document(read_root(profile_path / "manifest.json"))
        provenance["image"] = "built-current-preview"
    measured = profile.get("profile")
    if not _object(measured):
        raise BlockerError("actual built policy profile absent")
    image = pin(measured.get("image_sha256"))
    plan_output = successful(
        (
            *_installer(candidate),
            "upgrade-plan",
            "--candidate-sha256",
            candidate,
            "--machine",
            "main",
            "--policy-source-sha256",
            source,
            "--policy-review-sha256",
            review,
            "--policy-image-sha256",
            image,
            "--target-user-release",
            RELEASE,
            "--target-user-release-manifest-sha256",
            RELEASE_SHA,
            "--target-generation",
            "2",
        ),
        "prepare-plan",
    )
    plan_match = re.fullmatch(rb"plan_sha256=([0-9a-f]{64})\n", plan_output)
    if plan_match is None:
        raise BlockerError("actual production UpgradePlan digest absent")
    plan = plan_match[1].decode("ascii")
    plan_bytes = read_root(STAGING / "upgrades/main" / plan / "plan", 16384)
    decoded_plan = records.decode_plan(plan_bytes)
    if (
        decoded_plan.candidate_sha256 != candidate
        or decoded_plan.legacy_inventory_sha256 != inventory_class["inventory_sha256"]
        or decoded_plan.old_epoch != 1
        or decoded_plan.target_generation != 2
    ):
        raise BlockerError(
            "actual UpgradePlan does not bind the classified runtime inventory"
        )
    if digest(plan_bytes) != plan or snapshot() != before:
        raise BlockerError("idle preparation changed actual installed state")
    publish(
        STATE / "prepared.json",
        {
            "version": 1,
            "accepted": False,
            "config_sha256": expected,
            "nonce": nonce,
            "network_sha256": network,
            "candidate_sha256": candidate,
            "plan_sha256": plan,
            "snapshot": before,
            "inventory": inventory_class,
            "policy_preparation": provenance,
        },
    )
    print(
        canonical(
            {"accepted": False, "blocker": "actual-plan-prepared", "plan_sha256": plan}
        ).decode(),
        end="",
        flush=True,
    )


def decode_outcome(contents: bytes, expected_id: bytes, boot: bytes) -> Outcome:
    """Strict bounded OAPR v3 evidence decoder, never an authorization provider."""
    if (
        not 79 <= len(contents) <= 8192
        or contents[:5] != b"OAPR\x03"
        or len(expected_id) != 16
        or not any(expected_id)
        or contents[6:22] != expected_id
        or contents[26:42] != boot
        or len(boot) != 16
        or not any(boot)
    ):
        raise BlockerError("outcome header/id/actual boot differs")
    checksum = 2166136261
    for byte in contents[:-4]:
        checksum = ((checksum ^ byte) * 16777619) & 0xFFFFFFFF
    if checksum != struct.unpack(">I", contents[-4:])[0]:
        raise BlockerError("outcome FNV1a checksum differs")
    state = contents[5]
    if state not in {1, 2, 3, 4, 5, 7} or contents[74] != 1 or len(contents) < 143:
        raise BlockerError("owned production outcome is required")
    times = struct.unpack(">QQQQ", contents[42:74])
    if times[1] <= times[0] or times[3] <= times[2]:
        raise BlockerError("outcome retention times differ")
    key_length = struct.unpack(">I", contents[115:119])[0]
    child_offset = 139 + key_length
    if not 1 <= key_length <= 4096 or child_offset > len(contents) - 4:
        raise BlockerError("outcome owner key bounds differ")
    caller, original, original_pid, original_start = struct.unpack(
        ">IIiQ", contents[119 + key_length : 139 + key_length]
    )
    owner = Owner(
        contents[75:91],
        contents[91:107],
        struct.unpack(">Q", contents[107:115])[0],
        contents[119 : 119 + key_length],
        caller,
        original,
        original_pid,
        original_start,
    )
    if (
        not any(owner.route)
        or not any(owner.scope)
        or owner.scope_cgroup <= 0
        or owner.original_pid <= 0
        or owner.original_start <= 0
    ):
        raise BlockerError("outcome owner identity differs")
    trailing = len(contents) - 4 - child_offset
    child: Child | None = None
    if state == 3:
        if trailing != 28:
            raise BlockerError("actual committed child and namespace evidence required")
        child = Child(*struct.unpack(">iQQQ", contents[child_offset:-4]))
        if (
            child.pid <= 1
            or child.start <= 0
            or child.namespace_device <= 0
            or child.namespace_inode <= 0
        ):
            raise BlockerError("committed child identity differs")
    elif trailing != 0:
        raise BlockerError("terminal outcome must not retain committed child")
    code = struct.unpack(">i", contents[22:26])[0]
    return Outcome(expected_id, state, code, boot, owner, child, times)


def _record(name: str) -> Outcome:
    path = OUTCOMES / name
    if (
        re.fullmatch("o-[0-9a-f]{32}", name) is None
        or stat.S_IMODE(path.lstat().st_mode) != 0o600
    ):
        raise BlockerError("actual outcome pathname/mode differs")
    record = decode_outcome(read_root(path, 8192), bytes.fromhex(name[2:]), _boot())
    created, expiry, wall_created, wall_expiry = record.retention_times
    if (
        not created <= time.monotonic_ns() < expiry
        or not wall_created <= time.time_ns() < wall_expiry
    ):
        raise BlockerError("actual outcome retention has expired or lies in the future")
    return record


def enrolled_owner(record: Outcome) -> None:
    root = document(read_root(Path("/etc/omarchy-privilege/root-policy-v1.json")))
    routes = root.get("routes")
    if not _objects(routes):
        raise BlockerError("actual enrolled root routes absent")
    matches = [
        route
        for route in routes
        if route.get("id") == record.owner.route.hex()
        and route.get("requester") == "main"
        and route.get("target") == "main"
        and route.get("seat") == "laptop"
    ]
    if len(matches) != 1:
        raise BlockerError("actual job is not bound to the enrolled paired route")
    broker = matches[0].get("requester_broker")
    if not isinstance(broker, str) or not broker.startswith("ssh-ed25519 "):
        raise BlockerError("enrolled requester broker absent")
    # BrokerIdentity is an opaque byte vector; the production parser uses the
    # canonical SSH wire public blob, never the private identity or host key.
    expected_broker = base64.b64decode(broker.split(" ")[1], validate=True)
    if (
        record.owner.broker_key != expected_broker
        or record.owner.caller_uid != 1000
        or record.owner.original_uid != 1000
    ):
        raise BlockerError("actual job requester/UID owner binding differs")
    scope = Path("/sys/fs/cgroup/omarchy-privilege") / ("s-" + record.owner.scope.hex())
    _safe(scope)
    if scope.stat().st_uid != 0 or scope.stat().st_ino != record.owner.scope_cgroup:
        raise BlockerError("actual requester scope cgroup identity differs")


def _alive(descriptor: int) -> bool:
    return not select.select([descriptor], [], [], 0)[0]


def child_running(record: Outcome, broker: tuple[int, int, str]) -> None:
    child = record.child
    if record.state != 3 or child is None or record.code != 0:
        raise BlockerError("actual committed child absent")
    proc = Path("/proc", str(child.pid))
    namespace = (proc / "ns/pid").stat()
    own_namespace = Path("/proc/self/ns/pid").stat()
    status = (proc / "status").read_text()
    uids = next(
        line for line in status.splitlines() if line.startswith("Uid:")
    ).split()[1:]
    group = ("0::" + broker[2] + "\n").encode()
    group_path = Path("/sys/fs/cgroup") / broker[2].lstrip("/")
    _safe(group_path)
    members = {
        int(value) for value in (group_path / "cgroup.procs").read_text().split()
    }
    if (
        _start(child.pid) != child.start
        or (namespace.st_dev, namespace.st_ino)
        != (child.namespace_device, child.namespace_inode)
        or (namespace.st_dev, namespace.st_ino)
        != (own_namespace.st_dev, own_namespace.st_ino)
        or uids != ["0", "0", "0", "0"]
        or (proc / "exe").readlink() != Path("/usr/bin/sleep")
        or (proc / "cmdline").read_bytes() != b"/usr/bin/sleep\x00120\x00"
        or (proc / "cgroup").read_bytes() != group
        or Path("/proc", str(broker[0]), "cgroup").read_bytes() != group
        or group_path.stat().st_uid != 0
        or child.pid not in members
        or broker[0] not in members
        or _start(broker[0]) != broker[1]
    ):
        raise BlockerError(
            "actual sleep120/root/namespace/broker-cgroup identity differs"
        )


def preserved(prepared: dict[str, object], selected: str) -> None:
    before = prepared.get("snapshot")
    if not _object(before):
        raise BlockerError("prepared snapshot absent")
    current = snapshot()
    prior_outcomes = before.get("outcomes")
    actual_outcomes = current.get("outcomes")
    if (
        not _object(prior_outcomes)
        or not _object(actual_outcomes)
        or selected in prior_outcomes
    ):
        raise BlockerError("actual selected job predates the idle plan")
    current["outcomes"] = {
        name: value for name, value in actual_outcomes.items() if name != selected
    }
    if current != before:
        raise BlockerError(
            "attempted replacement changed epoch/runtime/keys/grants/broker/preexisting outcomes"
        )


def _journals(module: ModuleType) -> TypeGuard[JournalModule]:
    return callable(getattr(module, "decode_journal", None)) and isinstance(
        getattr(module, "ReceiptEvent", None), type
    )


def _records(module: ModuleType) -> TypeGuard[RecordModule]:
    return callable(getattr(module, "decode_plan", None)) and callable(
        getattr(module, "NativeReceiptStore", None)
    )


def verify_refused_journal(candidate: str, plan_pin: str) -> dict[str, object]:
    archive = STAGING / candidate / "root/upgrade.py"
    # The genuine bootstrap already authenticated this root0700 candidate.
    # Check its exact catalogue again before importing its production decoders.
    successful(
        (
            *_installer(candidate),
            "check",
            "--candidate",
            str(STAGING / candidate),
            "--manifest-sha256",
            candidate,
        ),
        "candidate-after-refusal",
    )
    sys.path.insert(0, str(archive))
    journal_module = importlib.import_module("privilege.packaging.upgrade_journal")
    record_module = importlib.import_module("privilege.packaging.upgrade_records")
    for module in (journal_module, record_module):
        if module.__file__ is None or not module.__file__.startswith(
            str(archive) + "/"
        ):
            raise BlockerError(
                "production upgrade decoder did not load from pinned archive"
            )
    if not _journals(journal_module) or not _records(record_module):
        raise BlockerError("production journal/receipt decoder interface absent")
    journal_bytes = read_root(
        Path("/var/lib/omarchy-privilege/upgrades") / plan_pin / "journal"
    )
    journal = journal_module.decode_journal(journal_bytes)
    if journal.phase.value != "prepared" or journal.ever_acknowledged:
        raise BlockerError("blocked real upgrade advanced its transaction phase")
    plan = record_module.decode_plan(
        read_root(STAGING / "upgrades/main" / plan_pin / "plan", 16384)
    )
    store = record_module.NativeReceiptStore()
    verified: list[dict[str, object]] = []
    operations: list[str] = []
    for event in journal.events:
        if not isinstance(event, journal_module.ReceiptEvent):
            raise BlockerError("blocked upgrade published runtime artifacts")
        receipt = store.read_receipt(plan, plan_pin, event.sha256)
        if (
            receipt.operation != event.operation
            or receipt.operation not in {"inspect", "reconcile"}
            or receipt.before_epoch != 1
            or receipt.after_epoch != 1
        ):
            raise BlockerError("blocked upgrade receipt advanced the native epoch")
        verified.append({"operation": receipt.operation, "sha256": event.sha256})
        operations.append(receipt.operation)
    if sorted(operations) != ["inspect", "reconcile"]:
        raise BlockerError(
            "actual upgrade did not reach native close after verified inventory/reconciliation"
        )
    return {
        "journal_sha256": digest(journal_bytes),
        "phase": journal.phase.value,
        "verified_native_receipts": verified,
    }


def observe(expected: str, nonce: str, network: str) -> None:
    require_guest(nonce, network)
    config = inputs(expected)
    prepared = document(read_root(STATE / "prepared.json", 16384))
    if (
        prepared.get("config_sha256") != expected
        or prepared.get("nonce") != nonce
        or prepared.get("network_sha256") != network
        or prepared.get("accepted") is not False
    ):
        raise BlockerError("actual prepared plan binding differs")
    candidate, plan = (
        _config_pin(config, "candidate_sha256"),
        pin(prepared.get("plan_sha256")),
    )
    if digest(read_root(STAGING / "upgrades/main" / plan / "plan", 16384)) != plan:
        raise BlockerError("actual production plan changed")
    broker = _broker()
    selected: str | None = None
    committed: Outcome | None = None
    deadline = time.monotonic() + 420
    while time.monotonic() < deadline:
        live: list[tuple[str, Outcome]] = []
        for name in outcome_names():
            record = _record(name)
            if record.state == 3:
                enrolled_owner(record)
                try:
                    child_running(record, broker)
                except OSError, BlockerError:
                    continue  # Commit may precede the real child's exec barrier.
                if _record(name) == record:
                    live.append((name, record))
        if len(live) > 1:
            raise BlockerError("more than one actual committed candidate job")
        if live:
            selected, committed = live[0]
            break
        time.sleep(0.1)
    if selected is None or committed is None or committed.child is None:
        raise BlockerError("no actual paired committed sleep120 appeared; no PMNT sent")
    descriptor = os.pidfd_open(committed.child.pid)
    try:
        broker_descriptor = os.pidfd_open(broker[0])
    except BaseException:
        os.close(descriptor)
        raise
    try:
        child_running(committed, broker)
        if (
            _record(selected) != committed
            or not _alive(descriptor)
            or not _alive(broker_descriptor)
        ):
            raise BlockerError("actual job changed before replacement attempt")
        preserved(prepared, selected)
        # The ONE PMNT is an explicit part of attempted replacement. It closes
        # admission/scopes and asks native broker state for the actual count.
        broker_control = (
            "/usr/bin/python3",
            "-B",
            "-I",
            "/usr/libexec/omarchy-privilege/broker-control.py",
        )
        usage = successful((*broker_control, "--help"), "broker-control-capabilities")
        # Captured legacy clients only support the unadorned quiesce command.
        arguments = (*broker_control, "--quiesce") if b"--quiesce" in usage else broker_control
        count_bytes = successful(arguments, "actual-positive-pmnt")
        count = document(count_bytes)
        if (
            set(count) != {"admission_closed", "scopes_closed", "active_committed_jobs"}
            or count["admission_closed"] is not True
            or count["scopes_closed"] is not True
            or type(count["active_committed_jobs"]) is not int
            or count["active_committed_jobs"] != 1
        ):
            raise BlockerError("real broker did not confirm exactly one committed job")
        status, stdout, stderr = command(
            (
                *_installer(candidate),
                "upgrade",
                "--candidate-sha256",
                candidate,
                "--plan-sha256",
                plan,
                "--machine",
                "main",
            ),
            "actual-upgrade-refusal",
        )
        if status == 0 or b"native guard refused the requested operation" not in stderr:
            raise BlockerError(
                "actual upgrade did not refuse at its native replacement boundary"
            )
        journal = verify_refused_journal(candidate, plan)
        child_running(committed, broker)
        if (
            not _alive(descriptor)
            or not _alive(broker_descriptor)
            or _record(selected) != committed
        ):
            raise BlockerError(
                "actual upgrade interrupted or changed committed execution"
            )
        preserved(prepared, selected)
        if (
            Path("/var/lib/omarchy-privilege/upgrades") / plan / "native/current/close"
        ).exists():
            raise BlockerError("blocked native close published a success pointer")
        actual_inventory = successful(
            (
                *_installer(candidate),
                "upgrade-check",
                "--candidate-sha256",
                candidate,
                "--machine",
                "main",
            ),
            "inventory-after-refusal",
        )
        if actual_inventory != read_root(STATE / "commands/inventory-before.stdout"):
            raise BlockerError("blocked upgrade changed actual runtime artifacts")
        publish(
            STATE / "refusal.json",
            {
                "accepted": False,
                "request_id": committed.request_id.hex(),
                "plan_sha256": plan,
                "actual_positive_count": count,
                "pmnt_closes_admission": True,
                "upgrade_exit": status,
                "actual_journal": journal,
                "upgrade_stdout_sha256": digest(stdout),
                "upgrade_stderr_sha256": digest(stderr),
                "child_pid": committed.child.pid,
                "child_start": committed.child.start,
            },
        )
        print(
            canonical(
                {
                    "accepted": False,
                    "blocker": "actual-upgrade-refused-live-job",
                    "request_id": committed.request_id.hex(),
                    "actual_positive_count": count,
                    "upgrade_exit": status,
                }
            ).decode(),
            end="",
            flush=True,
        )
        deadline = time.monotonic() + 150
        child_dead_since: float | None = None
        while time.monotonic() < deadline:
            terminal = _record(selected)
            if (
                terminal.state == 4
                and terminal.code == 0
                and terminal.owner == committed.owner
                and terminal.request_id == committed.request_id
                and terminal.boot == committed.boot
                and terminal.child is None
            ):
                if _alive(descriptor):
                    raise BlockerError(
                        "terminal exit record published while same child is alive"
                    )
                preserved(prepared, selected)
                publish(
                    STATE / "terminal.json",
                    {
                        "accepted": False,
                        "request_id": terminal.request_id.hex(),
                        "state": "exited",
                        "code": 0,
                        "actual_outcome_sha256": digest(
                            read_root(OUTCOMES / selected, 8192)
                        ),
                        "laptop_cli_exit_confirmation": "root-controller-must-match-real-laptop-log",
                    },
                )
                print(
                    canonical(
                        {
                            "accepted": False,
                            "blocker": "actual-job-durable-exit0",
                            "request_id": terminal.request_id.hex(),
                            "laptop_cli_exit_confirmation": "root-controller-must-match-real-laptop-log",
                        }
                    ).decode(),
                    end="",
                    flush=True,
                )
                report = {
                    "version": 1,
                    "kind": "actual-paired-positive-blocker",
                    "accepted": False,
                    "config_sha256": expected,
                    "source_sha256": config["source_sha256"],
                    "nonce": nonce,
                    "network_sha256": network,
                    "candidate_sha256": candidate,
                    "plan_sha256": plan,
                    "request_id": terminal.request_id.hex(),
                    "inventory": prepared["inventory"],
                    "policy_preparation": prepared["policy_preparation"],
                    "refusal": document(read_root(STATE / "refusal.json", 65536)),
                    "terminal": document(read_root(STATE / "terminal.json", 8192)),
                }
                encoded = canonical(report)
                if len(encoded) > 128 * 1024:
                    raise BlockerError("actual report exceeds bounded serial frame")
                print(
                    "OMARCHY_UPGRADE_BLOCKER_REPORT "
                    + base64.b64encode(encoded).decode("ascii"),
                    flush=True,
                )
                return
            if terminal != committed:
                raise BlockerError("actual job ended without matching durable exit0")
            if not _alive(descriptor):
                if child_dead_since is None:
                    child_dead_since = time.monotonic()
                elif time.monotonic() - child_dead_since > 5:
                    raise BlockerError("dead child lacks matching durable exit0")
            time.sleep(0.1)
        raise BlockerError(
            "actual committed job did not produce matching durable exit0"
        )
    finally:
        os.close(descriptor)
        os.close(broker_descriptor)


def window(expected: str, nonce: str, network: str) -> None:
    """Observe the real job while retaining and reaping only our fixed hold helper."""
    require_guest(nonce, network)
    inputs(expected)
    helper = Path(
        "/usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-release.py"
    )
    read_root(helper)
    child = subprocess.Popen(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(helper),
            "hold-guest",
            "main",
            nonce,
            network,
        ),
        stdin=subprocess.DEVNULL,
        env={},
    )
    reap_hold_after_observation(child, lambda: observe(expected, nonce, network))


def reap_hold_after_observation(
    child: subprocess.Popen[bytes], observation: Callable[[], None]
) -> None:
    """Own only the fixed hold child; observing a job never makes it our child."""
    deadline = time.monotonic() + 650
    try:
        observation()
        status = child.wait(timeout=max(0.1, deadline - time.monotonic()))
        if status != 0:
            raise BlockerError("actual native observation hold failed")
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def main() -> int:
    os.umask(0o077)
    try:
        match sys.argv[1:]:
            case ["window", expected, nonce, network]:
                window(pin(expected), pin(nonce), pin(network))
            case ["prepare", expected, nonce, network]:
                prepare(pin(expected), pin(nonce), pin(network))
            case ["observe", expected, nonce, network]:
                observe(pin(expected), pin(nonce), pin(network))
            case _:
                return 64
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("pair blocker: " + str(error), file=sys.stderr, flush=True)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
