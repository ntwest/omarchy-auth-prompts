"""Real disposable-pair identities, public exchange and inactive enrollment plans."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from threading import Thread
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable, Generator, Mapping
    from types import ModuleType
    from typing import TypeGuard

    from privilege_enrollment_builder import EnrollmentBundle

Role = Literal["main", "laptop"]
Label = Literal["0406", "0407"]
_STATE = Path("/var/lib/omarchy-privilege-lab-pair")
_STAGING = Path("/var/lib/omarchy-privilege-staging")
_SEED = Path("/run/omarchy-privilege-lab-pair-seed")
_DROP = Path("/home/ntw/.local/state/omarchy-privilege-lab-pair")
_SSH = Path("/etc/ssh/omarchy-privilege-lab-pair")
_HELPER = Path(
    "/usr/local/libexec/omarchy-privilege-lab-pair/upgrade-pair-enrollment.py"
)
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_HOSTNAME = {"main": "omarchy-main", "laptop": "omarchy-legion-laptop"}
_ADDRESS = {"main": "192.0.2.1", "laptop": "192.0.2.2"}
_ED = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_SK = b"\x00\x00\x00\x1ask-ssh-ed25519@openssh.com\x00\x00\x00\x20"
_APP = b"\x00\x00\x00\x07ssh:ntw"
_LEGACY_INSTALLER_SHA256 = (
    "71b06cb20e2256dbd942908944d6c74014ded0e920aa0e5ef9d043cafd162c3c"
)
_LEGACY_PREPARER_SHA256 = (
    "f4d4b876a11d9306c0f8f07a16fb611165f626e9e5d5cd40662154a952fbb12a"
)


class EnrollmentError(ValueError):
    """Guest state cannot establish this exact inactive pair enrollment."""


@dataclass(frozen=True)
class OwnerPublic:
    label: Label
    public_key: str
    fingerprint: str


@dataclass(frozen=True)
class PublicFacts:
    role: Role
    nonce: str
    broker_public_key: str
    ssh_host_public_key: str
    transport_public_key: str
    owner_keys: tuple[OwnerPublic, ...]


class _PairGuard(Protocol):
    def check_guest(self, role: Role, nonce: str, expected: str) -> str: ...


class _LegacyConverter(Protocol):
    def legacy_plan(
        self, candidate: str, original: str, *, guest_guard: Callable[[], None] = ...
    ) -> str: ...


def _pair_interface(module: ModuleType) -> TypeGuard[_PairGuard]:
    return callable(getattr(module, "check_guest", None))


def _legacy_interface(module: ModuleType) -> TypeGuard[_LegacyConverter]:
    return callable(getattr(module, "legacy_plan", None))


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _role(value: str) -> Role:
    if value == "main":
        return "main"
    if value == "laptop":
        return "laptop"
    raise EnrollmentError("invalid pair role")


def _sha(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def _pin(value: str) -> str:
    if _HASH.fullmatch(value) is None:
        raise EnrollmentError("invalid pair digest")
    return value


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise EnrollmentError("duplicate pair JSON field")
        result[key] = value
    return result


def _document(encoded: bytes, fields: set[str]) -> dict[str, object]:
    if not 1 <= len(encoded) <= 32768:
        raise EnrollmentError("pair document is oversized or empty")
    value: object = json.loads(encoded, object_pairs_hook=_unique)
    if not _object(value) or set(value) != fields or canonical(value) != encoded:
        raise EnrollmentError("pair document is not canonical or has unknown fields")
    return value


def _safe_path(path: Path) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(parent.is_symlink() for parent in (path, *path.parents))
    ):
        raise EnrollmentError("unsafe pair path")


def read_regular(
    path: Path, *, uid: int = 0, private: bool = False, limit: int = 32768
) -> bytes:
    _safe_path(path)
    descriptor = os.open(
        path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != uid
            or before.st_nlink != 1
            or before.st_mode & 0o022
            or (private and stat.S_IMODE(before.st_mode) != 0o600)
        ):
            raise EnrollmentError("unsafe pair file metadata")
        encoded = os.read(descriptor, limit + 1)
        after = os.fstat(descriptor)
        if (
            len(encoded) > limit
            or len(encoded) != before.st_size
            or (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
        ):
            raise EnrollmentError("pair file is oversized or changed")
        return encoded
    finally:
        os.close(descriptor)


def _directory(path: Path, *, uid: int = 0, mode: int = 0o700) -> None:
    _safe_path(path)
    created = False
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        created = True
    except FileExistsError:
        pass
    directory = os.open(
        path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    try:
        details = os.fstat(directory)
        if details.st_uid != uid:
            raise EnrollmentError("pair directory ownership or mode differs")
        # The guest deliberately uses umask077. Only a directory created by
        # this call may receive its exact requested mode; existing paths refuse.
        if created:
            os.fchmod(directory, mode)
            details = os.fstat(directory)
        if stat.S_IMODE(details.st_mode) != mode:
            raise EnrollmentError("pair directory ownership or mode differs")
        marker = path / ".nobackup"
        if not marker.exists():
            descriptor = os.open(
                ".nobackup",
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                0o600,
                dir_fd=directory,
            )
            os.close(descriptor)
    finally:
        os.close(directory)


def write_initial(path: Path, encoded: bytes, *, mode: int = 0o600) -> None:
    _safe_path(path)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, mode
    )
    try:
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(encoded)
            stream.flush()
            # Exclusive creation starts private under umask077; publish only
            # this new file's exact requested permissions through its held FD.
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def _load(name: str) -> ModuleType:
    path = Path(__file__).with_name(name)
    read_regular(path, limit=1024 * 1024)
    spec = importlib.util.spec_from_file_location(
        "pair_" + name.replace("-", "_"), path
    )
    if spec is None or spec.loader is None:
        raise EnrollmentError("pair dependency cannot load")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def require_guest(role: Role, nonce: str, network_sha256: str) -> None:
    _pin(nonce)
    _pin(network_sha256)
    module = _load("upgrade-pair.py")
    if not _pair_interface(module):
        raise EnrollmentError("pair guard interface differs")
    module.check_guest(role, nonce, network_sha256)
    if Path("/proc/sys/kernel/hostname").read_text().strip() != _HOSTNAME[role]:
        raise EnrollmentError("pair hostname differs")


def _libraries(candidate: str) -> None:
    _pin(candidate)
    manifest = read_regular(_STAGING / candidate / "manifest.json", limit=1024 * 1024)
    if _sha(manifest) != candidate:
        raise EnrollmentError("staged candidate manifest differs")
    value: object = json.loads(manifest, object_pairs_hook=_unique)
    if not _object(value) or not _object(value.get("artifacts")):
        raise EnrollmentError("staged candidate has no artifact table")
    artifacts = value["artifacts"]
    if not _object(artifacts):
        raise EnrollmentError("staged candidate artifacts differ")
    record = artifacts.get("root_lifecycle_executor")
    if (
        not _object(record)
        or record.get("path") != "root/install-root.py"
        or record.get("sha256")
        != _sha(
            read_regular(
                _STAGING / candidate / "root/install-root.py", limit=1024 * 1024
            )
        )
    ):
        raise EnrollmentError("staged installer differs from candidate")
    _command(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(_STAGING / candidate / "root/install-root.py"),
            "check",
            "--candidate",
            str(_STAGING / candidate),
            "--manifest-sha256",
            candidate,
        ),
        timeout=120,
    )
    sys.path.insert(0, str(_STAGING / candidate / "user/lib"))


@contextmanager
def _ssh_stderr() -> Generator[tuple[int, bytearray]]:
    """Drain SSH stderr, retaining at most4096 bytes and never its input payload."""
    reader, writer = os.pipe2(os.O_CLOEXEC)
    captured = bytearray()

    def drain() -> None:
        with os.fdopen(reader, "rb", buffering=0) as stream:
            while chunk := stream.read(4096):
                captured.extend(chunk[: max(0, 4096 - len(captured))])

    thread = Thread(target=drain, daemon=True)
    try:
        thread.start()
    except BaseException:
        os.close(reader)
        os.close(writer)
        raise
    try:
        yield writer, captured
    finally:
        os.close(writer)
        thread.join(timeout=5)
        if thread.is_alive():
            raise EnrollmentError("SSH diagnostic stream did not close")


def _ssh_failure(captured: bytearray, status: int | None) -> None:
    print(
        "OMARCHY_UPGRADE_SSH_FAILURE "
        + canonical(
            {
                "accepted": False,
                "exit": status,
                "stderr_base64": base64.b64encode(captured).decode("ascii"),
            }
        )
        .decode("ascii")
        .strip(),
        file=sys.stderr,
        flush=True,
    )


def _command(
    arguments: tuple[str, ...], *, data: bytes | None = None, timeout: int = 30
) -> bytes:
    ssh = arguments[0] == "/usr/bin/ssh"
    captured = bytearray()
    diagnostics = _ssh_stderr() if ssh else nullcontext((subprocess.DEVNULL, captured))
    try:
        with diagnostics as (destination, captured):
            result = subprocess.run(
                arguments,
                input=data,
                check=False,
                stdout=subprocess.PIPE,
                stderr=destination,
                env={"PATH": "/usr/bin:/bin"},
                timeout=timeout,
            )
    except subprocess.SubprocessError:
        if ssh:
            _ssh_failure(captured, None)
        raise
    if ssh and result.returncode != 0:
        _ssh_failure(captured, result.returncode)
    if result.returncode != 0 or len(result.stdout) > 32768:
        raise EnrollmentError(
            "fixed guest command "
            + Path(arguments[0]).name
            + " failed with exit "
            + str(result.returncode)
        )
    return result.stdout


def derive_public(path: Path) -> str:
    fields = (
        _command(("/usr/bin/ssh-keygen", "-y", "-f", str(path))).decode("ascii").split()
    )
    if len(fields) < 2:
        raise EnrollmentError("guest key has no public identity")
    return " ".join(fields[:2])


def _public(value: object, *, security_key: bool = False) -> str:
    if not isinstance(value, str) or len(value) > 1024 or len(value.split(" ")) != 2:
        raise EnrollmentError("invalid pair public key")
    kind, encoded = value.split(" ")
    raw = base64.b64decode(encoded, validate=True)
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise EnrollmentError("noncanonical pair public key")
    if security_key:
        if (
            kind != "sk-ssh-ed25519@openssh.com"
            or len(raw) != len(_SK) + 32 + len(_APP)
            or not raw.startswith(_SK)
            or not raw.endswith(_APP)
        ):
            raise EnrollmentError(
                "owner key must be Ed25519-SK with application ssh:ntw"
            )
    elif kind != "ssh-ed25519" or len(raw) != len(_ED) + 32 or not raw.startswith(_ED):
        raise EnrollmentError("pair software key must be Ed25519")
    return value


def _fingerprint(public: str) -> str:
    raw = base64.b64decode(public.split(" ")[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")


def encode_facts(facts: PublicFacts) -> bytes:
    return canonical(
        {
            "version": 1,
            "kind": "upgrade-pair-public-facts",
            "accepted": False,
            "role": facts.role,
            "nonce": facts.nonce,
            "broker_public_key": facts.broker_public_key,
            "ssh_host_public_key": facts.ssh_host_public_key,
            "transport_public_key": facts.transport_public_key,
            "owner_keys": [
                {
                    "label": key.label,
                    "public_key": key.public_key,
                    "fingerprint": key.fingerprint,
                }
                for key in facts.owner_keys
            ],
        }
    )


def decode_facts(encoded: bytes, *, role: Role, nonce: str) -> PublicFacts:
    value = _document(
        encoded,
        {
            "version",
            "kind",
            "accepted",
            "role",
            "nonce",
            "broker_public_key",
            "ssh_host_public_key",
            "transport_public_key",
            "owner_keys",
        },
    )
    if (
        type(value["version"]) is not int
        or value["version"] != 1
        or value["kind"] != "upgrade-pair-public-facts"
        or value["accepted"] is not False
        or value["role"] != role
        or value["nonce"] != _pin(nonce)
    ):
        raise EnrollmentError("pair public facts binding differs")
    keys = value["owner_keys"]
    if not _array(keys) or len(keys) != (2 if role == "laptop" else 0):
        raise EnrollmentError("owner keys must originate on the laptop guest")
    owners: list[OwnerPublic] = []
    for label, key in zip(("0406", "0407")[: len(keys)], keys, strict=True):
        if (
            not _object(key)
            or set(key) != {"label", "public_key", "fingerprint"}
            or key["label"] != label
        ):
            raise EnrollmentError("owner labels differ")
        public = _public(key["public_key"], security_key=True)
        fingerprint = _fingerprint(public)
        if key["fingerprint"] != fingerprint:
            raise EnrollmentError("owner fingerprint differs")
        owners.append(OwnerPublic(label, public, fingerprint))
    if len({key.public_key for key in owners}) != len(owners):
        raise EnrollmentError("owner keys must be distinct")
    broker = _public(value["broker_public_key"])
    host = _public(value["ssh_host_public_key"])
    transport = _public(value["transport_public_key"])
    if len({broker, host, transport}) != 3:
        raise EnrollmentError("guest identities must use distinct keys")
    return PublicFacts(role, nonce, broker, host, transport, tuple(owners))


def _facts(role: Role, nonce: str, pin: str) -> PublicFacts:
    encoded = read_regular(_SEED / (role + "-public.json"))
    if _sha(encoded) != _pin(pin):
        raise EnrollmentError("peer public facts digest differs")
    return decode_facts(encoded, role=role, nonce=nonce)


def _binding(role: Role, nonce: str) -> bytes:
    return canonical({"version": 1, "role": role, "nonce": _pin(nonce)})


def _require_binding(role: Role, nonce: str) -> None:
    if read_regular(_STATE / "identity-binding.json", private=True) != _binding(
        role, nonce
    ):
        raise EnrollmentError("guest private identities belong to another role or pair")


def initialize(role: Role, nonce: str, network_sha256: str) -> None:
    require_guest(role, nonce, network_sha256)
    _directory(_STATE)
    binding = _STATE / "identity-binding.json"
    if binding.exists():
        _require_binding(role, nonce)
    else:
        write_initial(binding, _binding(role, nonce))
    _directory(_STATE / "identity")
    for name in ("broker_ed25519", "ssh_host_ed25519", "transport_ed25519"):
        path = _STATE / "identity" / name
        if path.exists():
            read_regular(path, private=True)
            _public(derive_public(path))
        else:
            _command(
                (
                    "/usr/bin/ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "",
                    "-f",
                    str(path),
                )
            )
            path.chmod(0o600)
            _public(derive_public(path))


def owner_handle(path: Path, key: OwnerPublic, *, uid: int) -> bytes:
    encoded = read_regular(path, uid=uid, private=True, limit=16384)
    if derive_public(path) != key.public_key:
        raise EnrollmentError("actual owner handle differs from its public pin")
    from seat_policy import KeyPin

    if (
        KeyPin(path, key.label, key.public_key, key.fingerprint).validate_handle()
        != encoded
    ):
        raise EnrollmentError("owner handle changed during validation")
    return encoded


def publish_facts(role: Role, nonce: str, network_sha256: str, candidate: str) -> bytes:
    require_guest(role, nonce, network_sha256)
    _require_binding(role, nonce)
    _libraries(candidate)
    owners: list[OwnerPublic] = []
    if role == "laptop":
        for label in ("0406", "0407"):
            path = Path("/home/ntw/.ssh/id_ed25519_sk_ntw_" + label)
            public = _public(derive_public(path), security_key=True)
            key = OwnerPublic(label, public, _fingerprint(public))
            owner_handle(path, key, uid=1000)
            owners.append(key)
    facts = PublicFacts(
        role,
        nonce,
        derive_public(_STATE / "identity/broker_ed25519"),
        derive_public(_STATE / "identity/ssh_host_ed25519"),
        derive_public(_STATE / "identity/transport_ed25519"),
        tuple(owners),
    )
    encoded = encode_facts(facts)
    decode_facts(encoded, role=role, nonce=nonce)
    return encoded


def render_bundle(
    local: PublicFacts,
    main: PublicFacts,
    laptop: PublicFacts,
    *,
    profile_id: bytes,
    boot_sha256: bytes,
    generation: int = 1,
) -> EnrollmentBundle:
    from privilege_enrollment_builder import (
        EnrollmentRenderRequest,
        MachinePublicFacts,
        OwnerSecurityKey,
        RouteDefinition,
        VerifiedProfile,
        render_enrollment,
    )

    if (
        main.role != "main"
        or laptop.role != "laptop"
        or local.role not in {"main", "laptop"}
        or main.nonce != laptop.nonce
        or local != (main if local.role == "main" else laptop)
        or generation != 1
    ):
        raise EnrollmentError("initial pair topology or generation differs")
    decode_facts(encode_facts(main), role="main", nonce=main.nonce)
    decode_facts(encode_facts(laptop), role="laptop", nonce=main.nonce)
    if {main.broker_public_key, main.ssh_host_public_key, main.transport_public_key} & {
        laptop.broker_public_key,
        laptop.ssh_host_public_key,
        laptop.transport_public_key,
    }:
        raise EnrollmentError("paired guests must retain distinct private identities")
    return render_enrollment(
        EnrollmentRenderRequest(
            local_machine=local.role,
            machines=(
                MachinePublicFacts(
                    "main",
                    _HOSTNAME["main"],
                    base64.b64decode(main.broker_public_key.split()[1], validate=True),
                ),
                MachinePublicFacts(
                    "laptop",
                    _HOSTNAME["laptop"],
                    base64.b64decode(
                        laptop.broker_public_key.split()[1], validate=True
                    ),
                ),
            ),
            owner_keys=tuple(
                OwnerSecurityKey(key.label, key.public_key, key.fingerprint)
                for key in laptop.owner_keys
            ),
            routes=(
                RouteDefinition(
                    requester="main",
                    target="main",
                    seat="laptop",
                    address=_ADDRESS["main"],
                    port=22,
                    server_host_public_key=main.ssh_host_public_key,
                    identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
                    identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
                ),
            ),
            profile=VerifiedProfile(
                profile_id=profile_id, boot_sha256=boot_sha256, generation=generation
            ),
        )
    )


def parse_native_profile(
    encoded: bytes,
    expected: dict[str, object],
    source: str,
    *,
    expected_state: Literal["verified", "inspected"] = "inspected",
) -> bytes:
    """Bind real native profile output without activating or authorizing admission."""
    if len(encoded) > 1024 or not encoded.endswith(b"\n") or encoded.count(b"\n") != 1:
        raise EnrollmentError("invalid native profile output")
    ordered = (
        "profile",
        "profile_id",
        "source_tree_sha256",
        "image_sha256",
        "verity_sha256",
    )
    parts = encoded.decode("ascii").removesuffix("\n").split(" ")
    if len(parts) != len(ordered):
        raise EnrollmentError("invalid native profile field count")
    values: dict[str, str] = {}
    for name, part in zip(ordered, parts, strict=True):
        key, separator, value = part.partition("=")
        if key != name or not separator:
            raise EnrollmentError("native profile fields differ")
        values[key] = value
    if (
        values["profile"] != expected_state
        or expected.get("profile") not in {"verified", "inspected"}
        or values["source_tree_sha256"] != _pin(source)
    ):
        raise EnrollmentError("native profile status or source differs")
    for key in ordered[1:]:
        if (
            values[key] != expected.get(key)
            or re.fullmatch(
                r"[0-9a-f]{128}" if key == "profile_id" else r"[0-9a-f]{64}",
                values[key],
            )
            is None
        ):
            raise EnrollmentError("actual native image measurement differs")
    return bytes.fromhex(values["profile_id"])


def enrollment_profile_operation(
    manifest: bytes, *, legacy: bool
) -> tuple[Literal["inspect", "inspect-image"], Literal["verified", "inspected"]]:
    """Legacy conversion is usable only with the exact captured old installer."""
    value: object = json.loads(manifest, object_pairs_hook=_unique)
    if not _object(value):
        raise EnrollmentError("candidate manifest differs")
    artifacts = value.get("artifacts")
    if not _object(artifacts):
        raise EnrollmentError("candidate artifact table differs")
    for role, path, legacy_pin in (
        ("root_lifecycle_executor", "root/install-root.py", _LEGACY_INSTALLER_SHA256),
        (
            "policy_image_preparer",
            "native/policy-image-preparer",
            _LEGACY_PREPARER_SHA256,
        ),
    ):
        record = artifacts.get(role)
        if not _object(record) or record.get("path") != path:
            raise EnrollmentError("candidate enrollment tool path differs")
        digest = record.get("sha256")
        if not isinstance(digest, str):
            raise EnrollmentError("candidate enrollment tool digest missing")
        _pin(digest)
        if legacy and digest != legacy_pin:
            raise EnrollmentError(
                "legacy mode requires the pinned captured legacy candidate, not the current candidate"
            )
        if not legacy and role == "root_lifecycle_executor" and digest == legacy_pin:
            raise EnrollmentError("current enrollment requires the current candidate")
    return ("inspect", "verified") if legacy else ("inspect-image", "inspected")


def encode_initial_plan(
    candidate: str,
    source: str,
    review: str,
    inputs: Mapping[str, bytes],
    bootstrap: bytes,
) -> bytes:
    if (
        set(inputs)
        != {
            "public-enrollment-v2.json",
            "administrator-enrollment-v1",
            "root-policy-v1.json",
            "seat-inbox-v1.json",
            "owner-0406",
            "owner-0407",
        }
        or not bootstrap
    ):
        raise EnrollmentError("initial enrollment inputs differ")
    return canonical(
        {
            "version": 1,
            "operation": "initial-enrollment",
            "candidate_sha256": _pin(candidate),
            "profile_source_sha256": _pin(source),
            "profile_review_sha256": _pin(review),
            "public_enrollment_sha256": _sha(inputs["public-enrollment-v2.json"]),
            "administrator_enrollment_sha256": _sha(
                inputs["administrator-enrollment-v1"]
            ),
            "root_policy_sha256": _sha(inputs["root-policy-v1.json"]),
            "seat_inbox_configuration_sha256": _sha(inputs["seat-inbox-v1.json"]),
            "bootstrap_private_key_sha256": _sha(bootstrap),
            "owner_handles": {
                label: _sha(inputs["owner-" + label]) for label in ("0406", "0407")
            },
        }
    )


def materialize(
    role: Role,
    nonce: str,
    network_sha256: str,
    candidate: str,
    source: str,
    review: str,
    main_pin: str,
    laptop_pin: str,
    *,
    legacy: bool = False,
    enroll: bool = False,
) -> str:
    require_guest(role, nonce, network_sha256)
    _require_binding(role, nonce)
    _libraries(candidate)
    if legacy and role != "main":
        raise EnrollmentError("legacy adoption belongs only to main")
    operation, measured_state = enrollment_profile_operation(
        read_regular(_STAGING / candidate / "manifest.json", limit=1024 * 1024),
        legacy=legacy,
    )
    main, laptop = _facts("main", nonce, main_pin), _facts("laptop", nonce, laptop_pin)
    local = main if role == "main" else laptop
    for name, expected in (
        ("broker_ed25519", local.broker_public_key),
        ("ssh_host_ed25519", local.ssh_host_public_key),
        ("transport_ed25519", local.transport_public_key),
    ):
        if derive_public(_STATE / "identity" / name) != expected:
            raise EnrollmentError(
                "local private identity differs from exchanged public facts"
            )
    profile = _STAGING / "profiles" / role / (_pin(source) + "-" + _pin(review))
    manifest = read_regular(profile / "manifest.json", limit=1024 * 1024)
    value: object = json.loads(manifest, object_pairs_hook=_unique)
    if (
        not _object(value)
        or value.get("source_tree_sha256") != source
        or value.get("review_sha256") != review
    ):
        raise EnrollmentError("local profile source or review differs")
    profile_values = value.get("profile")
    if not _object(profile_values):
        raise EnrollmentError("local native profile is absent")
    measured = _command(
        (
            str(_STAGING / candidate / "native/policy-image-preparer"),
            operation,
            str(profile / "policy.squashfs"),
            str(profile / "policy.enrollment"),
            str(profile / "policy.review"),
        )
    )
    profile_id = parse_native_profile(
        measured, profile_values, source, expected_state=measured_state
    )
    boot = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).digest()
    bundle = render_bundle(local, main, laptop, profile_id=profile_id, boot_sha256=boot)
    owners: dict[str, bytes] = {}
    for key in laptop.owner_keys:
        path = (
            Path("/home/ntw/.ssh/id_ed25519_sk_ntw_" + key.label)
            if role == "laptop"
            else _DROP / ("owner-" + key.label)
        )
        owners[key.label] = owner_handle(path, key, uid=1000)
    bootstrap = _STAGING / "bootstrap" / role
    _directory(bootstrap)
    write_initial(
        bootstrap / "broker_ed25519",
        read_regular(_STATE / "identity/broker_ed25519", private=True),
    )
    inputs = {
        "public-enrollment-v2.json": bundle.public_enrollment.contents,
        "administrator-enrollment-v1": bundle.administrator_enrollment.contents,
        "root-policy-v1.json": bundle.root_policy.contents,
        "seat-inbox-v1.json": bundle.seat_inbox_configuration.contents,
        "owner-0406": owners["0406"],
        "owner-0407": owners["0407"],
    }
    plan = encode_initial_plan(
        candidate,
        source,
        review,
        inputs,
        read_regular(bootstrap / "broker_ed25519", private=True),
    )
    pin = _sha(plan)
    directory = _STAGING / "enrollment" / role / pin
    _directory(directory)
    for name, contents in inputs.items():
        write_initial(directory / name, contents)
    write_initial(directory / "plan.json", plan)
    if legacy:
        if role != "main":
            raise EnrollmentError("legacy adoption belongs only to main")
        module = _load("upgrade-fixture.py")
        if not _legacy_interface(module):
            raise EnrollmentError("legacy converter interface differs")
        pin = module.legacy_plan(
            candidate,
            pin,
            guest_guard=lambda: require_guest(role, nonce, network_sha256),
        )
    if enroll:
        _command(
            (
                "/usr/bin/python3",
                "-B",
                "-I",
                str(_STAGING / candidate / "root/install-root.py"),
                "enroll",
                "--candidate-sha256",
                candidate,
                "--plan-sha256",
                pin,
                "--machine",
                role,
            ),
            timeout=120,
        )
    return pin


def configure_ssh(
    role: Role, nonce: str, network_sha256: str, main_pin: str, laptop_pin: str
) -> Path:
    require_guest(role, nonce, network_sha256)
    _require_binding(role, nonce)
    main, laptop = _facts("main", nonce, main_pin), _facts("laptop", nonce, laptop_pin)
    local = main if role == "main" else laptop
    if derive_public(_STATE / "identity/ssh_host_ed25519") != local.ssh_host_public_key:
        raise EnrollmentError("local SSH host private key differs")
    _directory(_SSH, mode=0o755)
    # Only the isolated account is unlocked; all SSH password methods remain disabled.
    _command(("/usr/bin/usermod", "--password", "*", "ntw"))
    transport = (
        laptop.transport_public_key if role == "main" else main.transport_public_key
    )
    lines = (
        [
            'restrict,command="/usr/bin/python3 -B -I '
            + str(_HELPER)
            + ' receive-handles" '
            + transport
        ]
        if role == "main"
        else []
    )
    lines.extend(
        "restrict,verify-required " + key.public_key for key in laptop.owner_keys
    )
    write_initial(
        _SSH / "authorized_keys", ("\n".join(lines) + "\n").encode("ascii"), mode=0o644
    )
    write_initial(
        _SSH / "receive.json",
        canonical(
            {
                "version": 1,
                "role": role,
                "nonce": nonce,
                "laptop_facts": json.loads(encode_facts(laptop)),
            }
        ),
        mode=0o644,
    )
    peer = main if role == "laptop" else laptop
    write_initial(
        _STATE / "known_hosts",
        (_ADDRESS[peer.role] + " " + peer.ssh_host_public_key + "\n").encode("ascii"),
    )
    # sshd reads authorized keys as the account; the rest stays in root-only staging.
    host_key = _SSH / "ssh_host_ed25519"
    write_initial(
        host_key, read_regular(_STATE / "identity/ssh_host_ed25519", private=True)
    )
    config = (
        "Port 22\nListenAddress "
        + _ADDRESS[role]
        + "\nHostKey "
        + str(host_key)
        + "\nPidFile /run/omarchy-privilege-lab-pair-sshd.pid\nAuthorizedKeysFile "
        + str(_SSH / "authorized_keys")
        + "\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nAllowUsers ntw\nUsePAM yes\nStrictModes yes\nAllowAgentForwarding no\nAllowTcpForwarding no\nX11Forwarding no\nPermitTunnel no\n"
    )
    write_initial(_SSH / "sshd_config", config.encode("ascii"))
    return _SSH / "sshd_config"


def transfer_handles(
    nonce: str, network_sha256: str, candidate: str, main_pin: str, laptop_pin: str
) -> None:
    require_guest("laptop", nonce, network_sha256)
    _require_binding("laptop", nonce)
    _libraries(candidate)
    main, laptop = _facts("main", nonce, main_pin), _facts("laptop", nonce, laptop_pin)
    if (
        derive_public(_STATE / "identity/transport_ed25519")
        != laptop.transport_public_key
    ):
        raise EnrollmentError("local transfer private key differs")
    known = (_ADDRESS["main"] + " " + main.ssh_host_public_key + "\n").encode("ascii")
    if read_regular(_STATE / "known_hosts", private=True) != known:
        raise EnrollmentError("transfer host pin differs")
    payload = canonical(
        {
            "version": 1,
            "nonce": nonce,
            "handles": [
                {
                    "label": key.label,
                    "contents": base64.b64encode(
                        owner_handle(
                            Path("/home/ntw/.ssh/id_ed25519_sk_ntw_" + key.label),
                            key,
                            uid=1000,
                        )
                    ).decode("ascii"),
                }
                for key in laptop.owner_keys
            ],
        }
    )
    reply = _command(
        (
            "/usr/bin/ssh",
            "-F",
            "/dev/null",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=" + str(_STATE / "known_hosts"),
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ControlPath=none",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "-o",
            "ConnectTimeout=5",
            "-i",
            str(_STATE / "identity/transport_ed25519"),
            "ntw@" + _ADDRESS["main"],
            "receive-handles",
        ),
        data=payload,
    )
    if reply != b"owner-handles=received\n":
        raise EnrollmentError("guest handle transfer acknowledgement differs")


def receive_handles() -> None:
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
    ):
        raise EnrollmentError("handle receiver requires the disposable guest account")
    value = _document(
        read_regular(_SSH / "receive.json"),
        {"version", "role", "nonce", "laptop_facts"},
    )
    nonce = value["nonce"]
    if (
        type(value["version"]) is not int
        or value["version"] != 1
        or value["role"] != "main"
        or not isinstance(nonce, str)
    ):
        raise EnrollmentError("handle receiver configuration differs")
    facts = decode_facts(canonical(value["laptop_facts"]), role="laptop", nonce=nonce)
    payload = _document(sys.stdin.buffer.read(32769), {"version", "nonce", "handles"})
    handles = payload["handles"]
    if (
        type(payload["version"]) is not int
        or payload["version"] != 1
        or payload["nonce"] != nonce
        or not _array(handles)
        or len(handles) != 2
    ):
        raise EnrollmentError("handle transfer binding differs")
    _directory(_DROP, uid=1000)
    for key, item in zip(facts.owner_keys, handles, strict=True):
        if (
            not _object(item)
            or set(item) != {"label", "contents"}
            or item["label"] != key.label
            or not isinstance(item["contents"], str)
        ):
            raise EnrollmentError("handle transfer fields differ")
        encoded = base64.b64decode(item["contents"], validate=True)
        if not 1 <= len(encoded) <= 16384:
            raise EnrollmentError("handle transfer is oversized")
        write_initial(_DROP / ("owner-" + key.label), encoded)
    print("owner-handles=received")


def main() -> int:
    try:
        match sys.argv[1:]:
            case ["initialize", role, nonce, network]:
                initialize(_role(role), nonce, network)
            case ["public-facts", role, nonce, network, candidate]:
                sys.stdout.buffer.write(
                    publish_facts(_role(role), nonce, network, candidate)
                )
            case ["configure-ssh", role, nonce, network, main_pin, laptop_pin]:
                print(configure_ssh(_role(role), nonce, network, main_pin, laptop_pin))
            case ["transfer-handles", nonce, network, candidate, main_pin, laptop_pin]:
                transfer_handles(nonce, network, candidate, main_pin, laptop_pin)
            case ["receive-handles"]:
                receive_handles()
            case [
                "materialize",
                role,
                nonce,
                network,
                candidate,
                source,
                review,
                main_pin,
                laptop_pin,
                mode,
            ]:
                if mode not in {"current", "legacy", "current-enroll", "legacy-enroll"}:
                    raise EnrollmentError("invalid initial enrollment mode")
                print(
                    materialize(
                        _role(role),
                        nonce,
                        network,
                        candidate,
                        source,
                        review,
                        main_pin,
                        laptop_pin,
                        legacy=mode.startswith("legacy"),
                        enroll=mode.endswith("-enroll"),
                    )
                )
            case _:
                return 64
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Private subprocess stderr, stdin and key bytes are never emitted.
        print(
            "upgrade pair enrollment: "
            + (
                str(error)
                if isinstance(error, EnrollmentError)
                else type(error).__name__
            ),
            file=sys.stderr,
        )
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
