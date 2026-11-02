#!/usr/bin/env python3
"""Guarded enrollment fixture whose sole route makes the local main host a seat."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import TypeGuard

    from privilege_enrollment_builder import EnrollmentBundle

    enroll_fixture: object
else:
    sys.path.insert(0, str(Path(__file__).parent))
    import install_enroll_fixture as enroll_fixture


_STAGING = Path("/var/lib/omarchy-privilege-staging")
_OPENSSH_PRIVATE_MAGIC = b"openssh-key-v1\x00"
_OPENSSH_ARMOR_BEGIN = b"-----BEGIN OPENSSH PRIVATE KEY-----"
_OPENSSH_ARMOR_END = b"-----END OPENSSH PRIVATE KEY-----"
_OPENSSH_MAX_KEY_BYTES = 8 * 1024
_OPENSSH_MAX_ARMOR_BYTES = _OPENSSH_MAX_KEY_BYTES * 2 + 256
_OPENSSH_MAX_FIELD_BYTES = 1024
_OPENSSH_NONE = b"none"
_KEY_APPLICATION = b"ssh:ntw"
_SK_TYPE = b"sk-ssh-ed25519@openssh.com"
_ED25519_TYPE = b"ssh-ed25519"
_OWNER_FLAGS = b"\x05"


def _string(contents: bytes) -> bytes:
    return len(contents).to_bytes(4, "big") + contents


def _is_object_callable(value: object) -> TypeGuard[Callable[..., object]]:
    return callable(value)


def _fixture_operation(name: str) -> Callable[..., object]:
    operation = getattr(enroll_fixture, name)
    if not _is_object_callable(operation):
        raise ValueError("enrollment fixture operation is invalid")
    return operation


def _require_lab_guest() -> None:
    result = _fixture_operation("_require_lab_guest")()
    if result is not None:
        raise ValueError("enrollment fixture guest guard is invalid")


def _software_key(path: Path) -> bytes:
    public_blob = _fixture_operation("_software_key")(path)
    if not isinstance(public_blob, bytes):
        raise ValueError("enrollment fixture software key is invalid")
    return public_blob


def _derived_public(path: Path) -> str:
    public = _fixture_operation("_derived_public")(path)
    if not isinstance(public, str):
        raise ValueError("enrollment fixture derived public key is invalid")
    return public


def _owner_public(seed: int) -> tuple[str, str, bytes]:
    facts = _fixture_operation("_owner_public")(seed)
    if (
        not isinstance(facts, tuple)
        or facts.__len__() != 3
        or not isinstance(facts[0], str)
        or not isinstance(facts[1], str)
        or not isinstance(facts[2], bytes)
    ):
        raise ValueError("enrollment fixture owner public key is invalid")
    return facts[0], facts[1], facts[2]


def _owner_handle(path: Path, *, seed: int, public: bytes) -> None:
    result = _fixture_operation("_owner_handle")(path, seed=seed, public=public)
    if result is not None:
        raise ValueError("enrollment fixture owner handle is invalid")


def _profile_facts(path: Path) -> tuple[bytes, str, str]:
    facts = _fixture_operation("_profile_facts")(path)
    if (
        not isinstance(facts, tuple)
        or facts.__len__() != 3
        or not isinstance(facts[0], bytes)
        or not isinstance(facts[1], str)
        or not isinstance(facts[2], str)
    ):
        raise ValueError("enrollment fixture profile facts are invalid")
    return facts[0], facts[1], facts[2]


def _sha256(contents: bytes) -> str:
    digest = _fixture_operation("_sha256")(contents)
    if not isinstance(digest, str):
        raise ValueError("enrollment fixture digest is invalid")
    return digest


def _is_document_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _is_document_array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _document_string(document: dict[str, object], *, field: str, label: str) -> str:
    value = document.get(field)
    if not isinstance(value, str):
        raise ValueError(f"{label} is invalid")
    return value


def _target_route_binding(
    contents: bytes, *, main_public: bytes, laptop_public: bytes
) -> tuple[str, str, str]:
    try:
        document: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("public enrollment is invalid") from error
    if not _is_document_object(document):
        raise ValueError("public enrollment is invalid")
    machines = document.get("machines")
    routes = document.get("routes")
    if not _is_document_array(machines) or not _is_document_array(routes):
        raise ValueError("public enrollment is invalid")
    pins: dict[str, str] = {}
    for record in machines:
        if not _is_document_object(record):
            raise ValueError("public enrollment machine is invalid")
        machine_id = _document_string(
            record, field="id", label="public enrollment machine ID"
        )
        pin = _document_string(
            record, field="broker_public_key", label="public enrollment broker pin"
        )
        if machine_id in pins:
            raise ValueError("public enrollment machine is duplicated")
        pins[machine_id] = pin
    expected_main = base64.b64encode(main_public).decode("ascii")
    expected_laptop = base64.b64encode(laptop_public).decode("ascii")
    if pins.get("main") != expected_main or pins.get("laptop") != expected_laptop:
        raise ValueError("public enrollment broker pins differ")

    target_routes: list[dict[str, object]] = []
    for record in routes:
        if not _is_document_object(record):
            raise ValueError("public enrollment route is invalid")
        if (
            record.get("requester"),
            record.get("target"),
            record.get("seat"),
        ) == ("main", "main", "laptop"):
            target_routes.append(record)
    if len(target_routes) != 1:
        raise ValueError("target-role public enrollment route is invalid")
    route_id = _document_string(
        target_routes[0], field="route_id", label="target-role route ID"
    )
    if len(route_id) != 32:
        raise ValueError("target-role route ID is invalid")
    try:
        route_id_bytes = bytes.fromhex(route_id)
    except ValueError as error:
        raise ValueError("target-role route ID is invalid") from error
    if len(route_id_bytes) != 16:
        raise ValueError("target-role route ID is invalid")
    return route_id, expected_main, expected_laptop


def _plan_proof_binding(contents: bytes) -> tuple[str, str, str, str, dict[str, str]]:
    try:
        document: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("enrollment plan is invalid") from error
    if not _is_document_object(document):
        raise ValueError("enrollment plan is invalid")
    source = _document_string(
        document, field="profile_source_sha256", label="profile source SHA-256"
    )
    review = _document_string(
        document, field="profile_review_sha256", label="profile review SHA-256"
    )
    public_enrollment = _document_string(
        document,
        field="public_enrollment_sha256",
        label="public enrollment SHA-256",
    )
    root_policy = _document_string(
        document, field="root_policy_sha256", label="root policy SHA-256"
    )
    owner_handles = document.get("owner_handles")
    if not _is_document_object(owner_handles) or set(owner_handles) != {"0406", "0407"}:
        raise ValueError("enrollment owner handles are invalid")
    result: dict[str, str] = {}
    for label in ("0406", "0407"):
        result[label] = _document_string(
            owner_handles, field=label, label="enrollment owner handle SHA-256"
        )
    return source, review, public_enrollment, root_policy, result


def _root_profile_binding(contents: bytes) -> tuple[str, int]:
    try:
        document: object = json.loads(contents)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("root policy is invalid") from error
    if not _is_document_object(document):
        raise ValueError("root policy is invalid")
    boot = _document_string(
        document, field="boot_identity", label="profile boot SHA-256"
    )
    generation = document.get("policy_generation")
    if isinstance(generation, bool) or not isinstance(generation, int):
        raise ValueError("profile generation is invalid")
    return boot, generation


def _read_private_regular_single_link(path: Path) -> bytes:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        details = os.fstat(descriptor)
        if (
            not stat.S_ISREG(details.st_mode)
            or stat.S_IMODE(details.st_mode) != 0o600
            or details.st_nlink != 1
            or details.st_uid != os.geteuid()
            or details.st_gid != os.getegid()
            or details.st_size > _OPENSSH_MAX_ARMOR_BYTES
        ):
            raise ValueError("frozen seat private key is unsafe")
        contents = os.read(descriptor, _OPENSSH_MAX_ARMOR_BYTES + 1)
        if len(contents) > _OPENSSH_MAX_ARMOR_BYTES:
            raise ValueError("frozen seat private key is too large")
        return contents
    finally:
        os.close(descriptor)


def _write_proof_artifact(path: Path, contents: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        written = 0
        while written < len(contents):
            count = os.write(descriptor, contents[written:])
            if count <= 0:
                raise OSError("proof asset write failed")
            written += count
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)
    details = path.lstat()
    if (
        not stat.S_ISREG(details.st_mode)
        or stat.S_IMODE(details.st_mode) != 0o600
        or details.st_nlink != 1
        or details.st_uid != os.geteuid()
        or details.st_gid != os.getegid()
    ):
        raise ValueError("proof asset is unsafe")
    if path.read_bytes() != contents:
        raise ValueError("proof asset differs after write")


class _Reader:
    """Bounded reader for the SSH binary strings in an OpenSSH private key."""

    def __init__(self, contents: bytes) -> None:
        self._contents: bytes = contents
        self._position: int = 0

    def read_uint32(self) -> int:
        return int.from_bytes(self.read_exact(4), "big")

    def read_string(self, *, maximum_length: int = _OPENSSH_MAX_FIELD_BYTES) -> bytes:
        length = self.read_uint32()
        if length > maximum_length:
            raise ValueError("OpenSSH private key field is too large")
        return self.read_exact(length)

    def read_exact(self, length: int) -> bytes:
        if length < 0 or length > len(self._contents) - self._position:
            raise ValueError("OpenSSH private key is truncated")
        start = self._position
        self._position += length
        return self._contents[start : start + length]

    def remaining(self) -> bytes:
        remaining = self._contents[self._position :]
        self._position = len(self._contents)
        return remaining

    def require_finished(self) -> None:
        if self._position != len(self._contents):
            raise ValueError("OpenSSH private key has trailing data")


def _decode_openssh_private_key(contents: bytes) -> bytes:
    """Decode one bounded unencrypted OpenSSH private-key armor block."""
    lines = contents.splitlines()
    if (
        len(lines) < 3
        or lines[0] != _OPENSSH_ARMOR_BEGIN
        or lines[-1] != _OPENSSH_ARMOR_END
    ):
        raise ValueError("OpenSSH private key armor is invalid")
    encoded = b"".join(lines[1:-1])
    if not encoded or len(encoded) > _OPENSSH_MAX_KEY_BYTES * 2:
        raise ValueError("OpenSSH private key armor is invalid")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except binascii.Error as error:
        raise ValueError("OpenSSH private key armor is invalid") from error
    if len(decoded) > _OPENSSH_MAX_KEY_BYTES:
        raise ValueError("OpenSSH private key is too large")
    return decoded


def _read_bounded_private_key(path: Path) -> bytes:
    if path.stat().st_size > _OPENSSH_MAX_ARMOR_BYTES:
        raise ValueError("OpenSSH private key armor is too large")
    with path.open("rb") as stream:
        contents = stream.read(_OPENSSH_MAX_ARMOR_BYTES + 1)
    if len(contents) > _OPENSSH_MAX_ARMOR_BYTES:
        raise ValueError("OpenSSH private key armor is too large")
    return contents


def read_ed25519_private_key(path: Path) -> tuple[bytes, bytes]:
    """Return the genuine Ed25519 secret and public key from one local software key."""
    reader = _Reader(_decode_openssh_private_key(_read_bounded_private_key(path)))
    if reader.read_exact(len(_OPENSSH_PRIVATE_MAGIC)) != _OPENSSH_PRIVATE_MAGIC:
        raise ValueError("OpenSSH private key magic is invalid")
    if (
        reader.read_string() != _OPENSSH_NONE
        or reader.read_string() != _OPENSSH_NONE
        or reader.read_string() != b""
        or reader.read_uint32() != 1
    ):
        raise ValueError("OpenSSH private key must be an unencrypted single key")
    public_blob = reader.read_string()
    private_block = reader.read_string(maximum_length=_OPENSSH_MAX_KEY_BYTES)
    reader.require_finished()

    public_reader = _Reader(public_blob)
    if public_reader.read_string() != _ED25519_TYPE:
        raise ValueError("OpenSSH private key type is not Ed25519")
    public = public_reader.read_string(maximum_length=32)
    if len(public) != 32:
        raise ValueError("OpenSSH Ed25519 public key length is invalid")
    public_reader.require_finished()

    private_reader = _Reader(private_block)
    first_check = private_reader.read_uint32()
    if first_check != private_reader.read_uint32():
        raise ValueError("OpenSSH private key checkints do not match")
    if private_reader.read_string() != _ED25519_TYPE:
        raise ValueError("OpenSSH private key type is not Ed25519")
    private_public = private_reader.read_string(maximum_length=32)
    secret = private_reader.read_string(maximum_length=64)
    private_reader.read_string()
    padding = private_reader.remaining()
    if (
        len(private_public) != 32
        or len(secret) != 64
        or private_public != public
        or secret[32:] != public
        or public_blob != _string(_ED25519_TYPE) + _string(public)
    ):
        raise ValueError("OpenSSH Ed25519 public key does not match its private key")
    if not padding or len(padding) > 8 or padding != bytes(range(1, len(padding) + 1)):
        raise ValueError("OpenSSH private key padding is invalid")
    return secret, public


def write_signable_owner_handle(path: Path, *, secret: bytes, public: bytes) -> None:
    """Wrap a genuine Ed25519 secret in a nonresident SK private-key container."""
    if len(secret) != 64 or len(public) != 32 or secret[32:] != public:
        raise ValueError("Ed25519 key material is invalid")
    public_blob = b"".join(
        (
            _string(_SK_TYPE),
            _string(public),
            _string(_KEY_APPLICATION),
        )
    )
    check = hashlib.sha256(secret).digest()[:4]
    private = b"".join(
        (
            check,
            check,
            _string(_SK_TYPE),
            _string(public),
            _string(_KEY_APPLICATION),
            _OWNER_FLAGS,
            _string(secret),
            _string(b""),
            _string(b""),
        )
    )
    padding = bytes(range(1, 1 + (-len(private) % 8)))
    contents = b"".join(
        (
            _OPENSSH_PRIVATE_MAGIC,
            _string(_OPENSSH_NONE),
            _string(_OPENSSH_NONE),
            _string(b""),
            (1).to_bytes(4, "big"),
            _string(public_blob),
            _string(private + padding),
        )
    )
    encoded = base64.b64encode(contents).decode("ascii")
    path.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + encoded
        + "\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="ascii",
    )
    path.chmod(0o600)


def _signable_owner_key(path: Path) -> tuple[str, str, bytes]:
    """Generate a local software key and expose it as a signable SK fixture handle."""
    public_blob = _software_key(path)
    secret, public = read_ed25519_private_key(path)
    expected_public_blob = _string(_ED25519_TYPE) + _string(public)
    if public_blob != expected_public_blob:
        raise ValueError("fixture owner key does not match its public blob")
    write_signable_owner_handle(path, secret=secret, public=public)
    raw = b"".join(
        (
            _string(_SK_TYPE),
            _string(public),
            _string(_KEY_APPLICATION),
        )
    )
    public_text = f"{_SK_TYPE.decode('ascii')} {base64.b64encode(raw).decode('ascii')}"
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode(
        "ascii"
    ).rstrip("=")
    return public_text, fingerprint, raw


def _freeze_target_role_proof_assets(
    *,
    plan_directory: Path,
    plan_sha256: str,
    main_public: bytes,
    laptop_private: Path,
    laptop_public: bytes,
) -> None:
    plan_path = plan_directory / "plan.json"
    plan_contents = plan_path.read_bytes()
    if _sha256(plan_contents) != plan_sha256:
        raise ValueError("enrollment plan differs after write")
    (
        source,
        review,
        enrolled_public_enrollment,
        enrolled_root_policy,
        enrolled_owner_handles,
    ) = _plan_proof_binding(plan_contents)

    public_path = plan_directory / "public-enrollment-v2.json"
    public_contents = public_path.read_bytes()
    if _sha256(public_contents) != enrolled_public_enrollment:
        raise ValueError("public enrollment differs after write")
    route_id, target_pin, seat_pin = _target_route_binding(
        public_contents, main_public=main_public, laptop_public=laptop_public
    )
    root_contents = (plan_directory / "root-policy-v1.json").read_bytes()
    if _sha256(root_contents) != enrolled_root_policy:
        raise ValueError("root policy differs after write")
    profile_boot, profile_generation = _root_profile_binding(root_contents)
    actual_owner_handles = {
        label: _sha256((plan_directory / f"owner-{label}").read_bytes())
        for label in ("0406", "0407")
    }
    if actual_owner_handles != enrolled_owner_handles:
        raise ValueError("enrollment owner handles differ after write")

    proof_assets = _STAGING / "proof-assets"
    proof_assets.mkdir(mode=0o700, exist_ok=False)
    (proof_assets / ".nobackup").touch()
    proof_root = proof_assets / plan_sha256
    proof_root.mkdir(mode=0o700)
    (proof_root / ".nobackup").touch()
    proof_assets_details = proof_assets.lstat()
    proof_root_details = proof_root.lstat()
    if (
        not stat.S_ISDIR(proof_assets_details.st_mode)
        or stat.S_IMODE(proof_assets_details.st_mode) != 0o700
        or proof_assets_details.st_uid != os.geteuid()
        or proof_assets_details.st_gid != os.getegid()
        or not stat.S_ISDIR(proof_root_details.st_mode)
        or stat.S_IMODE(proof_root_details.st_mode) != 0o700
        or proof_root_details.st_uid != os.geteuid()
        or proof_root_details.st_gid != os.getegid()
    ):
        raise ValueError("proof asset directory is unsafe")

    seat_private_key = proof_root / "seat-broker-ed25519"
    laptop_private.rename(seat_private_key)
    seat_private_key.chmod(0o600)
    seat_private_key_contents = _read_private_regular_single_link(seat_private_key)
    if _derived_public(seat_private_key) != "ssh-ed25519 " + seat_pin:
        raise ValueError("frozen seat private key does not match its public pin")

    manifest = {
        "version": 1,
        "enrollment_plan_sha256": plan_sha256,
        "public_enrollment_sha256": _sha256(public_contents),
        "route_id": route_id,
        "target_broker_pin": target_pin,
        "seat_broker_pin": seat_pin,
        "profile_source_sha256": source,
        "profile_review_sha256": review,
        "profile_boot_sha256": profile_boot,
        "profile_generation": profile_generation,
        "owner_handles_sha256": actual_owner_handles,
        "seat_private_key_sha256": _sha256(seat_private_key_contents),
    }
    manifest_contents = (
        json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("ascii")
        + b"\n"
    )
    manifest_path = proof_root / "proof-assets.json"
    _write_proof_artifact(manifest_path, manifest_contents)
    manifest_sha256 = _sha256(manifest_path.read_bytes())
    _write_proof_artifact(
        proof_root / "proof-assets.sha256",
        f"{manifest_sha256}  proof-assets.json\n".encode("ascii"),
    )


def materialize(
    *,
    candidate_sha256: str,
    profile_directory: Path,
    signable_owner_keys: bool = False,
    target_role_proof: bool = False,
) -> str:
    """Render a guarded local enrollment plan, with an optional Main target role."""
    if target_role_proof and not signable_owner_keys:
        raise ValueError("target-role proof requires signable owner keys")
    _require_lab_guest()
    sys.path.insert(0, str(_STAGING / candidate_sha256 / "user/lib"))
    from privilege_enrollment_builder import (
        EnrollmentRenderRequest,
        MachinePublicFacts,
        OwnerSecurityKey,
        RouteDefinition,
        VerifiedProfile,
        render_enrollment,
    )

    profile_id, source, review = _profile_facts(profile_directory / "manifest.json")
    fixture = _STAGING / "activation-fixture"
    fixture.mkdir(mode=0o700, exist_ok=False)
    main_private = fixture / "main-broker"
    laptop_private = fixture / "laptop-broker"
    main_public = _software_key(main_private)
    laptop_public = _software_key(laptop_private)
    handle_0406 = fixture / "owner-0406"
    handle_0407 = fixture / "owner-0407"
    if signable_owner_keys:
        public_0406, fingerprint_0406, _ = _signable_owner_key(handle_0406)
        public_0407, fingerprint_0407, _ = _signable_owner_key(handle_0407)
    else:
        public_0406, fingerprint_0406, raw_0406 = _owner_public(6)
        public_0407, fingerprint_0407, raw_0407 = _owner_public(7)
        _owner_handle(handle_0406, seed=6, public=raw_0406)
        _owner_handle(handle_0407, seed=7, public=raw_0407)
    if _derived_public(main_private) != "ssh-ed25519 " + base64.b64encode(
        main_public
    ).decode("ascii"):
        raise ValueError("fixture broker key does not match its public pin")
    if _derived_public(handle_0406) != public_0406:
        raise ValueError("fixture 0406 handle does not match its public pin")
    if _derived_public(handle_0407) != public_0407:
        raise ValueError("fixture 0407 handle does not match its public pin")
    boot = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).digest()
    bundle: EnrollmentBundle = render_enrollment(
        EnrollmentRenderRequest(
            local_machine="main",
            machines=(
                MachinePublicFacts("main", "omarchy-main", main_public),
                MachinePublicFacts("laptop", "omarchy-legion-laptop", laptop_public),
            ),
            owner_keys=(
                OwnerSecurityKey("0406", public_0406, fingerprint_0406),
                OwnerSecurityKey("0407", public_0407, fingerprint_0407),
            ),
            routes=(
                RouteDefinition(
                    requester="main" if target_role_proof else "laptop",
                    target="main" if target_role_proof else "laptop",
                    seat="laptop" if target_role_proof else "main",
                    address="127.0.0.1",
                    port=22,
                    server_host_public_key="ssh-ed25519 "
                    + base64.b64encode(
                        _string(_ED25519_TYPE) + _string(bytes((91,)) * 32)
                    ).decode("ascii"),
                    identity_file_0406="/home/ntw/.ssh/id_ed25519_sk_ntw_0406",
                    identity_file_0407="/home/ntw/.ssh/id_ed25519_sk_ntw_0407",
                ),
            ),
            profile=VerifiedProfile(
                profile_id=profile_id, boot_sha256=boot, generation=1
            ),
        )
    )
    inputs = {
        "public-enrollment-v2.json": bundle.public_enrollment.contents,
        "administrator-enrollment-v1": bundle.administrator_enrollment.contents,
        "root-policy-v1.json": bundle.root_policy.contents,
        "seat-inbox-v1.json": bundle.seat_inbox_configuration.contents,
        "owner-0406": handle_0406.read_bytes(),
        "owner-0407": handle_0407.read_bytes(),
    }
    bootstrap = _STAGING / "bootstrap/main/broker_ed25519"
    bootstrap.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    main_private.rename(bootstrap)
    bootstrap.chmod(0o600)
    plan = {
        "version": 1,
        "operation": "initial-enrollment",
        "candidate_sha256": candidate_sha256,
        "profile_source_sha256": source,
        "profile_review_sha256": review,
        "public_enrollment_sha256": _sha256(inputs["public-enrollment-v2.json"]),
        "administrator_enrollment_sha256": _sha256(
            inputs["administrator-enrollment-v1"]
        ),
        "root_policy_sha256": _sha256(inputs["root-policy-v1.json"]),
        "seat_inbox_configuration_sha256": _sha256(inputs["seat-inbox-v1.json"]),
        "bootstrap_private_key_sha256": _sha256(bootstrap.read_bytes()),
        "owner_handles": {
            "0406": _sha256(inputs["owner-0406"]),
            "0407": _sha256(inputs["owner-0407"]),
        },
    }
    plan_bytes = (
        json.dumps(plan, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"
    )
    plan_sha256 = _sha256(plan_bytes)
    directory = _STAGING / "enrollment/main" / plan_sha256
    directory.mkdir(mode=0o700, parents=True)
    for name, contents in inputs.items():
        output = directory / name
        output.write_bytes(contents)
        output.chmod(0o600)
    (directory / "plan.json").write_bytes(plan_bytes)
    (directory / "plan.json").chmod(0o600)
    if target_role_proof:
        _freeze_target_role_proof_assets(
            plan_directory=directory,
            plan_sha256=plan_sha256,
            main_public=main_public,
            laptop_private=laptop_private,
            laptop_public=laptop_public,
        )
    if stat.S_IMODE(bootstrap.stat().st_mode) != 0o600:
        raise ValueError("software broker key is not private")
    return plan_sha256


def main() -> int:
    """Materialize one guarded plan from the command-line candidate and profile."""
    arguments = sys.argv[1:]
    signable_owner_keys = False
    target_role_proof = False
    while arguments[:1] in (["--signable-owner-keys"], ["--target-role-proof"]):
        flag = arguments.pop(0)
        if flag == "--signable-owner-keys" and not signable_owner_keys:
            signable_owner_keys = True
        elif flag == "--target-role-proof" and not target_role_proof:
            target_role_proof = True
        else:
            return 64
    if len(arguments) != 2:
        return 64
    try:
        print(
            materialize(
                candidate_sha256=arguments[0],
                profile_directory=Path(arguments[1]),
                signable_owner_keys=signable_owner_keys,
                target_role_proof=target_role_proof,
            )
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"install-activate-fixture: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
