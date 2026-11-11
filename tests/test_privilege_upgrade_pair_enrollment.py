"""Public-only enrollment contract tests; these do not prove guest acceptance."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

import pytest

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from types import ModuleType
    from typing import TypeGuard

    from privilege_enrollment_builder import EnrollmentBundle


class Facts(Protocol):
    role: Literal["main", "laptop"]
    nonce: str
    broker_public_key: str
    ssh_host_public_key: str
    transport_public_key: str


class EnrollmentModule(Protocol):
    EnrollmentError: type[Exception]
    PublicFacts: Callable[..., Facts]
    OwnerPublic: Callable[..., object]

    def canonical(self, value: object) -> bytes: ...
    def encode_facts(self, facts: Facts) -> bytes: ...
    def decode_facts(
        self, encoded: bytes, *, role: Literal["main", "laptop"], nonce: str
    ) -> Facts: ...
    def render_bundle(
        self,
        local: Facts,
        main: Facts,
        laptop: Facts,
        *,
        profile_id: bytes,
        boot_sha256: bytes,
        generation: int = ...,
    ) -> EnrollmentBundle: ...
    def parse_native_profile(
        self,
        encoded: bytes,
        expected: dict[str, object],
        source: str,
        *,
        expected_state: Literal["verified", "inspected"] = "inspected",
    ) -> bytes: ...
    def enrollment_profile_operation(
        self, manifest: bytes, *, legacy: bool
    ) -> tuple[str, str]: ...
    def encode_initial_plan(
        self,
        candidate: str,
        source: str,
        review: str,
        inputs: Mapping[str, bytes],
        bootstrap: bytes,
    ) -> bytes: ...
    def read_regular(
        self, path: Path, *, uid: int = ..., private: bool = ..., limit: int = ...
    ) -> bytes: ...
    def write_initial(self, path: Path, encoded: bytes, *, mode: int = ...) -> None: ...


def _interface(module: ModuleType) -> TypeGuard[EnrollmentModule]:
    return all(
        callable(getattr(module, name, None))
        for name in (
            "canonical",
            "encode_facts",
            "decode_facts",
            "render_bundle",
            "parse_native_profile",
            "read_regular",
            "write_initial",
            "EnrollmentError",
        )
    )


def _module() -> EnrollmentModule:
    path = (
        Path(__file__).resolve().parent.parent
        / "privilege/lab/upgrade-pair-enrollment.py"
    )
    spec = importlib.util.spec_from_file_location("upgrade_pair_enrollment", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert _interface(module)
    return module


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _wire(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _public(seed: int, *, security_key: bool = False) -> str:
    # Public protocol fixtures only. No private SK handle or signature is synthesized.
    kind = b"sk-ssh-ed25519@openssh.com" if security_key else b"ssh-ed25519"
    raw = _wire(kind) + _wire(bytes([seed]) * 32)
    if security_key:
        raw += _wire(b"ssh:ntw")
    return kind.decode() + " " + base64.b64encode(raw).decode()


def _fingerprint(public: str) -> str:
    return "SHA256:" + base64.b64encode(
        hashlib.sha256(base64.b64decode(public.split()[1])).digest()
    ).decode().rstrip("=")


def _facts(module: EnrollmentModule, role: Literal["main", "laptop"]) -> Facts:
    offset = 1 if role == "main" else 11
    owners = (
        tuple(
            module.OwnerPublic(
                label,
                _public(seed, security_key=True),
                _fingerprint(_public(seed, security_key=True)),
            )
            for label, seed in (("0406", 6), ("0407", 7))
        )
        if role == "laptop"
        else ()
    )
    return module.PublicFacts(
        role,
        "a" * 64,
        _public(offset),
        _public(offset + 1),
        _public(offset + 2),
        owners,
    )


def test_public_round_trip_contains_no_private_payload() -> None:
    module = _module()
    for role in ("main", "laptop"):
        facts = _facts(module, role)
        encoded = module.encode_facts(facts)
        assert module.decode_facts(encoded, role=role, nonce="a" * 64) == facts
        assert b"PRIVATE" not in encoded
        assert b"handle" not in encoded
        assert b'"accepted":false' in encoded
        assert len(encoded) < 4096


@pytest.mark.parametrize(
    "mutation",
    [
        "unknown",
        "nonce",
        "role",
        "accepted",
        "duplicate",
        "noncanonical",
        "fingerprint",
        "owner-origin",
        "reused-key",
    ],
)
def test_public_facts_refuse_substituted_or_unbounded_authority(mutation: str) -> None:
    module = _module()
    encoded = module.encode_facts(_facts(module, "laptop"))
    value: object = json.loads(encoded)
    assert _object(value)
    if mutation == "unknown":
        value["private_key"] = "never accepted"
    elif mutation == "nonce":
        value["nonce"] = "b" * 64
    elif mutation == "role":
        value["role"] = "main"
    elif mutation == "accepted":
        value["accepted"] = True
    elif mutation == "fingerprint":
        value["owner_keys"] = [
            {
                "label": "0406",
                "public_key": _public(6, security_key=True),
                "fingerprint": "wrong",
            },
            {
                "label": "0407",
                "public_key": _public(7, security_key=True),
                "fingerprint": _fingerprint(_public(7, security_key=True)),
            },
        ]
    elif mutation == "owner-origin":
        value["owner_keys"] = []
    elif mutation == "reused-key":
        value["transport_public_key"] = value["broker_public_key"]
    encoded = module.canonical(value)
    if mutation == "duplicate":
        encoded = encoded.replace(
            b'{"accepted":false,', b'{"accepted":false,"accepted":false,'
        )
    elif mutation == "noncanonical":
        encoded = b" " + encoded
    with pytest.raises(module.EnrollmentError):
        module.decode_facts(encoded, role="laptop", nonce="a" * 64)


def test_public_key_application_is_exact() -> None:
    module = _module()
    encoded = module.encode_facts(_facts(module, "laptop"))
    before = _public(6, security_key=True)
    kind = b"sk-ssh-ed25519@openssh.com"
    bad = (
        kind.decode()
        + " "
        + base64.b64encode(
            _wire(kind) + _wire(bytes([6]) * 32) + _wire(b"ssh:wrong")
        ).decode()
    )
    encoded = encoded.replace(before.encode(), bad.encode())
    with pytest.raises(module.EnrollmentError, match="application"):
        module.decode_facts(encoded, role="laptop", nonce="a" * 64)


def test_production_renderer_keeps_main_requester_target_and_laptop_seat() -> None:
    module = _module()
    main, laptop = _facts(module, "main"), _facts(module, "laptop")
    for local in (main, laptop):
        bundle = module.render_bundle(
            local, main, laptop, profile_id=b"p" * 64, boot_sha256=b"b" * 32
        )
        public: object = json.loads(bundle.public_enrollment.contents)
        assert _object(public)
        assert public["version"] == 3
        assert public["local_machine"] == local.role
        assert public["policy_generation"] == 1
        routes = public["routes"]
        assert _array(routes)
        assert len(routes) == 1
        route: object = routes[0]
        assert _object(route)
        assert route["requester"] == "main"
        assert route["target"] == "main"
        assert route["seat"] == "laptop"
        host = route["host"]
        assert _object(host)
        assert host["address"] == "192.0.2.1"
        assert host["port"] == 22
        assert host["public_key"] == main.ssh_host_public_key


def test_renderer_refuses_initial_generation_skew() -> None:
    module = _module()
    main, laptop = _facts(module, "main"), _facts(module, "laptop")
    with pytest.raises(module.EnrollmentError):
        module.render_bundle(
            main,
            main,
            laptop,
            profile_id=b"p" * 64,
            boot_sha256=b"b" * 32,
            generation=2,
        )


def _profile() -> dict[str, object]:
    return {
        "profile": "verified",
        "profile_id": "1" * 128,
        "source_tree_sha256": "2" * 64,
        "image_sha256": "3" * 64,
        "verity_sha256": "4" * 64,
    }


def _measurement() -> bytes:
    return (
        "profile=inspected profile_id="
        + "1" * 128
        + " source_tree_sha256="
        + "2" * 64
        + " image_sha256="
        + "3" * 64
        + " verity_sha256="
        + "4" * 64
        + "\n"
    ).encode()


def test_native_offline_measurement_is_bound_but_not_admission_authority() -> None:
    module = _module()
    assert module.parse_native_profile(
        _measurement(), _profile(), "2" * 64
    ) == bytes.fromhex("1" * 128)
    for encoded in (
        _measurement().replace(b"inspected", b"active"),
        _measurement() + _measurement(),
        _measurement().replace(b"profile_id=", b"profile="),
        _measurement().replace(b"3" * 64, b"5" * 64),
        _measurement().rstrip(b"\n"),
    ):
        with pytest.raises(module.EnrollmentError):
            module.parse_native_profile(encoded, _profile(), "2" * 64)


def test_private_file_reader_refuses_aliases_modes_and_changed_size(
    tmp_path: Path,
) -> None:
    module = _module()
    path = tmp_path / "private"
    path.write_bytes(b"private-fixture")
    path.chmod(0o600)
    assert (
        module.read_regular(path, uid=os.getuid(), private=True) == b"private-fixture"
    )
    with pytest.raises(module.EnrollmentError):
        module.read_regular(path, uid=os.getuid(), private=True, limit=2)
    path.chmod(0o644)
    with pytest.raises(module.EnrollmentError):
        module.read_regular(path, uid=os.getuid(), private=True)
    path.chmod(0o600)
    alias = tmp_path / "alias"
    alias.hardlink_to(path)
    with pytest.raises(module.EnrollmentError):
        module.read_regular(path, uid=os.getuid(), private=True)


def test_initial_file_publication_never_overwrites(tmp_path: Path) -> None:
    module = _module()
    path = tmp_path / "record"
    module.write_initial(path, b"original")
    with pytest.raises(FileExistsError):
        module.write_initial(path, b"replacement")
    assert path.read_bytes() == b"original"
    assert path.stat().st_mode & 0o777 == 0o600


def test_host_entry_refuses_before_generating_any_keys() -> None:
    script = (
        Path(__file__).resolve().parent.parent
        / "privilege/lab/upgrade-pair-enrollment.py"
    )
    result = subprocess.run(
        (sys.executable, "-I", str(script), "initialize", "main", "a" * 64, "b" * 64),
        check=False,
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 65
    assert b"PRIVATE" not in result.stderr


def test_renderer_refuses_reused_peer_transport_identity() -> None:
    module = _module()
    main, laptop = _facts(module, "main"), _facts(module, "laptop")
    value: object = json.loads(module.encode_facts(laptop))
    assert _object(value)
    value["transport_public_key"] = main.transport_public_key
    substituted = module.decode_facts(
        module.canonical(value), role="laptop", nonce="a" * 64
    )
    with pytest.raises(module.EnrollmentError, match="distinct private identities"):
        module.render_bundle(
            main, main, substituted, profile_id=b"p" * 64, boot_sha256=b"b" * 32
        )


class InstallerPreflight(Protocol):
    RootPreparationError: type[Exception]

    def preflight_enrollment(
        self,
        candidate: str,
        plan: str,
        *,
        machine: Literal["main", "laptop"] = ...,
        root_path: Path,
    ) -> object: ...


class LegacyConverter(Protocol):
    STAGING: Path

    def legacy_plan(
        self,
        candidate: str,
        original: str,
        *,
        guest_guard: Callable[[], None] | None = None,
    ) -> str: ...


def _installer_interface(module: ModuleType) -> TypeGuard[InstallerPreflight]:
    return callable(getattr(module, "preflight_enrollment", None)) and isinstance(
        getattr(module, "RootPreparationError", None), type
    )


def _converter_interface(module: ModuleType) -> TypeGuard[LegacyConverter]:
    return callable(getattr(module, "legacy_plan", None))


def _load_file(path: Path, name: str) -> ModuleType:
    loader = SourceFileLoader(name, str(path))
    specification = importlib.util.spec_from_loader(name, loader)
    assert specification is not None
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def _parser_plan(tmp_path: Path, module: EnrollmentModule) -> tuple[str, str]:
    """Build actual renderer/plan bytes for parser validation only, never activation."""
    main, laptop = _facts(module, "main"), _facts(module, "laptop")
    bundle = module.render_bundle(
        main, main, laptop, profile_id=b"p" * 64, boot_sha256=b"b" * 32
    )
    candidate, source, review = "c" * 64, "d" * 64, "e" * 64
    # These deliberately are not private keys. The preflight seam checks hashes only.
    bootstrap = b"parser-only-not-a-private-key"
    inputs = {
        "public-enrollment-v2.json": bundle.public_enrollment.contents,
        "administrator-enrollment-v1": bundle.administrator_enrollment.contents,
        "root-policy-v1.json": bundle.root_policy.contents,
        "seat-inbox-v1.json": bundle.seat_inbox_configuration.contents,
        "owner-0406": b"parser-only-owner-0406",
        "owner-0407": b"parser-only-owner-0407",
    }
    plan = module.encode_initial_plan(candidate, source, review, inputs, bootstrap)
    pin = hashlib.sha256(plan).hexdigest()
    directory = tmp_path / "enrollment/main" / pin
    directory.mkdir(parents=True)
    for name, contents in {**inputs, "plan.json": plan}.items():
        (directory / name).write_bytes(contents)
    profile = tmp_path / "profiles/main" / (source + "-" + review)
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_bytes(b"{}\n")
    boot = tmp_path / "bootstrap/main/broker_ed25519"
    boot.parent.mkdir(parents=True)
    boot.write_bytes(bootstrap)
    return candidate, pin


def _convert_parser_plan(root: Path, candidate: str, original: str) -> str:
    fixture = _load_file(
        Path(__file__).resolve().parent.parent / "privilege/lab/upgrade-fixture.py",
        "pair_parser_converter",
    )
    assert _converter_interface(fixture)
    fixture.STAGING = root
    return fixture.legacy_plan(candidate, original, guest_guard=lambda: None)


def test_real_current_preflight_accepts_current_and_rejects_converted_legacy_plan(
    tmp_path: Path,
) -> None:
    """Exercise the real production parser and its fixed-file/hash checks, no writes."""
    module = _module()
    candidate, pin = _parser_plan(tmp_path, module)
    installer = _load_file(
        Path(__file__).resolve().parent.parent / "privilege/packaging/install-root.py",
        "pair_current_parser",
    )
    assert _installer_interface(installer)
    assert (
        installer.preflight_enrollment(
            candidate, pin, machine="main", root_path=tmp_path
        )
        is not None
    )
    converted = _convert_parser_plan(tmp_path, candidate, pin)
    with pytest.raises(
        installer.RootPreparationError, match="enrollment plan is invalid"
    ):
        installer.preflight_enrollment(
            candidate, converted, machine="main", root_path=tmp_path
        )


def _require_legacy_capture(captured: Path) -> None:
    if os.environ.get("OMARCHY_PRIVILEGE_LAB") == "1":
        assert captured.is_file(), "mandatory lab compatibility fixture is missing"
    elif not captured.is_file():
        pytest.skip(
            "optional legacy parser integration requires its public capture; mandatory with OMARCHY_PRIVILEGE_LAB=1"
        )


def test_mandatory_lab_compatibility_fails_for_missing_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OMARCHY_PRIVILEGE_LAB", "1")
    with pytest.raises(
        AssertionError, match="mandatory lab compatibility fixture is missing"
    ):
        _require_legacy_capture(tmp_path / "missing-installer")


def test_ordinary_unit_suite_clearly_skips_missing_optional_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OMARCHY_PRIVILEGE_LAB", raising=False)
    with pytest.raises(
        pytest.skip.Exception, match="optional legacy parser integration"
    ):
        _require_legacy_capture(tmp_path / "missing-installer")


def test_real_pinned_legacy_preflight_accepts_exact_conversion(tmp_path: Path) -> None:
    """Use captured public installer bytes; no root action or simulated enroll reply."""
    repository = Path(__file__).resolve().parent.parent
    captured = (
        repository
        / ".privilege-build/root-upgrade-legacy-main-public/root_lifecycle_executor"
    )
    _require_legacy_capture(captured)
    assert (
        hashlib.sha256(captured.read_bytes()).hexdigest()
        == "71b06cb20e2256dbd942908944d6c74014ded0e920aa0e5ef9d043cafd162c3c"
    )
    module = _module()
    candidate, original = _parser_plan(tmp_path, module)
    converted = _convert_parser_plan(tmp_path, candidate, original)
    installer = _load_file(captured, "pair_captured_legacy_parser")
    assert _installer_interface(installer)
    assert (
        installer.preflight_enrollment(
            candidate, converted, machine="main", root_path=tmp_path
        )
        is not None
    )
    with pytest.raises(
        installer.RootPreparationError, match="enrollment plan is invalid"
    ):
        installer.preflight_enrollment(
            candidate, original, machine="main", root_path=tmp_path
        )


def _tool_manifest(module: EnrollmentModule, *, legacy: bool) -> bytes:
    repository = Path(__file__).resolve().parent.parent
    installer = (
        "71b06cb20e2256dbd942908944d6c74014ded0e920aa0e5ef9d043cafd162c3c"
        if legacy
        else hashlib.sha256(
            (repository / "privilege/packaging/install-root.py").read_bytes()
        ).hexdigest()
    )
    preparer = (
        "f4d4b876a11d9306c0f8f07a16fb611165f626e9e5d5cd40662154a952fbb12a"
        if legacy
        else "f" * 64
    )
    return module.canonical(
        {
            "artifacts": {
                "root_lifecycle_executor": {
                    "path": "root/install-root.py",
                    "sha256": installer,
                },
                "policy_image_preparer": {
                    "path": "native/policy-image-preparer",
                    "sha256": preparer,
                },
            }
        }
    )


def test_legacy_mode_requires_both_captured_tools_before_conversion() -> None:
    module = _module()
    assert module.enrollment_profile_operation(
        _tool_manifest(module, legacy=True), legacy=True
    ) == ("inspect", "verified")
    assert module.enrollment_profile_operation(
        _tool_manifest(module, legacy=False), legacy=False
    ) == ("inspect-image", "inspected")
    with pytest.raises(
        module.EnrollmentError, match="pinned captured legacy candidate"
    ):
        module.enrollment_profile_operation(
            _tool_manifest(module, legacy=False), legacy=True
        )
    with pytest.raises(module.EnrollmentError, match="current candidate"):
        module.enrollment_profile_operation(
            _tool_manifest(module, legacy=True), legacy=False
        )


def test_legacy_native_verification_requires_verified_response() -> None:
    module = _module()
    encoded = _measurement().replace(b"profile=inspected", b"profile=verified")
    assert module.parse_native_profile(
        encoded, _profile(), "2" * 64, expected_state="verified"
    ) == bytes.fromhex("1" * 128)
    with pytest.raises(module.EnrollmentError):
        module.parse_native_profile(
            _measurement(), _profile(), "2" * 64, expected_state="verified"
        )


class DirectoryMaker(Protocol):
    def __call__(self, path: Path, *, uid: int = 0, mode: int = 0o700) -> None: ...


def _directory_maker(value: object) -> TypeGuard[DirectoryMaker]:
    return callable(value)


def _make_directory(module: EnrollmentModule) -> DirectoryMaker:
    name = "_directory"
    maker: object = getattr(module, name)
    assert _directory_maker(maker)
    return maker


def test_new_public_pair_directory_gets_exact_mode_despite_private_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    maker = _make_directory(module)
    path = tmp_path / "new-public-pair"
    calls: list[int] = []
    original = os.fchmod

    def recorded(descriptor: int, mode: int) -> None:
        assert stat.S_ISDIR(os.fstat(descriptor).st_mode)
        calls.append(mode)
        original(descriptor, mode)

    monkeypatch.setattr(os, "fchmod", recorded)
    previous = os.umask(0o077)
    try:
        maker(path, uid=os.getuid(), mode=0o755)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o755
    assert calls == [0o755]
    assert (path / ".nobackup").read_bytes() == b""


def test_existing_wrong_mode_pair_directory_refuses_without_chmod(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    maker = _make_directory(module)
    path = tmp_path / "existing-private-pair"
    path.mkdir(mode=0o700)

    def forbidden(_descriptor: int, _mode: int) -> None:
        pytest.fail("existing unsafe directory must never be chmodded")

    monkeypatch.setattr(os, "fchmod", forbidden)
    with pytest.raises(module.EnrollmentError, match="ownership or mode"):
        maker(path, uid=os.getuid(), mode=0o755)
    assert stat.S_IMODE(path.stat().st_mode) == 0o700
    assert not (path / ".nobackup").exists()


def test_existing_symlink_pair_directory_refuses_and_preserves_target(
    tmp_path: Path,
) -> None:
    module = _module()
    maker = _make_directory(module)
    target = tmp_path / "actual-private-directory"
    target.mkdir(mode=0o700)
    link = tmp_path / "symlink-pair"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(module.EnrollmentError):
        maker(link, uid=os.getuid(), mode=0o755)
    assert stat.S_IMODE(target.stat().st_mode) == 0o700


@pytest.mark.parametrize("filename", ["authorized_keys", "receive.json"])
def test_new_public_pair_files_are_readable_with_exact_mode_under_private_umask(
    tmp_path: Path, filename: str
) -> None:
    module = _module()
    target = tmp_path / filename
    previous = os.umask(0o077)
    try:
        module.write_initial(target, b"public fixture data\n", mode=0o644)
    finally:
        os.umask(previous)
    metadata = target.stat()
    assert stat.S_IMODE(metadata.st_mode) == 0o644
    assert metadata.st_mode & stat.S_IRGRP
    assert metadata.st_mode & stat.S_IROTH
    assert os.access(target, os.R_OK)
    assert target.read_bytes() == b"public fixture data\n"


def test_new_private_pair_file_stays_private_under_umask077(tmp_path: Path) -> None:
    module = _module()
    target = tmp_path / "private-fixture-only"
    previous = os.umask(0o077)
    try:
        module.write_initial(target, b"private unit fixture, not a real key\n")
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert not target.stat().st_mode & (stat.S_IRGRP | stat.S_IROTH)


def test_new_file_mode_is_set_on_retained_fd_before_file_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    target = tmp_path / "public-fixture"
    events: list[str] = []
    original_chmod, original_sync = os.fchmod, os.fsync

    def chmod(descriptor: int, mode: int) -> None:
        assert stat.S_ISREG(os.fstat(descriptor).st_mode)
        events.append("file-mode")
        original_chmod(descriptor, mode)

    def sync(descriptor: int) -> None:
        if stat.S_ISREG(os.fstat(descriptor).st_mode):
            assert stat.S_IMODE(os.fstat(descriptor).st_mode) == 0o644
            events.append("file-sync")
        original_sync(descriptor)

    monkeypatch.setattr(os, "fchmod", chmod)
    monkeypatch.setattr(os, "fsync", sync)
    module.write_initial(target, b"public fixture bytes", mode=0o644)
    assert events == ["file-mode", "file-sync"]


def test_existing_file_is_never_chmodded_or_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _module()
    target = tmp_path / "existing-private-fixture"
    target.write_bytes(b"existing fixture bytes")
    target.chmod(0o600)

    def forbidden(_descriptor: int, _mode: int) -> None:
        pytest.fail("existing file must never receive requested public permissions")

    monkeypatch.setattr(os, "fchmod", forbidden)
    with pytest.raises(FileExistsError):
        module.write_initial(target, b"replacement", mode=0o644)
    assert target.read_bytes() == b"existing fixture bytes"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


class CommandRunner(Protocol):
    def __call__(
        self,
        arguments: tuple[str, ...],
        *,
        data: bytes | None = None,
        timeout: int = 30,
    ) -> bytes: ...


def _runner(value: object) -> TypeGuard[CommandRunner]:
    return callable(value)


def _command_runner(module: EnrollmentModule) -> CommandRunner:
    name = "_command"
    value: object = getattr(module, name)
    assert _runner(value)
    return value


def _diagnostic_record(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def test_ssh_failure_retains_only_bounded_stderr_not_handle_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    runner = _command_runner(module)
    real_run = subprocess.run
    calls: list[tuple[str, ...]] = []
    payload = b"UNIT-OPAQUE-HANDLE-INPUT-NEVER-LOG"

    def controlled(
        arguments: tuple[str, ...],
        *,
        input: bytes | None,
        check: bool,
        stdout: int,
        stderr: int,
        env: dict[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[bytes]:
        assert arguments == ("/usr/bin/ssh", "fixed-guest")
        assert input == payload
        calls.append(arguments)
        # Real ordinary child output exercises pipe draining. No SSH is launched.
        return real_run(
            (
                "/usr/bin/python3",
                "-I",
                "-c",
                "import sys;sys.stdin.buffer.read();sys.stderr.buffer.write(b'E'*16384);sys.exit(255)",
            ),
            input=input,
            check=check,
            stdout=stdout,
            stderr=stderr,
            env=env,
            timeout=timeout,
        )

    monkeypatch.setattr(subprocess, "run", controlled)
    with pytest.raises(module.EnrollmentError, match="exit 255"):
        runner(("/usr/bin/ssh", "fixed-guest"), data=payload)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert payload.decode() not in captured.err
    prefix = "OMARCHY_UPGRADE_SSH_FAILURE "
    assert captured.err.startswith(prefix)
    record: object = json.loads(captured.err.removeprefix(prefix))
    assert _diagnostic_record(record)
    encoded = record["stderr_base64"]
    assert isinstance(encoded, str)
    assert base64.b64decode(encoded) == b"E" * 4096
    assert record["exit"] == 255
    assert record["accepted"] is False
    assert calls == [("/usr/bin/ssh", "fixed-guest")]


def test_non_ssh_command_failure_keeps_stderr_discarded(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    runner = _command_runner(module)

    def controlled(
        arguments: tuple[str, ...],
        *,
        input: bytes | None,
        check: bool,
        stdout: int,
        stderr: int,
        env: dict[str, str],
        timeout: int,
    ) -> subprocess.CompletedProcess[bytes]:
        del input, check, stdout, env, timeout
        assert stderr == subprocess.DEVNULL
        return subprocess.CompletedProcess(arguments, 1, b"")

    monkeypatch.setattr(subprocess, "run", controlled)
    with pytest.raises(module.EnrollmentError):
        runner(("/usr/bin/ssh-keygen", "-y", "-f", "unit-fixture"))
    assert capsys.readouterr().err == ""
