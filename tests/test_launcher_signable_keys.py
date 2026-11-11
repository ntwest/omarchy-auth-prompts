"""Contract tests for the opt-in, signable launcher owner-key fixture."""

from __future__ import annotations

import base64
import importlib.util
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType
    from typing import Never

    from _pytest.capture import CaptureFixture
    from _pytest.monkeypatch import MonkeyPatch


_REPO = Path(__file__).resolve().parents[1]
_ACTIVATION_FIXTURE = _REPO / "privilege/lab/install-activate-fixture.py"
_ENROLLMENT_FIXTURE = _REPO / "privilege/lab/install-enroll-fixture.py"
_MAGIC = b"openssh-key-v1\x00"
_ED25519 = b"ssh-ed25519"
_SK_ED25519 = b"sk-ssh-ed25519@openssh.com"
_APPLICATION = b"ssh:ntw"


@runtime_checkable
class _FixtureModule(Protocol):
    def read_ed25519_private_key(self, path: Path) -> tuple[bytes, bytes]: ...

    def write_signable_owner_handle(
        self, path: Path, *, secret: bytes, public: bytes
    ) -> None: ...

    def main(self) -> int: ...

    def materialize(
        self,
        *,
        candidate_sha256: str,
        profile_directory: Path,
        signable_owner_keys: bool = False,
        target_role_proof: bool = False,
    ) -> str: ...


def _load_module(monkeypatch: MonkeyPatch) -> _FixtureModule:
    enrollment_spec = importlib.util.spec_from_file_location(
        "install_enroll_fixture", _ENROLLMENT_FIXTURE
    )
    if enrollment_spec is None or enrollment_spec.loader is None:
        raise RuntimeError("cannot load enrollment fixture")
    enrollment_module = importlib.util.module_from_spec(enrollment_spec)
    monkeypatch.setitem(sys.modules, "install_enroll_fixture", enrollment_module)
    enrollment_spec.loader.exec_module(enrollment_module)

    activation_spec = importlib.util.spec_from_file_location(
        "launcher_signable_fixture", _ACTIVATION_FIXTURE
    )
    if activation_spec is None or activation_spec.loader is None:
        raise RuntimeError("cannot load activation fixture")
    activation_module: ModuleType = importlib.util.module_from_spec(activation_spec)
    activation_spec.loader.exec_module(activation_module)
    if not isinstance(activation_module, _FixtureModule):
        raise RuntimeError("activation fixture does not expose its key contract")
    return activation_module


def _string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _armor(value: bytes) -> bytes:
    return b"".join(
        (
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n",
            base64.b64encode(value),
            b"\n-----END OPENSSH PRIVATE KEY-----\n",
        )
    )


def _private_key_fixture(
    *,
    cipher: bytes = b"none",
    kdf: bytes = b"none",
    count: int = 1,
    public_type: bytes = _ED25519,
    private_type: bytes = _ED25519,
    public: bytes = b"P" * 32,
    private_public: bytes | None = None,
    secret: bytes | None = None,
    first_check: int = 0x10203040,
    second_check: int = 0x10203040,
    padding: bytes = b"\x01\x02\x03\x04\x05",
    trailing: bytes = b"",
) -> bytes:
    private_public_bytes = private_public if private_public is not None else public
    secret_bytes = secret if secret is not None else b"S" * 32 + private_public_bytes
    public_blob = _string(public_type) + _string(public)
    private_block = b"".join(
        (
            first_check.to_bytes(4, "big"),
            second_check.to_bytes(4, "big"),
            _string(private_type),
            _string(private_public_bytes),
            _string(secret_bytes),
            _string(b""),
            padding,
        )
    )
    return _armor(
        b"".join(
            (
                _MAGIC,
                _string(cipher),
                _string(kdf),
                _string(b""),
                count.to_bytes(4, "big"),
                _string(public_blob),
                _string(private_block),
                trailing,
            )
        )
    )


def _read_string(contents: bytes, position: int) -> tuple[bytes, int]:
    length = int.from_bytes(contents[position : position + 4], "big")
    start = position + 4
    return contents[start : start + length], start + length


def _decode_armor(path: Path) -> bytes:
    lines = path.read_bytes().splitlines()
    return base64.b64decode(b"".join(lines[1:-1]), validate=True)


def test_parser_accepts_an_actual_ssh_keygen_ed25519_container(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    module = _load_module(monkeypatch)
    path = tmp_path / "owner"
    completed = subprocess.run(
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
        ),
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert completed.returncode == 0

    secret, public = module.read_ed25519_private_key(path)

    encoded_public = path.with_suffix(".pub").read_text(encoding="ascii").split()[1]
    assert base64.b64decode(encoded_public, validate=True) == _string(
        _ED25519
    ) + _string(public)
    assert len(secret) == 64
    assert secret[32:] == public


@pytest.mark.parametrize(
    "fixture",
    [
        pytest.param(_private_key_fixture(cipher=b"aes256-ctr"), id="cipher"),
        pytest.param(_private_key_fixture(kdf=b"bcrypt"), id="kdf"),
        pytest.param(_private_key_fixture(count=2), id="key-count"),
        pytest.param(
            _private_key_fixture(public_type=b"ssh-ed25518"), id="public-type"
        ),
        pytest.param(
            _private_key_fixture(private_type=b"ssh-ed25518"), id="private-type"
        ),
        pytest.param(_private_key_fixture(second_check=0x50607080), id="checkints"),
        pytest.param(_private_key_fixture(secret=b"S" * 63), id="secret-length"),
        pytest.param(
            _private_key_fixture(private_public=b"Q" * 32), id="public-mismatch"
        ),
        pytest.param(
            _private_key_fixture(padding=b"\x02\x03\x04\x05\x06"), id="padding"
        ),
        pytest.param(_private_key_fixture(trailing=b"x"), id="trailing"),
        pytest.param(b"not OpenSSH armor", id="malformed-armor"),
    ],
)
def test_parser_rejects_non_signable_ed25519_containers(
    tmp_path: Path, monkeypatch: MonkeyPatch, fixture: bytes
) -> None:
    module = _load_module(monkeypatch)
    path = tmp_path / "owner"
    path.write_bytes(fixture)

    with pytest.raises(ValueError):
        module.read_ed25519_private_key(path)


def test_parser_rejects_oversized_armor_before_opening_it(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    module = _load_module(monkeypatch)
    path = tmp_path / "owner"
    path.write_bytes(b"x" * (32 * 1024))

    def reject_open(*args: object, **kwargs: object) -> Never:
        raise AssertionError("oversized key should not be opened")

    monkeypatch.setattr(Path, "open", reject_open)

    with pytest.raises(ValueError, match="armor is too large"):
        module.read_ed25519_private_key(path)


def test_encoder_writes_the_sk_dummy_signable_secret_and_public(
    tmp_path: Path, monkeypatch: MonkeyPatch
) -> None:
    module = _load_module(monkeypatch)
    public = b"P" * 32
    secret = b"S" * 32 + public
    path = tmp_path / "owner"

    module.write_signable_owner_handle(path, secret=secret, public=public)

    contents = _decode_armor(path)
    assert contents.startswith(_MAGIC)
    position = len(_MAGIC)
    cipher, position = _read_string(contents, position)
    kdf, position = _read_string(contents, position)
    kdf_options, position = _read_string(contents, position)
    assert (cipher, kdf, kdf_options) == (b"none", b"none", b"")
    assert int.from_bytes(contents[position : position + 4], "big") == 1
    position += 4
    public_blob, position = _read_string(contents, position)
    assert public_blob == _string(_SK_ED25519) + _string(public) + _string(_APPLICATION)
    private, position = _read_string(contents, position)
    assert position == len(contents)

    private_position = 8
    key_type, private_position = _read_string(private, private_position)
    stored_public, private_position = _read_string(private, private_position)
    application, private_position = _read_string(private, private_position)
    flags = private[private_position]
    private_position += 1
    key_handle, private_position = _read_string(private, private_position)
    reserved, private_position = _read_string(private, private_position)
    comment, private_position = _read_string(private, private_position)
    assert key_type == _SK_ED25519
    assert stored_public == public
    assert application == _APPLICATION
    assert flags == 0x05
    assert key_handle == secret
    assert reserved == b""
    assert comment == b""
    assert private[private_position:] == bytes(
        range(1, len(private) - private_position + 1)
    )
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    ("arguments", "expected_signable", "expected_target_role_proof"),
    [
        pytest.param(["candidate", "profile"], False, False, id="legacy"),
        pytest.param(
            ["--signable-owner-keys", "candidate", "profile"],
            True,
            False,
            id="signable",
        ),
        pytest.param(
            [
                "--signable-owner-keys",
                "--target-role-proof",
                "candidate",
                "profile",
            ],
            True,
            True,
            id="target-role",
        ),
        pytest.param(
            [
                "--target-role-proof",
                "--signable-owner-keys",
                "candidate",
                "profile",
            ],
            True,
            True,
            id="target-role-reversed",
        ),
    ],
)
def test_cli_preserves_legacy_arguments_and_opt_in_flag(
    monkeypatch: MonkeyPatch,
    capsys: CaptureFixture[str],
    arguments: Sequence[str],
    expected_signable: bool,
    expected_target_role_proof: bool,
) -> None:
    module = _load_module(monkeypatch)
    calls: list[tuple[str, Path, bool, bool]] = []

    def materialize(
        *,
        candidate_sha256: str,
        profile_directory: Path,
        signable_owner_keys: bool = False,
        target_role_proof: bool = False,
    ) -> str:
        calls.append(
            (
                candidate_sha256,
                profile_directory,
                signable_owner_keys,
                target_role_proof,
            )
        )
        return "plan"

    monkeypatch.setattr(module, "materialize", materialize)
    monkeypatch.setattr(sys, "argv", ["install-activate-fixture.py", *arguments])

    assert module.main() == 0
    assert capsys.readouterr().out == "plan\n"
    assert calls == [
        ("candidate", Path("profile"), expected_signable, expected_target_role_proof)
    ]


@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param([], id="empty"),
        pytest.param(["--signable-owner-keys"], id="flag-only"),
        pytest.param(["--unknown", "candidate", "profile"], id="unknown-flag"),
        pytest.param(["candidate"], id="missing-profile"),
    ],
)
def test_cli_rejects_incomplete_or_unknown_arguments(
    monkeypatch: MonkeyPatch, arguments: Sequence[str]
) -> None:
    module = _load_module(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["install-activate-fixture.py", *arguments])

    assert module.main() == 64
