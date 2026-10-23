"""The Python adapter accepts only a verified native broker result."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import pytest
from privilege_protocol import (
    BrokerPurpose,
    CryptoError,
    PublicKey,
    verify_broker_record,
)


def test_proof_provider_is_never_a_production_artifact() -> None:
    """A dummy provider in a production manifest would permit a fake approval."""
    fixtures = Path(__file__).parent / "fixtures/privilege"
    proof = json.loads((fixtures / "proof-manifest.json").read_text(encoding="utf-8"))
    production = json.loads(
        (fixtures / "production-manifest.json").read_text(encoding="utf-8")
    )

    assert proof["mode"] == "proof"
    assert proof["proof_provider"] is True
    assert production["mode"] == "production"
    assert production["proof_provider"] is False


def _helper(path: Path, response: bytes) -> None:
    path.write_text(
        "#!/usr/bin/python3\n"
        "import sys\n"
        "sys.stdin.buffer.read()\n"
        f"sys.stdout.buffer.write({response!r})\n",
        encoding="utf-8",
    )
    path.chmod(0o700)


def _sshsig_raw(path: Path) -> bytes:
    lines = path.read_text(encoding="ascii").splitlines()
    encoded = "".join(line for line in lines if not line.startswith("---"))
    return base64.b64decode(encoded, validate=True)


@pytest.mark.parametrize(
    ("options", "accepted"),
    [
        pytest.param(("verify-required",), True, id="up-and-uv"),
        pytest.param((), False, id="up-only"),
        pytest.param(("no-touch-required", "verify-required"), False, id="uv-only"),
        pytest.param(("no-touch-required",), False, id="neither"),
    ],
)
def test_fake_provider_cryptographically_checks_each_approval_flag_combination(
    tmp_path: Path, options: tuple[str, ...], accepted: bool
) -> None:
    """Dropping UP or UV enforcement would accept the matching dummy-SK signature."""
    proof = Path(os.environ.get("OMARCHY_PRIVILEGE_CRYPTO_PROOF", "")).resolve()
    if not proof.is_dir():
        pytest.skip("set OMARCHY_PRIVILEGE_CRYPTO_PROOF to run the fake-provider proof")
    source = proof / "source"
    key = tmp_path / "approval"
    message = tmp_path / "message"
    askpass = tmp_path / "askpass"
    askpass.write_text("#!/usr/bin/python3\nprint('1234')\n", encoding="utf-8")
    askpass.chmod(0o700)
    message.write_bytes(b"bound invocation")
    dummy = source / "regress/misc/sk-dummy/sk-dummy.so"
    env = {
        **os.environ,
        "DISPLAY": ":proof",
        "SSH_ASKPASS": str(askpass),
        "SSH_ASKPASS_REQUIRE": "force",
        "SSH_SK_HELPER": str(source / "ssh-sk-helper"),
        "SSH_SK_PROVIDER": str(dummy),
    }
    option_args = [value for option in options for value in ("-O", option)]
    generated = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-q",
            "-t",
            "ed25519-sk",
            "-w",
            str(dummy),
            *option_args,
            "-O",
            "application=ssh:omarchy-privilege-approval-v1",
            "-N",
            "",
            "-f",
            str(key),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert generated.returncode == 0, generated.stderr.decode("utf-8", errors="replace")
    signed = subprocess.run(
        [
            str(source / "ssh-keygen"),
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            "omarchy-privilege-approval-v1",
            str(message),
        ],
        capture_output=True,
        check=False,
        env=env,
    )
    assert signed.returncode == 0, signed.stderr.decode("utf-8", errors="replace")
    public_key = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    record = message.read_bytes()
    request = b"PVRQ\x01\x04" + b"".join(
        len(value).to_bytes(4, "big") + value
        for value in (public_key, record, _sshsig_raw(message.with_suffix(".sig")))
    )
    verified = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "approval"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert (verified.returncode == 0) is accepted, verified.stderr.decode(
        "utf-8", errors="replace"
    )
    wrong_namespace = subprocess.run(
        [str(proof / "privilege-verify"), "--role", "approval", "--purpose", "route"],
        input=request,
        capture_output=True,
        check=False,
    )
    assert wrong_namespace.returncode != 0


def test_verified_native_broker_result_binds_role_key_and_purpose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Changing the helper's purpose or enrolled key must invalidate the record."""
    helper = tmp_path / "privilege-verify"
    _helper(
        helper,
        b"PVFY\x01\x02\x00\x00\x00\x03key\x00\x00\x00\x06record",
    )
    monkeypatch.setenv("OMARCHY_PRIVILEGE_VERIFY_HELPER", str(helper))

    result = verify_broker_record(
        b"record", b"signature", PublicKey(b"key"), BrokerPurpose.ORIGIN
    )

    assert result.record == b"record"
    assert result.key.value == b"key"
    assert result.purpose is BrokerPurpose.ORIGIN


@pytest.mark.parametrize(
    "response",
    [
        b"PVFY\x01\x01\x00\x00\x00\x03key\x00\x00\x00\x06record",
        b"PVFY\x01\x02\x00\x00\x00\x05other\x00\x00\x00\x06record",
        b"PVFY\x01\x02\x00\x00\x00\x03key\x00\x00\x00\x05other",
        b"debug: signature verified",
    ],
)
def test_broker_adapter_rejects_helper_result_substitution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, response: bytes
) -> None:
    """A caller cannot replace a native verification result with a status string."""
    helper = tmp_path / "privilege-verify"
    _helper(helper, response)
    monkeypatch.setenv("OMARCHY_PRIVILEGE_VERIFY_HELPER", os.fspath(helper))

    with pytest.raises(CryptoError):
        verify_broker_record(
            b"record", b"signature", PublicKey(b"key"), BrokerPurpose.ORIGIN
        )
