"""Software-key proof that PST records have their own strict broker signature domain."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

import pytest

# Fixed vectors from the native PST codec, including a binary boot identity with NUL.
CHALLENGE = bytes.fromhex(
    "50535401010102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "0000000000000007"
    "000000020102000000020304"
    "000003e8"
    "00000006fc23ac00"
)
PROOF = bytes.fromhex(
    "50535401020102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    "000000020304000003e8"
)
OUTCOME = bytes.fromhex(
    "50535401030102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    "030000002a"
)


@pytest.fixture(scope="module")
def proof_helper() -> Path:
    configured = os.environ.get("OMARCHY_PRIVILEGE_CRYPTO_PROOF")
    if not configured:
        pytest.skip("set OMARCHY_PRIVILEGE_CRYPTO_PROOF to exercise the software helper")
    helper = Path(configured).resolve()
    assert (helper / "privilege-broker-sign").is_file()
    assert (helper / "privilege-verify").is_file()
    return helper


@pytest.fixture
def software_key(tmp_path: Path) -> tuple[Path, bytes]:
    key = tmp_path / "broker"
    generated = subprocess.run(
        ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        capture_output=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr.decode(errors="replace")
    public = base64.b64decode(key.with_suffix(".pub").read_text().split()[1], validate=True)
    return key, public


def _request(public: bytes, record: bytes, signature: bytes, purpose: int = 5) -> bytes:
    return b"PVRQ\x01" + bytes((purpose,)) + b"".join(
        len(part).to_bytes(4, "big") + part for part in (public, record, signature)
    )


def _sign(helper: Path, key: Path, record: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(helper / "privilege-broker-sign"), "--purpose", "status", "--key", str(key)],
        input=record,
        capture_output=True,
        check=False,
    )


@pytest.mark.parametrize("record", [CHALLENGE, PROOF, OUTCOME], ids=["challenge", "proof", "outcome"])
def test_status_records_use_a_dedicated_broker_signature(
    proof_helper: Path, software_key: tuple[Path, bytes], record: bytes
) -> None:
    key, public = software_key
    signed = _sign(proof_helper, key, record)
    assert signed.returncode == 0, signed.stderr.decode(errors="replace")
    verified = subprocess.run(
        [str(proof_helper / "privilege-verify"), "--role", "broker", "--purpose", "status"],
        input=_request(public, record, signed.stdout),
        capture_output=True,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr.decode(errors="replace")
    assert verified.stdout.startswith(b"PVFY\x01\x05")
    for role, purpose in (("approval", "status"), ("broker", "origin"), ("broker", "challenge")):
        rejected = subprocess.run(
            [str(proof_helper / "privilege-verify"), "--role", role, "--purpose", purpose],
            input=_request(public, record, signed.stdout),
            capture_output=True,
            check=False,
        )
        assert rejected.returncode != 0


@pytest.mark.parametrize(
    "record",
    [
        CHALLENGE[:4] + b"\x04" + CHALLENGE[5:],
        CHALLENGE[:3] + b"\x02" + CHALLENGE[4:],
        CHALLENGE[:-1],
        CHALLENGE + b"x",
        CHALLENGE[:69] + b"\x00\x00\x00\x1f" + CHALLENGE[73:],
        CHALLENGE[:113] + b"\x00\x00\x00\x00" + CHALLENGE[117:],
        CHALLENGE[:37] + bytes(32) + CHALLENGE[69:],
        CHALLENGE[:125] + bytes(4) + CHALLENGE[129:],
        CHALLENGE[:129] + bytes(8),
        CHALLENGE + bytes(2049),
        PROOF[:-1],
        PROOF + b"x",
        OUTCOME[:101] + b"\x05" + OUTCOME[102:],
        OUTCOME[:-1],
        OUTCOME + b"x",
        OUTCOME[:101] + b"\x04\x00\x00\x00\x00",
        b"PAP\x01" + OUTCOME[4:],
    ],
)
def test_status_signer_refuses_noncanonical_records(
    proof_helper: Path, software_key: tuple[Path, bytes], record: bytes
) -> None:
    key, _ = software_key
    assert _sign(proof_helper, key, record).returncode != 0


def test_status_verifier_rejects_wrong_namespace_and_modified_record(
    proof_helper: Path, software_key: tuple[Path, bytes], tmp_path: Path
) -> None:
    key, public = software_key
    message = tmp_path / "challenge"
    message.write_bytes(CHALLENGE)
    wrong_signature = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n",
         "omarchy-privilege-challenge-v1", str(message)],
        capture_output=True,
        check=False,
    )
    assert wrong_signature.returncode == 0
    armor = message.with_suffix(".sig").read_text(encoding="ascii").splitlines()
    raw_signature = base64.b64decode(
        "".join(line for line in armor if not line.startswith("---")), validate=True
    )
    wrong = subprocess.run(
        [str(proof_helper / "privilege-verify"), "--role", "broker", "--purpose", "status"],
        input=_request(public, CHALLENGE, raw_signature),
        capture_output=True,
        check=False,
    )
    assert wrong.returncode != 0

    signed = _sign(proof_helper, key, CHALLENGE)
    assert signed.returncode == 0
    modified = subprocess.run(
        [str(proof_helper / "privilege-verify"), "--role", "broker", "--purpose", "status"],
        input=_request(public, CHALLENGE[:-1] + bytes((CHALLENGE[-1] ^ 1,)), signed.stdout),
        capture_output=True,
        check=False,
    )
    assert modified.returncode != 0


@pytest.mark.parametrize(
    "record",
    [
        CHALLENGE[:-1],
        CHALLENGE[:5] + bytes(16) + CHALLENGE[21:],
        PROOF[:4] + b"\x09" + PROOF[5:],
        OUTCOME[:101] + b"\x04\x00\x00\x00\x00",
        OUTCOME + b"trailing",
    ],
)
def test_status_verifier_rejects_signed_noncanonical_records(
    proof_helper: Path,
    software_key: tuple[Path, bytes],
    tmp_path: Path,
    record: bytes,
) -> None:
    key, public = software_key
    message = tmp_path / "record"
    message.write_bytes(record)
    signed = subprocess.run(
        ["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n",
         "omarchy-privilege-status-v1", str(message)],
        capture_output=True,
        check=False,
    )
    assert signed.returncode == 0
    armor = message.with_suffix(".sig").read_text(encoding="ascii").splitlines()
    signature = base64.b64decode(
        "".join(line for line in armor if not line.startswith("---")), validate=True
    )
    rejected = subprocess.run(
        [str(proof_helper / "privilege-verify"), "--role", "broker", "--purpose", "status"],
        input=_request(public, record, signature),
        capture_output=True,
        check=False,
    )
    assert rejected.returncode != 0
