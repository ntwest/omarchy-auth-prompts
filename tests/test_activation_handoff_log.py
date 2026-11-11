"""Exact-byte log transport and strict original-service journal framing."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TypeGuard

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import ModuleType

REPO = Path(__file__).resolve().parents[1]
HELPER = REPO / "privilege/lab/activation-handoff-log.py"


class _Codec(Protocol):
    MAX_LOG_BYTES: int
    MAX_SERIAL_BYTES: int
    CHUNK_CHARACTERS: int
    CHUNK_BYTES: int
    LogError: type[ValueError]

    def encode_records(self, contents: bytes) -> tuple[str, ...]: ...
    def decode_records(self, records: Sequence[str]) -> bytes: ...
    def decode_serial(self, serial: bytes) -> bytes: ...


def _is_codec(module: ModuleType) -> TypeGuard[_Codec]:
    return all(
        callable(getattr(module, name, None))
        for name in ("encode_records", "decode_records", "decode_serial", "LogError")
    )


@pytest.fixture
def codec(monkeypatch: pytest.MonkeyPatch) -> _Codec:
    name = "activation_handoff_log_test"
    loader = SourceFileLoader(name, str(HELPER))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    loader.exec_module(module)
    assert _is_codec(module)
    return module


def _line(
    record: str, *, pid: int = 42, service: str = "omarchy-privilege-lab-guest"
) -> bytes:
    return f"[ 1.000] {service}[{pid}]: OMARCHY_PRIVILEGE_LAB {record}\r\n".encode(
        "ascii"
    )


def _serial(records: Sequence[str]) -> bytes:
    return _line("proof_seed begin") + b"".join(_line(record) for record in records)


@pytest.mark.parametrize(
    "contents",
    [
        b"",
        b"one\n",
        b"no final newline",
        b"space  \n",
        b"tabs\t\t \n",
        b"CR\r\ninside\rline\n",
        bytes(range(256)) * 3,
    ],
)
def test_exact_byte_roundtrip(codec: _Codec, contents: bytes) -> None:
    records = codec.encode_records(contents)
    assert codec.decode_records(records) == contents
    assert codec.decode_serial(_serial(records)) == contents


def test_maximum_log_and_serial_bounds(codec: _Codec) -> None:
    assert codec.MAX_LOG_BYTES == 256 * 1024
    assert codec.CHUNK_CHARACTERS == 256
    assert codec.CHUNK_BYTES == 192
    contents = bytes(range(256)) * (codec.MAX_LOG_BYTES // 256)
    assert codec.decode_serial(_serial(codec.encode_records(contents))) == contents
    with pytest.raises(codec.LogError, match="too large"):
        codec.encode_records(contents + b"x")
    with pytest.raises(codec.LogError, match="too large"):
        codec.decode_serial(b"x" * (codec.MAX_SERIAL_BYTES + 1))


@pytest.mark.parametrize(
    "fault",
    [
        "missing_begin",
        "duplicate_begin",
        "missing_end",
        "duplicate_end",
        "missing_hash",
        "duplicate_hash",
        "reorder",
        "duplicate_chunk",
        "extra_chunk",
        "missing_chunk",
        "unknown",
        "bad_alphabet",
        "whitespace",
        "short_chunk",
        "oversize_frame",
        "zero_sequence",
        "leading_zero_sequence",
        "leading_zero_size",
        "wrong_size",
        "wrong_count",
        "oversize_count",
        "wrong_hash",
        "different_final_hash",
    ],
)
def test_malformed_frames_refuse(codec: _Codec, fault: str) -> None:
    records = list(codec.encode_records(b"x" * 400))
    if fault == "missing_begin":
        records.pop(0)
    elif fault == "duplicate_begin":
        records.insert(1, records[0])
    elif fault == "missing_end":
        records.pop(-2)
    elif fault == "duplicate_end":
        records.insert(-1, records[-2])
    elif fault == "missing_hash":
        records.pop()
    elif fault == "duplicate_hash":
        records.append(records[-1])
    elif fault == "reorder":
        records[1], records[2] = records[2], records[1]
    elif fault == "duplicate_chunk":
        records.insert(2, records[1])
    elif fault == "extra_chunk":
        records.insert(-1, records[1])
    elif fault == "missing_chunk":
        records.pop(2)
    elif fault == "unknown":
        records.insert(-1, "handoff_observer_log_unknown")
    elif fault == "bad_alphabet":
        records[1] = records[1].replace("data=", "data=_", 1)
    elif fault == "whitespace":
        records[1] = records[1].replace("data=", "data= ", 1)
    elif fault == "short_chunk":
        records[1] = records[1][:-4]
    elif fault == "oversize_frame":
        records[1] += "A" * 512
    elif fault == "zero_sequence":
        records[1] = records[1].replace("seq=1", "seq=0")
    elif fault == "leading_zero_sequence":
        records[1] = records[1].replace("seq=1", "seq=01")
    elif fault == "leading_zero_size":
        records[0] = records[0].replace("bytes=400", "bytes=0400")
    elif fault == "wrong_size":
        records[0] = records[0].replace("bytes=400", "bytes=399")
    elif fault == "wrong_count":
        records[0] = records[0].replace("chunks=3", "chunks=2")
    elif fault == "oversize_count":
        records[0] = records[0].replace("chunks=3", "chunks=999999999")
    elif fault == "wrong_hash":
        digest = records[0].rsplit("sha256=", 1)[1]
        records = [record.replace(digest, "0" * 64) for record in records]
    elif fault == "different_final_hash":
        records[-1] = "handoff_observer_log_sha256=" + "0" * 64
    else:
        raise AssertionError("unknown test fault")
    with pytest.raises(codec.LogError):
        codec.decode_serial(_serial(records))


@pytest.mark.parametrize(
    "fault",
    ["noncanonical_pad_bits", "wrong_padding", "padding_in_middle", "non_ascii"],
)
def test_base64_canonical_form(codec: _Codec, fault: str) -> None:
    records = list(
        codec.encode_records(b"f" if fault != "padding_in_middle" else b"x" * 400)
    )
    if fault == "noncanonical_pad_bits":
        records[1] = records[1].replace("Zg==", "Zh==")
    elif fault == "wrong_padding":
        records[1] = records[1].replace("Zg==", "Zg=A")
    elif fault == "padding_in_middle":
        records[1] = records[1][:-2] + "=="
    else:
        records[1] += "é"
    with pytest.raises(codec.LogError):
        codec.decode_records(records)


@pytest.mark.parametrize(
    "fault",
    [
        "foreign_pid",
        "foreign_service",
        "unframed",
        "duplicate_service_begin",
        "absent_service_begin",
        "early_pass",
        "early_case_pass",
    ],
)
def test_journal_trust_and_order(codec: _Codec, fault: str) -> None:
    records = codec.encode_records(b"exact\t \r\nbytes")
    serial = _serial(records)
    if fault == "foreign_pid":
        serial += _line(records[1], pid=99)
    elif fault == "foreign_service":
        serial += _line(records[1], service="cloud-init")
    elif fault == "unframed":
        serial += b"OMARCHY_PRIVILEGE_LAB " + records[1].encode("ascii") + b"\n"
    elif fault == "duplicate_service_begin":
        serial += _line("proof_seed begin", pid=99)
    elif fault == "absent_service_begin":
        serial = b"".join(_line(record) for record in records)
    elif fault == "early_pass":
        serial = (
            _line("proof_seed begin")
            + _line("handoff_check production_prepare passed")
            + b"".join(_line(record) for record in records)
        )
    else:
        serial = (
            _line("proof_seed begin")
            + _line("activation-handoff-success passed")
            + b"".join(_line(record) for record in records)
        )
    with pytest.raises(codec.LogError):
        codec.decode_serial(serial)


def test_journal_refuses_console_erase_prefix_before_trusted_frame(
    codec: _Codec,
) -> None:
    """Console renderer bytes must not become part of a trusted journal frame."""
    records = codec.encode_records(b"exact captured bytes\n")
    chunk_line = _line(records[1])
    contaminated = _serial(records).replace(chunk_line, b"\x1b[K" + chunk_line, 1)

    with pytest.raises(codec.LogError, match="unframed observer transport record"):
        codec.decode_serial(contaminated)


def test_verified_payload_precedes_substantive_records(codec: _Codec) -> None:
    data = (
        b"untrusted decoded text: OMARCHY_PRIVILEGE_LAB handoff_check invented passed\n"
    )
    serial = _serial(codec.encode_records(data)) + _line(
        "handoff_check production_prepare passed"
    )
    assert codec.decode_serial(serial) == data


def test_cli_roundtrip_and_exclusive_output(tmp_path: Path, codec: _Codec) -> None:
    raw, frames, serial = (tmp_path / name for name in ("raw", "frames", "serial"))
    data = b"trailing \t\r\nno final newline\x00\xff"
    raw.write_bytes(data)
    encoded = subprocess.run(
        ("/usr/bin/python3", "-I", str(HELPER), "encode", str(raw), str(frames)),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert encoded.returncode == 0, encoded.stderr
    assert encoded.stdout == b""
    assert stat.S_IMODE(frames.stat().st_mode) == 0o600
    records = frames.read_text(encoding="ascii").splitlines()
    assert codec.decode_records(records) == data
    serial.write_bytes(_serial(records))
    decoded = subprocess.run(
        ("/usr/bin/python3", "-I", str(HELPER), "decode", str(serial)),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert decoded.returncode == 0, decoded.stderr
    assert decoded.stdout == data
    again = subprocess.run(
        ("/usr/bin/python3", "-I", str(HELPER), "encode", str(raw), str(frames)),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert again.returncode == 1
    assert frames.read_text(encoding="ascii").splitlines() == records


def test_cli_rejects_before_publishing_bytes(tmp_path: Path, codec: _Codec) -> None:
    serial = tmp_path / "serial"
    records = list(codec.encode_records(b"secret body must not be partially published"))
    records[-1] = "handoff_observer_log_sha256=" + "0" * 64
    serial.write_bytes(_serial(records))
    result = subprocess.run(
        ("/usr/bin/python3", "-I", str(HELPER), "decode", str(serial)),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 1
    assert result.stdout == b""
    assert b"observer-log:" in result.stderr
    override = subprocess.run(
        (
            "/usr/bin/python3",
            "-I",
            str(HELPER),
            "decode",
            "--trusted-pid",
            "99",
            str(serial),
        ),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert override.returncode == 2
    assert override.stdout == b""


def test_guest_shell_parent_emits_encoded_frames(tmp_path: Path, codec: _Codec) -> None:
    raw = tmp_path / "raw"
    data = b"trailing  \n\t\r\nno final newline"
    raw.write_bytes(data)
    script = r"""
source "$1" activation-handoff-success
trusted_pid=$BASHPID
emit() { printf '[ 1.000] omarchy-privilege-lab-guest[%s]: OMARCHY_PRIVILEGE_LAB %s\n' "$BASHPID" "$1"; }
emit 'proof_seed begin'
publish_observer_log "$2" "$3"
emit 'handoff_check production_prepare passed'
"""
    result = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            script,
            "codec-test",
            str(REPO / "privilege/lab/activation-handoff-guest.sh"),
            str(raw),
            str(HELPER),
        ),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert codec.decode_serial(result.stdout) == data


def test_guest_shell_encode_failure_publishes_no_frame_or_pass(
    tmp_path: Path, codec: _Codec
) -> None:
    raw = tmp_path / "too-large"
    raw.write_bytes(b"x" * (codec.MAX_LOG_BYTES + 1))
    script = r"""
source "$1" activation-handoff-success
emit() { printf '[ 1.000] omarchy-privilege-lab-guest[%s]: OMARCHY_PRIVILEGE_LAB %s\n' "$BASHPID" "$1"; }
emit 'proof_seed begin'
publish_observer_log "$2" "$3"
emit 'handoff_check production_prepare passed'
"""
    result = subprocess.run(
        (
            os.environ.get("OMARCHY_TEST_BASH", "/usr/bin/bash"),
            "-c",
            script,
            "codec-test",
            str(REPO / "privilege/lab/activation-handoff-guest.sh"),
            str(raw),
            str(HELPER),
        ),
        capture_output=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 1
    assert b"handoff_observer_log_begin" not in result.stdout
    assert b"production_prepare passed" not in result.stdout
    assert not Path(str(raw) + ".frames").exists()
