"""Native verifier adapter checks for detached recovery status."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from privilege_protocol import PublicKey
from privilege_status import StatusSignaturePurpose
from privilege_status_native import (
    NativeStatusRecordVerifier,
    ProductionStatusHelperIdentity,
    StatusNativeVerificationError,
    validate_production_manifest,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import Literal


_KEY = PublicKey(b"enrolled-target-key")
_RECORD = b"PST\x01\x01canonical-status-record"
_SIGNATURE = b"detached-status-signature"
_HELPER = Path("/usr/libexec/omarchy-privilege/privilege-verify")


def _response(*, key: bytes = _KEY.value, record: bytes = _RECORD) -> bytes:
    return b"".join(
        (
            b"PVFY\x01\x05",
            len(key).to_bytes(4, "big"),
            key,
            len(record).to_bytes(4, "big"),
            record,
        )
    )


@dataclass
class _Runner:
    result: subprocess.CompletedProcess[bytes]
    calls: list[tuple[Sequence[str], bytes, float, Mapping[str, str]]] = field(
        default_factory=list
    )

    def __call__(
        self,
        argv: Sequence[str],
        *,
        input: bytes,
        capture_output: Literal[True],
        check: Literal[False],
        timeout: float,
        env: Mapping[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        assert capture_output is True
        assert check is False
        self.calls.append((argv, input, timeout, env))
        return self.result


@dataclass(frozen=True)
class _HelperIdentity:
    helper: Path = _HELPER

    def require_verified_helper(self) -> Path:
        return self.helper


def test_default_verifier_captures_the_fixed_status_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Sequence[str], bytes, float, Mapping[str, str]]] = []

    def fake_require_verified_helper(self: ProductionStatusHelperIdentity) -> Path:
        del self
        return _HELPER

    def fake_run(
        argv: Sequence[str],
        *,
        input: bytes,
        capture_output: Literal[True],
        check: Literal[False],
        timeout: float,
        env: Mapping[str, str],
    ) -> subprocess.CompletedProcess[bytes]:
        assert capture_output is True
        assert check is False
        calls.append((argv, input, timeout, env))
        return subprocess.CompletedProcess(argv, 0, stdout=_response(), stderr=b"")

    monkeypatch.setattr(
        ProductionStatusHelperIdentity,
        "require_verified_helper",
        fake_require_verified_helper,
    )
    monkeypatch.setattr(subprocess, "run", fake_run)

    verified = NativeStatusRecordVerifier()(
        _RECORD,
        _SIGNATURE,
        _KEY,
        StatusSignaturePurpose.RECOVERY_STATUS_V1,
    )

    assert verified.record == _RECORD
    assert verified.key == _KEY
    assert verified.purpose is StatusSignaturePurpose.RECOVERY_STATUS_V1
    assert calls == [
        (
            (
                "/usr/libexec/omarchy-privilege/privilege-verify",
                "--role",
                "broker",
                "--purpose",
                "status",
            ),
            b"PVRQ\x01\x05"
            + len(_KEY.value).to_bytes(4, "big")
            + _KEY.value
            + len(_RECORD).to_bytes(4, "big")
            + _RECORD
            + len(_SIGNATURE).to_bytes(4, "big")
            + _SIGNATURE,
            5,
            {},
        )
    ]


@pytest.mark.parametrize(
    "result",
    [
        subprocess.CompletedProcess((), 1, stdout=b"", stderr=b"refused"),
        subprocess.CompletedProcess((), 0, stdout=b"PVFY\x01\x05", stderr=b""),
        subprocess.CompletedProcess(
            (), 0, stdout=_response(key=b"substituted"), stderr=b""
        ),
        subprocess.CompletedProcess(
            (), 0, stdout=_response(record=b"substituted"), stderr=b""
        ),
        subprocess.CompletedProcess(
            (), 0, stdout=_response() + b"trailing", stderr=b""
        ),
    ],
    ids=["nonzero", "partial", "substituted-key", "substituted-record", "trailing"],
)
def test_verifier_refuses_untrusted_or_substituted_native_results(
    result: subprocess.CompletedProcess[bytes],
) -> None:
    verifier = NativeStatusRecordVerifier.for_test(
        runner=_Runner(result),
        helper_identity=_HelperIdentity(),
    )

    with pytest.raises(StatusNativeVerificationError):
        verifier(_RECORD, _SIGNATURE, _KEY, StatusSignaturePurpose.RECOVERY_STATUS_V1)

    with pytest.raises(StatusNativeVerificationError):
        verifier(_RECORD, _SIGNATURE, _KEY, StatusSignaturePurpose.UNRELATED)


@pytest.mark.parametrize("helper", [Path("/missing"), Path("/unsafe")])
def test_verifier_refuses_an_unavailable_or_unsafe_helper(helper: Path) -> None:
    @dataclass(frozen=True)
    class RefusingIdentity:
        def require_verified_helper(self) -> Path:
            raise StatusNativeVerificationError(f"{helper} is not trusted")

    verifier = NativeStatusRecordVerifier.for_test(
        runner=_Runner(
            subprocess.CompletedProcess((), 0, stdout=_response(), stderr=b"")
        ),
        helper_identity=RefusingIdentity(),
    )

    with pytest.raises(StatusNativeVerificationError):
        verifier(_RECORD, _SIGNATURE, _KEY, StatusSignaturePurpose.RECOVERY_STATUS_V1)


def test_production_manifest_requires_the_actual_schema_one_contract() -> None:
    valid = {
        "schema": 1,
        "mode": "production",
        "version": "2026.10.29",
        "proof_provider": False,
        "source_tree_sha256": "a" * 64,
        "archive_sha256": "b" * 64,
        "recipe_sha256": "c" * 64,
    }

    validate_production_manifest(json.dumps(valid).encode())

    invalid = {**valid, "offline_verify": True}
    with pytest.raises(StatusNativeVerificationError):
        validate_production_manifest(json.dumps(invalid).encode())


def test_production_manifest_rejects_duplicate_schema_fields() -> None:
    manifest = (
        b'{"schema":1,"schema":1,"mode":"production","version":"2026.10.29",'
        b'"proof_provider":false,"source_tree_sha256":"'
        + b"a" * 64
        + b'","archive_sha256":"'
        + b"b" * 64
        + b'","recipe_sha256":"'
        + b"c" * 64
        + b'"}'
    )

    with pytest.raises(StatusNativeVerificationError):
        validate_production_manifest(manifest)
