"""Pinned native verification for detached recovery-status records.

Python validates the fixed production helper before invoking it. The helper
remains the only implementation that verifies a detached signature.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Final, Protocol, Self, final

from privilege_protocol import PublicKey
from privilege_status import (
    StatusSignaturePurpose,
    VerifiedStatusRecord,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from subprocess import CompletedProcess
    from typing import Literal, TypeIs


_HELPER = Path("/usr/libexec/omarchy-privilege/privilege-verify")
_MANIFEST = Path("/usr/lib/omarchy-privilege/manifest.json")
_REQUEST_MAGIC: Final = b"PVRQ\x01\x05"
_RESPONSE_MAGIC: Final = b"PVFY\x01\x05"
_MAX_PACKET_BYTES: Final = 65_536
_MAX_STATUS_RECORD_BYTES: Final = 2_048
_MAX_MANIFEST_BYTES: Final = 16_384
_SHA256: Final = re.compile(r"[0-9a-f]{64}\Z")
_REGULAR_FLAGS: Final = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
_METADATA_FLAGS: Final = os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW


class StatusNativeVerificationError(ValueError):
    """The fixed status verifier or its result cannot be trusted."""


class StatusVerifierRunner(Protocol):
    """The narrow subprocess boundary used solely by this verifier."""

    def __call__(
        self,
        argv: Sequence[str],
        *,
        input: bytes,
        capture_output: Literal[True],
        check: Literal[False],
        timeout: float,
        env: Mapping[str, str],
    ) -> CompletedProcess[bytes]:
        """Run one fixed native verifier command."""
        ...


class StatusHelperIdentity(Protocol):
    """Provide the fixed helper only after production identity checks."""

    def require_verified_helper(self) -> Path:
        """Return the fixed helper after verifying it and its release manifest."""
        ...


@final
class _Reader:
    def __init__(self, contents: bytes) -> None:
        self._contents = contents
        self._offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or size > len(self._contents) - self._offset:
            raise StatusNativeVerificationError(
                "native status verifier returned truncated data"
            )
        end = self._offset + size
        result = self._contents[self._offset : end]
        self._offset = end
        return result

    def blob(self) -> bytes:
        size = int.from_bytes(self.take(4), "big")
        if not 0 < size <= _MAX_PACKET_BYTES:
            raise StatusNativeVerificationError(
                "native status verifier returned an invalid field"
            )
        return self.take(size)

    def done(self) -> bool:
        return self._offset == len(self._contents)


def _object(value: object) -> TypeIs[dict[str, object]]:
    return isinstance(value, dict)


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _safe_directory(details: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(details.st_mode)
        and details.st_uid == 0
        and not stat.S_IMODE(details.st_mode) & 0o022
    )


def _safe_regular(details: os.stat_result, *, executable: bool) -> bool:
    return (
        stat.S_ISREG(details.st_mode)
        and details.st_uid == 0
        and not stat.S_IMODE(details.st_mode) & 0o022
        and (not executable or bool(stat.S_IMODE(details.st_mode) & 0o111))
    )


def _require_secure_ancestors(path: Path) -> None:
    for ancestor in reversed(path.parents):
        try:
            details = os.lstat(ancestor)
        except OSError as error:
            raise StatusNativeVerificationError(
                "fixed status helper path is unavailable"
            ) from error
        if not _safe_directory(details):
            raise StatusNativeVerificationError(
                "fixed status helper ancestor is unsafe"
            )


def _require_secure_regular(path: Path, *, executable: bool) -> None:
    _require_secure_ancestors(path)
    try:
        descriptor = os.open(path, _METADATA_FLAGS)
    except OSError as error:
        raise StatusNativeVerificationError(
            "fixed status helper file is unavailable"
        ) from error
    try:
        if not _safe_regular(os.fstat(descriptor), executable=executable):
            raise StatusNativeVerificationError("fixed status helper file is unsafe")
    finally:
        os.close(descriptor)


def _read_secure_file(path: Path, *, maximum: int) -> bytes:
    _require_secure_regular(path, executable=False)
    try:
        descriptor = os.open(path, _REGULAR_FLAGS)
    except OSError as error:
        raise StatusNativeVerificationError(
            "fixed status helper file is unavailable"
        ) from error
    try:
        if not _safe_regular(os.fstat(descriptor), executable=False):
            raise StatusNativeVerificationError("fixed status helper file is unsafe")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        contents = b"".join(chunks)
    except OSError as error:
        raise StatusNativeVerificationError(
            "fixed status helper file cannot be read"
        ) from error
    finally:
        os.close(descriptor)
    if len(contents) > maximum:
        raise StatusNativeVerificationError(
            "fixed status helper file exceeds its size limit"
        )
    return contents


def validate_production_manifest(contents: bytes) -> None:
    try:
        decoded: object = json.loads(contents, object_pairs_hook=_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise StatusNativeVerificationError(
            "fixed status helper manifest is invalid"
        ) from error
    expected = {
        "schema",
        "mode",
        "version",
        "proof_provider",
        "source_tree_sha256",
        "archive_sha256",
        "recipe_sha256",
    }
    if not _object(decoded) or set(decoded) != expected:
        raise StatusNativeVerificationError(
            "fixed status helper manifest has the wrong schema"
        )
    release_hashes = (
        decoded["source_tree_sha256"],
        decoded["archive_sha256"],
        decoded["recipe_sha256"],
    )
    if (
        type(decoded["schema"]) is not int
        or decoded["schema"] != 1
        or type(decoded["version"]) is not str
        or not decoded["version"]
        or decoded["mode"] != "production"
        or decoded["proof_provider"] is not False
        or any(
            not isinstance(release_hash, str) or _SHA256.fullmatch(release_hash) is None
            for release_hash in release_hashes
        )
    ):
        raise StatusNativeVerificationError(
            "fixed status helper manifest is not production"
        )


@final
class ProductionStatusHelperIdentity:
    def require_verified_helper(self) -> Path:
        """Verify the fixed release payload without accepting runtime configuration."""
        _require_secure_regular(_HELPER, executable=True)
        validate_production_manifest(
            _read_secure_file(_MANIFEST, maximum=_MAX_MANIFEST_BYTES)
        )
        return _HELPER


def _run_verifier(
    argv: Sequence[str],
    *,
    input: bytes,
    capture_output: Literal[True],
    check: Literal[False],
    timeout: float,
    env: Mapping[str, str],
) -> CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        input=input,
        capture_output=capture_output,
        check=check,
        timeout=timeout,
        env=env,
    )


def _field(value: object, *, label: str, maximum: int) -> bytes:
    if not isinstance(value, bytes) or not value or len(value) > maximum:
        raise StatusNativeVerificationError(f"status verifier {label} is invalid")
    return len(value).to_bytes(4, "big") + value


@final
class NativeStatusRecordVerifier:
    """Invoke only the installed native verifier for a status namespace record."""

    def __init__(self) -> None:
        self._runner: StatusVerifierRunner = _run_verifier
        self._helper_identity: StatusHelperIdentity = ProductionStatusHelperIdentity()

    @classmethod
    def for_test(
        cls,
        *,
        runner: StatusVerifierRunner,
        helper_identity: StatusHelperIdentity,
    ) -> Self:
        """Create the only injectable adapter seam for software-only tests."""
        verifier = cls()
        verifier._runner = runner
        verifier._helper_identity = helper_identity
        return verifier

    def __call__(
        self,
        record: bytes,
        signature: bytes,
        key: PublicKey,
        purpose: StatusSignaturePurpose,
    ) -> VerifiedStatusRecord:
        """Return the exact native-verified record or reject it completely."""
        if purpose is not StatusSignaturePurpose.RECOVERY_STATUS_V1:
            raise StatusNativeVerificationError(
                "status verifier purpose is unsupported"
            )
        request = b"".join(
            (
                _REQUEST_MAGIC,
                _field(key.value, label="key", maximum=_MAX_PACKET_BYTES),
                _field(record, label="record", maximum=_MAX_STATUS_RECORD_BYTES),
                _field(signature, label="signature", maximum=_MAX_PACKET_BYTES),
            )
        )
        if len(request) > _MAX_PACKET_BYTES:
            raise StatusNativeVerificationError(
                "status verifier request exceeds its packet limit"
            )
        helper = self._helper_identity.require_verified_helper()
        if helper != _HELPER:
            raise StatusNativeVerificationError("status verifier helper is substituted")
        try:
            completed = self._runner(
                (
                    "/usr/libexec/omarchy-privilege/privilege-verify",
                    "--role",
                    "broker",
                    "--purpose",
                    "status",
                ),
                input=request,
                capture_output=True,
                check=False,
                timeout=5,
                env={},
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise StatusNativeVerificationError(
                "native status verifier is unavailable"
            ) from error
        if completed.returncode != 0:
            raise StatusNativeVerificationError(
                "native status verifier refused the signature"
            )
        response = _Reader(completed.stdout)
        if response.take(len(_RESPONSE_MAGIC)) != _RESPONSE_MAGIC:
            raise StatusNativeVerificationError(
                "native status verifier response has the wrong header"
            )
        verified_key = response.blob()
        verified_record = response.blob()
        if (
            not response.done()
            or verified_key != key.value
            or verified_record != record
        ):
            raise StatusNativeVerificationError(
                "native status verifier returned substituted data"
            )
        return VerifiedStatusRecord(
            record=verified_record,
            key=PublicKey(verified_key),
            purpose=StatusSignaturePurpose.RECOVERY_STATUS_V1,
        )
