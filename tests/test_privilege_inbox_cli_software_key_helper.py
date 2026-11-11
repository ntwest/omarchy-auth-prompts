"""The guest software-key adapter may rewrite only one checked provider field."""

from __future__ import annotations

import importlib.util
import io
import struct
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

_ROOT = Path(__file__).resolve().parents[1]


def _module() -> ModuleType:
    path = _ROOT / "privilege/lab/inbox-cli-software-key-helper.py"
    spec = importlib.util.spec_from_file_location("inbox_cli_software_key_helper", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _sign_frame(
    module: ModuleType,
    *,
    version: int = 5,
    request_type: int = 1,
    provider: bytes = b"internal",
    algorithm: bytes = b"",
    trailing: bytes = b"",
) -> bytes:
    payload = (
        bytes((version,))
        + struct.pack(">I", request_type)
        + b"\x01"
        + struct.pack(">I", 3)
        + _string(b"serialized-security-key")
        + _string(provider)
        + _string(b"signed-message")
        + _string(algorithm)
        + struct.pack(">I", 5)
        + _string(b"")
        + trailing
    )
    assert len(payload) <= module._FRAME_LIMIT
    return struct.pack(">I", len(payload)) + payload


def test_rewrite_preserves_every_sign_field_except_internal_provider() -> None:
    module = _module()
    original = _sign_frame(module)
    rewritten = module.rewrite_sign_request(original)
    expected = _sign_frame(module, provider=module._PROOF_PROVIDER)
    assert rewritten == expected
    assert original != rewritten


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        struct.pack(">I", 65_537),
    ],
)
def test_rewrite_rejects_bad_outer_frames(frame: bytes) -> None:
    module = _module()
    with pytest.raises(module.ProtocolError):
        module.rewrite_sign_request(frame)


def test_rewrite_rejects_every_noncanonical_sign_request() -> None:
    module = _module()
    frames = (
        _sign_frame(module, version=4),
        _sign_frame(module, request_type=2),
        _sign_frame(module, provider=b"external"),
        _sign_frame(module, algorithm=b"not\0a-c-string"),
        _sign_frame(module, trailing=b"unexpected"),
    )
    for frame in frames:
        with pytest.raises(module.ProtocolError):
            module.rewrite_sign_request(frame)


def test_read_helper_frame_rejects_truncation_and_oversized_length() -> None:
    module = _module()
    with pytest.raises(module.ProtocolError):
        module.read_helper_frame(io.BytesIO(struct.pack(">I", 4) + b"x"))
    with pytest.raises(module.ProtocolError):
        module.read_helper_frame(io.BytesIO(struct.pack(">I", 65_537)))


def test_host_guard_refuses_before_running_proof_helper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    called = False

    def unexpected_run(*args: object, **kwargs: object) -> SimpleNamespace:
        del args, kwargs
        nonlocal called
        called = True
        raise AssertionError("host guard reached proof helper")

    monkeypatch.setattr(module.os, "getuid", lambda: 0)
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(module.subprocess, "run", unexpected_run)
    assert module.main() == 69
    assert not called


def test_run_helper_uses_fixed_path_timeout_and_inherited_standard_streams(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _module()
    frame = _sign_frame(module)
    observed: dict[str, object] = {}

    def recorded_run(*args: object, **kwargs: object) -> SimpleNamespace:
        observed["args"] = args
        observed["kwargs"] = kwargs
        return SimpleNamespace(returncode=17)

    monkeypatch.setattr(module.subprocess, "run", recorded_run)
    assert module.run_helper(frame) == 17
    assert observed == {
        "args": ((module._PROOF_HELPER,),),
        "kwargs": {
            "input": frame,
            "check": False,
            "timeout": 10,
            "env": {"PATH": "/usr/bin:/bin"},
        },
    }
