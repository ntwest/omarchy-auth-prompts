"""Contracts for the root-owned standalone scoped-relay artifact."""

from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


def _source_root() -> Path:
    return Path(__file__).resolve().parent.parent / "lib"


def _builder() -> Path:
    return (
        Path(__file__).resolve().parent.parent
        / "privilege"
        / "packaging"
        / "build-scoped-relay.py"
    )


def _build(*, source_root: Path, destination: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            _builder(),
            "--source-root",
            source_root,
            destination,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )


def test_root_candidate_build_stages_the_isolated_relay_at_its_catalogue_path(
    tmp_path: Path,
) -> None:
    repository = Path(__file__).resolve().parent.parent
    candidate = tmp_path / "candidate"
    built = subprocess.run(
        [
            "make",
            "--silent",
            "build-privilege-root-relay",
            f"PRIVILEGE_ROOT_CANDIDATE={candidate}",
        ],
        cwd=repository,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert built.returncode == 0, built.stderr
    artifact = candidate / "root/privilege-scoped-relay"
    reference = tmp_path / "reference"
    assert _build(source_root=_source_root(), destination=reference).returncode == 0
    assert artifact.read_bytes() == reference.read_bytes()
    assert artifact.stat().st_mode & 0o777 == 0o755
    assert not (candidate / "user").exists()


def test_build_is_deterministic_and_contains_only_the_reviewed_sources(
    tmp_path: Path,
) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"

    initial = _build(source_root=_source_root(), destination=first)
    repeated = _build(source_root=_source_root(), destination=second)

    assert initial.returncode == repeated.returncode == 0
    assert first.read_bytes() == second.read_bytes()
    assert initial.stdout == repeated.stdout
    assert (
        initial.stdout
        == "da10482a5cba29c77eb9b132675aa0c65dd07bf24475524f9157478725f5daf1\n"
    )
    assert first.read_bytes().startswith(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == [
            "__main__.py",
            "privilege_local_channel.py",
            "privilege_origin_relay_client.py",
            "privilege_origin_v2.py",
            "privilege_origin_wire.py",
            "privilege_protocol.py",
            "privilege_protocol_v2.py",
            "privilege_requester_proof_wire.py",
            "privilege_scoped_relay.py",
            "privilege_seat_wire.py",
            "privilege_target_admission_probe.py",
            "privilege_target_exchange.py",
        ]
        assert archive.read("__main__.py") == (
            b"from privilege_scoped_relay import main\nraise SystemExit(main())\n"
        )


def test_build_refuses_an_unreviewed_local_runtime_import(tmp_path: Path) -> None:
    sources = tmp_path / "lib"
    shutil.copytree(_source_root(), sources)
    relay = sources / "privilege_scoped_relay.py"
    relay.write_text("from privilege_unreviewed import nope\n" + relay.read_text())

    completed = _build(source_root=sources, destination=tmp_path / "relay")

    assert completed.returncode != 0
    assert "unbundled module" in completed.stderr


def test_build_refuses_a_symlinked_destination(tmp_path: Path) -> None:
    destination = tmp_path / "relay"
    destination.symlink_to(tmp_path / "outside")

    completed = _build(source_root=_source_root(), destination=destination)

    assert completed.returncode != 0
    assert "destination is unsafe" in completed.stderr


def test_build_refuses_a_symlinked_destination_parent(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    parent.symlink_to(tmp_path / "outside")

    completed = _build(source_root=_source_root(), destination=parent / "relay")

    assert completed.returncode != 0
    assert "destination is unsafe" in completed.stderr


def test_standalone_artifact_runs_a_framed_origin_exchange_without_host_imports(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "privilege-scoped-relay"
    built = _build(source_root=_source_root(), destination=artifact)
    assert built.returncode == 0, built.stderr
    program = """
import sys
sys.path.insert(0, sys.argv[1])
import privilege_scoped_relay as relay
from privilege_origin_wire import OriginRelayActivateSuccess, encode_origin_relay_response

route = b'R' * 16
request = b'PRAQ\\x01\\x00' + route
response = encode_origin_relay_response(OriginRelayActivateSuccess(route_id=route))
class Reader:
    def __init__(self): self.value = len(request).to_bytes(4, 'big') + request
    def read(self, count):
        result, self.value = self.value[:count], self.value[count:]
        return result
class Writer:
    def __init__(self): self.value = b''
    def write(self, value): self.value += value; return len(value)
    def flush(self): return None
class Socket:
    def send(self, value): assert value == request; return len(value)
    def recvmsg(self, size, ancillary): return response, [], 0, None
    def close(self): return None
writer = Writer()
relay.relay(Reader(), writer, connect=Socket)
assert writer.value == len(response).to_bytes(4, 'big') + response
"""
    completed = subprocess.run(
        [sys.executable, "-I", "-c", program, str(artifact)],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )

    assert completed.returncode == 0, completed.stderr


def test_standalone_artifact_executes_its_isolated_shebang(tmp_path: Path) -> None:
    artifact = tmp_path / "privilege-scoped-relay"
    built = _build(source_root=_source_root(), destination=artifact)
    assert built.returncode == 0, built.stderr

    completed = subprocess.run(
        [artifact],
        check=False,
        capture_output=True,
        text=True,
        input="",
        timeout=5,
    )

    assert completed.returncode == 0, completed.stderr
