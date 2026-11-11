"""Prepare reproducible two-phase seeds; only an explicit run boots the pair."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType
    from typing import TypeGuard


class HarnessError(ValueError):
    """Pinned inputs cannot establish the requested paired fixture."""


class Pair(Protocol):
    GuestInputs: Callable[..., object]
    GraphicsInputs: Callable[..., object]

    def verify_file(self, path: Path, expected: str) -> None: ...
    def verify_graphics(self, inputs: object) -> None: ...
    def verify_prepared_build(self, prepared: Path, expected: str) -> Path: ...
    def network_record(self, role: Literal["main", "laptop"], nonce: str) -> bytes: ...
    def collect_pair(self, **kwargs: object) -> Path: ...


class Fixture(Protocol):
    def copy_candidate(self, current: Path, expected: str, output: Path) -> None: ...
    def approval_bundle(
        self, root: Path, expected: str, candidate: str
    ) -> dict[str, bytes]: ...
    def legacy_candidate(
        self, current: Path, expected: str, fixture: Path, output: Path
    ) -> str: ...


class Release(Protocol):
    MANIFEST_SHA256: str

    def copy_prebuilt_release(
        self, source: Path, destination: Path, expected: str
    ) -> None: ...


class Enrollment(Protocol):
    def decode_facts(
        self, encoded: bytes, *, role: Literal["main", "laptop"], nonce: str
    ) -> object: ...


_FIELDS = {
    "version",
    "phase",
    "nonce",
    "source",
    "prepared",
    "candidate",
    "legacy_fixture",
    "main",
    "laptop",
    "previous",
    "graphics",
    "qemu_img_sha256",
}
_VETTED_SOURCE: dict[Path, bytes] = {}
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_SCRIPTS = (
    "upgrade-pair.py",
    "upgrade-pair-enrollment.py",
    "upgrade-pair-harness.py",
    "upgrade-fixture.py",
    "install-image-fixture.py",
)


def minimal_environment() -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/nonexistent",
    }


def _object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _pair(module: ModuleType) -> TypeGuard[Pair]:
    return callable(getattr(module, "collect_pair", None))


def _fixture(module: ModuleType) -> TypeGuard[Fixture]:
    return callable(getattr(module, "legacy_candidate", None))


def _release(module: ModuleType) -> TypeGuard[Release]:
    return callable(getattr(module, "copy_prebuilt_release", None))


def _enrollment(module: ModuleType) -> TypeGuard[Enrollment]:
    return callable(getattr(module, "decode_facts", None))


def _canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def _sha(encoded: bytes) -> str:
    return hashlib.sha256(encoded).hexdigest()


def _pin(value: object) -> str:
    if not isinstance(value, str) or _HASH.fullmatch(value) is None:
        raise HarnessError("invalid pinned digest")
    return value


def _path(value: object) -> Path:
    if not isinstance(value, str):
        raise HarnessError("path must be explicit")
    path = Path(value)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(character in value for character in (",", "\n", "\r", "\0"))
        or any(part.is_symlink() for part in (path, *path.parents))
        or "privilege/native/build" in value
    ):
        raise HarnessError("unsafe or protected path")
    return path


def _unique(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise HarnessError("duplicate input field")
        result[key] = value
    return result


def _regular_bytes(path: Path, limit: int) -> bytes:
    _path(str(path))
    descriptor = os.open(
        path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise HarnessError("input is not a bounded regular file")
        with os.fdopen(os.dup(descriptor), "rb") as stream:
            contents = stream.read(limit + 1)
        after = os.fstat(descriptor)
        if (
            len(contents) > limit
            or len(contents) != before.st_size
            or (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns)
        ):
            raise HarnessError("input changed while reading")
        return contents
    finally:
        os.close(descriptor)


def _json(path: Path, expected: str) -> dict[str, object]:
    _path(str(path))
    encoded = _regular_bytes(path, 32768)
    if len(encoded) > 32768 or _sha(encoded) != _pin(expected):
        raise HarnessError("input bytes or digest differ")
    value: object = json.loads(encoded, object_pairs_hook=_unique)
    if not _object(value) or _canonical(value) != encoded:
        raise HarnessError("input must be canonical JSON")
    return value


def _reference(value: object) -> tuple[Path, str]:
    if not _object(value) or set(value) != {"path", "sha256"}:
        raise HarnessError("invalid pinned reference")
    return _path(value["path"]), _pin(value["sha256"])


def validate_config(config: dict[str, object]) -> None:
    expected_fields = _FIELDS | (
        {"user_release"} if config.get("phase") == 2 else set[str]()
    )
    if "blocker" in config and config.get("phase") == 2:
        expected_fields.add("blocker")
    if (
        set(config) != expected_fields
        or type(config["version"]) is not int
        or config["version"] != 1
        or type(config["phase"]) is not int
        or config["phase"] not in {1, 2}
    ):
        raise HarnessError("unknown configuration fields or phase")
    _pin(config["nonce"])
    _pin(config["qemu_img_sha256"])
    for name in ("source", "prepared", "candidate", "legacy_fixture"):
        _reference(config[name])
    for role in ("main", "laptop"):
        value = config[role]
        if (
            not _object(value)
            or set(value)
            != {"root", "root_sha256", "data", "data_sha256", "data_format"}
            or not isinstance(value["data_format"], str)
            or value["data_format"] not in {"raw", "qcow2"}
        ):
            raise HarnessError("invalid guest image record")
        for name in ("root", "data"):
            _path(value[name])
            _pin(value[name + "_sha256"])
    graphics = config["graphics"]
    if not _object(graphics) or set(graphics) != {"module_directory", "provenance"}:
        raise HarnessError("reviewed private graphics inputs are required")
    _path(graphics["module_directory"])
    _path(graphics["provenance"])
    if config["phase"] == 1:
        if config["previous"] is not None:
            raise HarnessError("phase one cannot reuse a previous pair")
    else:
        _reference(config["previous"])
        _reference(config["user_release"])
        if "blocker" in config:
            blocker = config["blocker"]
            if not _object(blocker) or set(blocker) != {
                "candidate",
                "approval",
                "installer_sha256",
            }:
                raise HarnessError("invalid optional blocker inputs")
            _reference(blocker["candidate"])
            _reference(blocker["approval"])
            _pin(blocker["installer_sha256"])


def load_verified_source(path: Path, name: str) -> ModuleType:
    contents = _VETTED_SOURCE.get(path)
    if contents is None:
        raise HarnessError("helper lacks retained verified execution bytes")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(contents, str(path), "exec"), module.__dict__)
    return module


def _copy_source(source: Path, target: Path) -> None:
    contents = _VETTED_SOURCE.get(source)
    if contents is None:
        raise HarnessError("seed source lacks retained verified bytes")
    with target.open("xb") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())


def verify_source(snapshot: Path, expected: str) -> bytes:
    # Execute the trusted local verifier before any code from the proposed snapshot.
    verifier = Path(__file__).with_name("upgrade-run.sh")
    verified = subprocess.run(
        (
            "/usr/bin/bash",
            "-c",
            'source "$1"; upgrade_source_manifest "$2" "$3"',
            "pair-verify",
            str(verifier),
            str(snapshot),
            _pin(expected),
        ),
        check=True,
        timeout=120,
        stdout=subprocess.PIPE,
        env=minimal_environment(),
    )
    if _sha(verified.stdout) != expected:
        raise HarnessError("source manifest output differs")
    status = subprocess.run(
        (
            "/usr/bin/git",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(snapshot),
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            ".",
            ":!privilege/native/build",
            ":!.privilege-build",
        ),
        check=True,
        capture_output=True,
        timeout=30,
        env=minimal_environment(),
    )
    if status.stdout:
        raise HarnessError("snapshot must be clean")
    for name in (*_SCRIPTS, "upgrade-pair-guest.sh", "upgrade-pair-run.sh"):
        if not (snapshot / "privilege/lab" / name).is_file():
            raise HarnessError("snapshot lacks paired fixture source")
    return verified.stdout


def stage_verified_source(
    source: Path, manifest: bytes, expected: str, destination: Path
) -> Path:
    """Copy exact manifest bytes through retained no-follow directory/file FDs."""
    _path(str(source))
    _path(str(destination))
    if len(manifest) > 4 * 1024 * 1024 or _sha(manifest) != _pin(expected):
        raise HarnessError("staged source manifest differs")
    entries: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for row in manifest.splitlines():
        if len(row) < 67 or row[64:66] != b"  ":
            raise HarnessError("invalid source manifest row")
        digest = _pin(row[:64].decode("ascii"))
        relative = Path(os.fsdecode(row[66:]))
        if (
            relative.is_absolute()
            or not relative.parts
            or ".." in relative.parts
            or relative in seen
            or any(part in {".git", ".privilege-build"} for part in relative.parts)
            or str(relative).startswith("privilege/native/build")
            or any(char in str(relative) for char in ("\n", "\r", "\\"))
        ):
            raise HarnessError("unsafe source manifest path")
        entries.append((relative, digest))
        seen.add(relative)
    if not entries:
        raise HarnessError("source manifest is empty")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    (destination / ".nobackup").touch()
    root_fd = os.open(
        source, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        for relative, expected_digest in entries:
            directory = os.dup(root_fd)
            descriptor = -1
            try:
                for part in relative.parts[:-1]:
                    next_directory = os.open(
                        part,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                        dir_fd=directory,
                    )
                    os.close(directory)
                    directory = next_directory
                descriptor = os.open(
                    relative.name,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=directory,
                )
                before = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(before.st_mode)
                    or not 0 <= before.st_size <= 64 * 1024 * 1024
                ):
                    raise HarnessError("source is not a bounded regular file")
                target = destination / relative
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                digest = hashlib.sha256()
                count = 0
                with target.open("xb") as output:
                    while chunk := os.read(descriptor, 1024 * 1024):
                        count += len(chunk)
                        if count > before.st_size:
                            raise HarnessError("source grew during copy")
                        digest.update(chunk)
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                after = os.fstat(descriptor)
                if (
                    count != before.st_size
                    or digest.hexdigest() != expected_digest
                    or (
                        before.st_dev,
                        before.st_ino,
                        before.st_size,
                        before.st_mtime_ns,
                        before.st_ctime_ns,
                    )
                    != (
                        after.st_dev,
                        after.st_ino,
                        after.st_size,
                        after.st_mtime_ns,
                        after.st_ctime_ns,
                    )
                ):
                    raise HarnessError("source changed after verification")
                target.chmod(0o500 if before.st_mode & 0o111 else 0o400)
                # Retain the exact bytes just authenticated, never reread this path for execution.
                descriptor_copy = os.dup(descriptor)
                try:
                    os.lseek(descriptor_copy, 0, os.SEEK_SET)
                    vetted = os.read(descriptor_copy, before.st_size + 1)
                finally:
                    os.close(descriptor_copy)
                if len(vetted) != before.st_size or _sha(vetted) != expected_digest:
                    raise HarnessError("retained source bytes differ")
                _VETTED_SOURCE[target] = vetted
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
                os.close(directory)
    finally:
        os.close(root_fd)
    return destination


def restage_prepared_source(preparation: Path, expected: str) -> Path:
    manifest = _regular_bytes(preparation / "source-inputs.sha256", 4 * 1024 * 1024)
    parent = Path(tempfile.mkdtemp(prefix="verified-use.", dir=preparation))
    (parent / ".nobackup").touch()
    return stage_verified_source(
        preparation / "verified-source", manifest, expected, parent / "source"
    )


_DESKTOP_DIAGNOSTICS = frozenset(
    {
        b"OMARCHY_UPGRADE_PAIR_DESKTOP actual_gui_ready=1 accepted=false",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP software_token_started=1 retained_backend=true accepted=false",
        b"OMARCHY_UPGRADE_PAIR_DESKTOP software_token_stopped=1 original_acl_restored=true accepted=false",
    }
)
_JOURNAL_PREFIX = re.compile(
    rb"\[ {0,16}[0-9]{1,10}\.[0-9]{1,9}\] omarchy-privilege-lab-guest\[([1-9][0-9]{0,9})\]: (.*)"
)


def normalize_serial_record(line: bytes, marker: bytes) -> bytes:
    """Accept only a full plain record or the exact bounded guest service prefix."""
    if line.startswith(marker):
        return line
    match = _JOURNAL_PREFIX.fullmatch(line)
    if (
        match is None
        or int(match[1]) > 2_147_483_647
        or not match[2].startswith(marker)
    ):
        raise HarnessError("malformed paired protocol marker or journal prefix")
    return match[2]


def _protocol_lines(raw: bytes) -> list[bytes]:
    records: list[bytes] = []
    for line in raw.splitlines():
        if b"OMARCHY_UPGRADE_PAIR" not in line:
            continue
        line = normalize_serial_record(line, b"OMARCHY_UPGRADE_PAIR")
        if line in _DESKTOP_DIAGNOSTICS:
            continue  # Actual desktop diagnostics are explicitly non-proof.
        supported = (
            re.fullmatch(rb"OMARCHY_UPGRADE_PAIR_PUBLIC [A-Za-z0-9+/]+={0,2}", line)
            or re.fullmatch(
                rb"OMARCHY_UPGRADE_PAIR phase=1 role=(main|laptop) complete=1 accepted=false",
                line,
            )
            or re.fullmatch(
                rb"OMARCHY_UPGRADE_PAIR phase=2 role=(main|laptop) boundary=interactive-native-activation accepted=false",
                line,
            )
        )
        terminal = re.fullmatch(
            rb"OMARCHY_UPGRADE_PAIR guest_exit=(0|[1-9][0-9]{0,2}) accepted=false", line
        )
        if supported is None and (terminal is None or int(terminal[1]) > 255):
            raise HarnessError("unknown or malformed paired protocol record")
        records.append(line)
    return records


def _terminal(records: list[bytes], boundary: bytes) -> None:
    if len(records) < 2 or records[-2:] != [
        boundary,
        b"OMARCHY_UPGRADE_PAIR guest_exit=0 accepted=false",
    ]:
        raise HarnessError("guest lacks one final successful exit after its boundary")
    if any(b"guest_exit" in record for record in records[:-1]):
        raise HarnessError("duplicate or earlier terminal guest exit")


def extract_public(
    serial: Path, role: Literal["main", "laptop"], nonce: str, enrollment: Enrollment
) -> bytes:
    return _public_from_serial(
        _regular_bytes(serial, 16 * 1024 * 1024), role, nonce, enrollment
    )


def _public_from_serial(
    raw: bytes, role: Literal["main", "laptop"], nonce: str, enrollment: Enrollment
) -> bytes:
    records = _protocol_lines(raw)
    boundary = (
        "OMARCHY_UPGRADE_PAIR phase=1 role=" + role + " complete=1 accepted=false"
    ).encode()
    if len(records) != 3 or not records[0].startswith(b"OMARCHY_UPGRADE_PAIR_PUBLIC "):
        raise HarnessError(
            "phase one lacks unique actual public facts and successful boundary"
        )
    _terminal(records, boundary)
    encoded = base64.b64decode(
        records[0].removeprefix(b"OMARCHY_UPGRADE_PAIR_PUBLIC "), validate=True
    )
    enrollment.decode_facts(encoded, role=role, nonce=nonce)
    return encoded


def revalidate_phase1(
    collection: Path, expected: str, nonce: str, enrollment: Enrollment
) -> dict[str, object]:
    """Read-only revalidation; never rewrites the original failed semantic artifact."""
    status = _json(collection / "collection.json", expected)
    if (
        status.get("nonce") != _pin(nonce)
        or status.get("collection") != "complete"
        or status.get("cleanup_failed") is not False
        or status.get("accepted") is not False
        or status.get("transport") != "qemu-unix-socketpair"
    ):
        raise HarnessError("phase-one transport evidence is not clean and bound")
    evidence: dict[str, object] = {
        "version": 1,
        "accepted": False,
        "revalidation": "actual-phase1-public-facts",
        "collection_sha256": expected,
        "nonce": nonce,
    }
    for role in ("main", "laptop"):
        path = collection / role / "serial.log"
        raw = _regular_bytes(path, 16 * 1024 * 1024)
        public = _public_from_serial(raw, role, nonce, enrollment)
        evidence[role + "_public_sha256"] = _sha(public)
        evidence[role + "_serial_sha256"] = _sha(raw)
    return evidence


def validate_guest_boundary(
    serial: Path,
    role: Literal["main", "laptop"],
    phase: int,
    nonce: str,
    enrollment: Enrollment,
) -> None:
    if phase == 1:
        extract_public(serial, role, nonce, enrollment)
        return
    if phase != 2:
        raise HarnessError("unknown guest phase")
    records = _protocol_lines(_regular_bytes(serial, 16 * 1024 * 1024))
    boundary = (
        "OMARCHY_UPGRADE_PAIR phase=2 role="
        + role
        + " boundary=interactive-native-activation accepted=false"
    ).encode()
    if len(records) != 2:
        raise HarnessError("phase two lacks its actual native activation boundary")
    try:
        _terminal(records, boundary)
    except HarnessError as error:
        raise HarnessError(
            "phase two lacks its actual native activation boundary: " + str(error)
        ) from error


def _seed_manifest(seed: Path) -> bytes:
    records: list[str] = []
    for path in sorted(seed.rglob("*")):
        if path.is_symlink():
            raise HarnessError("seed cannot contain symlinks")
        if path.is_file() and path.name != "direct-queued-seed.sha256":
            records.append(
                _sha(path.read_bytes()) + "  ./" + str(path.relative_to(seed)) + "\n"
            )
    return "".join(records).encode("ascii")


def build_seed_iso(seed: Path, iso: Path) -> None:
    _path(str(seed))
    _path(str(iso))
    subprocess.run(
        (
            "/usr/bin/xorriso",
            "-as",
            "mkisofs",
            "-quiet",
            "-volid",
            "cidata",
            "-joliet",
            "-rock",
            "-uid",
            "0",
            "-gid",
            "0",
            "-output",
            str(iso),
            str(seed),
        ),
        check=True,
        capture_output=True,
        timeout=120,
        env=minimal_environment(),
    )


def stage_blocker_seed(
    config: dict[str, object], snapshot: Path, seed: Path, fixture: Fixture
) -> str:
    """Stage authenticated public inputs; never create a plan or approval on host."""
    blocker = config.get("blocker")
    if config.get("phase") != 2 or not _object(blocker):
        raise HarnessError("blocker staging requires explicit phase-two inputs")
    current, current_sha = _reference(blocker.get("candidate"))
    approval, approval_sha = _reference(blocker.get("approval"))
    installer_sha = _pin(blocker.get("installer_sha256"))
    fixture.copy_candidate(current, current_sha, seed / "current-candidate")
    if (
        _sha(
            _regular_bytes(seed / "current-candidate/root/install-root.py", 1024 * 1024)
        )
        != installer_sha
    ):
        raise HarnessError("external blocker installer pin differs")
    bundle = fixture.approval_bundle(approval, approval_sha, current_sha)
    approval_target = seed / "approval"
    approval_target.mkdir(mode=0o700)
    for name, contents in bundle.items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise HarnessError("unsafe approved companion name")
        target = approval_target / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(contents)
    bootstrap_source = snapshot / "privilege/packaging/bootstrap-upgrade.py"
    _copy_source(bootstrap_source, seed / "bootstrap-upgrade.py")
    _copy_source(
        snapshot / "privilege/lab/upgrade-pair-blocker.py",
        seed / "upgrade-pair-blocker.py",
    )
    _, source_sha = _reference(config.get("source"))
    inputs = {
        "version": 1,
        "candidate_sha256": current_sha,
        "installer_sha256": installer_sha,
        "bootstrap_sha256": _sha(_VETTED_SOURCE[bootstrap_source]),
        "approval_sha256": approval_sha,
        "source_sha256": source_sha,
        "user_release": "fb2b2dd",
        "user_release_manifest_sha256": "0b56a4b9746d10b343442bd3b501517a025a0c2baaa779c5a3612ab93435d4c4",
        "target_generation": 2,
    }
    _, release_sha = _reference(config.get("user_release"))
    if release_sha != inputs["user_release_manifest_sha256"]:
        raise HarnessError("blocker requires the actual full production user release")
    encoded = _canonical(inputs)
    (seed / "blocker-inputs.json").write_bytes(encoded)
    (seed / "blocker-config-sha256").write_text(_sha(encoded) + "\n")
    (seed / "source-manifest-sha256").write_text(source_sha + "\n")
    return _sha(encoded)


def initial_candidate_kind(
    role: Literal["main", "laptop"], phase: int
) -> Literal["captured-legacy", "current"]:
    if role not in {"main", "laptop"} or type(phase) is not int or phase not in {1, 2}:
        raise HarnessError("invalid initial participant/phase")
    return "captured-legacy" if role == "main" and phase == 1 else "current"


def prepare(config_path: Path, config_sha: str, attempts: Path) -> Path:
    if os.getuid() == 0 or os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        raise HarnessError("preparation requires explicit unprivileged lab mode")
    config = _json(config_path, config_sha)
    validate_config(config)
    snapshot, source_sha = _reference(config["source"])
    source_manifest = verify_source(snapshot, source_sha)
    repository = Path(__file__).resolve().parents[2]
    _path(str(attempts))
    if not attempts.is_relative_to(repository / ".privilege-build"):
        raise HarnessError("attempts must stay in this worktree's private build area")
    attempts.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        attempts.stat().st_uid != os.getuid()
        or attempts.stat().st_mode & 0o777 != 0o700
    ):
        raise HarnessError("preparation directory must be private")
    (attempts / ".nobackup").touch()
    output = Path(tempfile.mkdtemp(prefix="pair-preparation.", dir=attempts))
    (output / ".nobackup").touch()
    (output / "preparation.json").write_bytes(
        _canonical(
            {
                "version": 1,
                "accepted": False,
                "preparation": "preparing",
                "phase": config["phase"],
            }
        )
    )
    print("Preparing without boot: " + str(output), flush=True)
    (output / "config.json").write_bytes(_canonical(config))
    (output / "source-inputs.sha256").write_bytes(source_manifest)
    snapshot = stage_verified_source(
        snapshot, source_manifest, source_sha, output / "verified-source"
    )
    pair_module = load_verified_source(
        snapshot / "privilege/lab/upgrade-pair.py", "paired_transport"
    )
    fixture = load_verified_source(
        snapshot / "privilege/lab/upgrade-fixture.py", "paired_fixture"
    )
    enrollment = load_verified_source(
        snapshot / "privilege/lab/upgrade-pair-enrollment.py", "paired_enrollment"
    )
    if not _pair(pair_module) or not _fixture(fixture) or not _enrollment(enrollment):
        raise HarnessError("paired helper interfaces differ")
    prepared, prepared_sha = _reference(config["prepared"])
    qemu_img = pair_module.verify_prepared_build(prepared, prepared_sha)
    pair_module.verify_file(qemu_img, _pin(config["qemu_img_sha256"]))
    graphics = config["graphics"]
    if not _object(graphics):
        raise HarnessError("graphics inputs missing")
    pair_module.verify_graphics(
        pair_module.GraphicsInputs(
            module_directory=_path(graphics["module_directory"]),
            provenance=_path(graphics["provenance"]),
        )
    )
    current, current_sha = _reference(config["candidate"])
    fixture_path, fixture_sha = _reference(config["legacy_fixture"])
    pair_module.verify_file(fixture_path / "inventory", fixture_sha)
    nonce = _pin(config["nonce"])
    peers: dict[str, bytes] = {}
    previous: Path | None = None
    if config["phase"] == 2:
        previous, previous_sha = _reference(config["previous"])
        status = _json(previous / "collection.json", previous_sha)
        if (
            status.get("accepted") is not False
            or status.get("collection") != "complete"
            or status.get("cleanup_failed") is not False
            or status.get("nonce") != nonce
            or status.get("transport") != "qemu-unix-socketpair"
        ):
            raise HarnessError("previous pair is not a completed unaccepted collection")
        for role in ("main", "laptop"):
            peers[role] = extract_public(
                previous / role / "serial.log", role, nonce, enrollment
            )
    for role in ("main", "laptop"):
        image = config[role]
        if not _object(image):
            raise HarnessError("guest image is absent")
        for name in ("root", "data"):
            path = _path(image[name])
            pair_module.verify_file(path, _pin(image[name + "_sha256"]))
            if previous is not None and path != previous / role / (name + ".qcow2"):
                raise HarnessError(
                    "phase two must reuse the matching phase-one private child"
                )
        if (
            config["phase"] == 1
            and role == "main"
            and (
                image["root"] != str(prepared / "images/privilege-lab-overlay.qcow2")
                or image["data"] != str(prepared / "images/privilege-lab-data.raw")
                or image["data_format"] != "raw"
            )
        ):
            raise HarnessError(
                "main phase one must use the authenticated fresh prepared disks"
            )
    run_config = dict(config)
    release: Release | None = None
    release_path: Path | None = None
    release_sha = ""
    if config["phase"] == 2:
        loaded = load_verified_source(
            snapshot / "privilege/lab/upgrade-pair-release.py", "paired_release"
        )
        if not _release(loaded):
            raise HarnessError("release staging interface differs")
        release = loaded
        release_path, release_sha = _reference(config["user_release"])
        if release_sha != release.MANIFEST_SHA256:
            raise HarnessError("full production release manifest pin differs")
    for role in ("main", "laptop"):
        directory = output / role
        directory.mkdir(mode=0o700)
        (directory / ".nobackup").touch()
        seed = directory / "seed"
        seed.mkdir(mode=0o700)
        (seed / ".nobackup").touch()
        scripts = _SCRIPTS + (
            ("upgrade-pair-release.py", "upgrade-pair-desktop.py")
            if config["phase"] == 2
            else ()
        )
        for name in scripts:
            _copy_source(snapshot / "privilege/lab" / name, seed / name)
        _copy_source(snapshot / "privilege/lab/upgrade-run.sh", seed / "upgrade-run.sh")
        _copy_source(
            snapshot / "privilege/lab/upgrade-pair-guest.sh",
            seed / "direct-queued-guest.sh",
        )
        phase = config["phase"]
        if type(phase) is not int:
            raise HarnessError("guest phase missing")
        if initial_candidate_kind(role, phase) == "captured-legacy":
            candidate_sha = fixture.legacy_candidate(
                current, current_sha, fixture_path, seed / "candidate"
            )
        else:
            fixture.copy_candidate(current, current_sha, seed / "candidate")
            candidate_sha = current_sha
        for name, value in (
            ("role", role),
            ("phase", str(config["phase"])),
            ("nonce", nonce),
            ("candidate-sha256", candidate_sha),
            ("direct-queued-case", "true"),
        ):
            (seed / name).write_text(value + "\n")
        (seed / "upgrade-pair-network.json").write_bytes(
            pair_module.network_record(role, nonce)
        )
        (seed / "omarchy-privilege-lab-direct-queued").touch()
        (seed / "meta-data").write_text(
            "instance-id: pair-"
            + nonce
            + "-"
            + role
            + "\nlocal-hostname: "
            + ("omarchy-main" if role == "main" else "omarchy-legion-laptop")
            + "\n"
        )
        (seed / "user-data").write_text(
            "#cloud-config\nssh_deletekeys: false\nssh_genkeytypes: []\n"
        )
        for name, encoded in peers.items():
            (seed / (name + "-public.json")).write_bytes(encoded)
        if release is not None and release_path is not None:
            release.copy_prebuilt_release(
                release_path, seed / "user-release", release_sha
            )
        if role == "main" and "blocker" in config:
            run_config["blocker_config_sha256"] = stage_blocker_seed(
                config, snapshot, seed, fixture
            )
        (seed / "direct-queued-seed.sha256").write_bytes(_seed_manifest(seed))
        iso = directory / "seed.iso"
        build_seed_iso(seed, iso)
        image = config[role]
        if not _object(image):
            raise HarnessError("guest image changed")
        run_config[role] = {
            **image,
            "seed": str(iso),
            "seed_sha256": _sha(iso.read_bytes()),
            "data_size_bytes": 4294967296
            if role == "main" and config["phase"] == 1
            else None,
        }
    encoded = _canonical(run_config)
    (output / "run.json").write_bytes(encoded)
    (output / "preparation.json").write_bytes(
        _canonical(
            {
                "version": 1,
                "accepted": False,
                "phase": config["phase"],
                "preparation": "complete",
                "run_sha256": _sha(encoded),
            }
        )
    )
    print("Prepared without boot: " + str(output) + " run_sha256=" + _sha(encoded))
    return output


def _hash_file(path: Path) -> str:
    _path(str(path))
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise HarnessError("image is not a regular file")
        digest = hashlib.sha256()
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise HarnessError("image changed while hashing")
    return digest.hexdigest()


def phase2_config(
    preparation: Path,
    run_sha: str,
    collection: Path,
    collection_sha: str,
    output: Path,
    source: Path,
    source_sha: str,
    user_release: Path,
    release_sha: str,
) -> None:
    if os.getuid() == 0 or os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        raise HarnessError(
            "phase-two preparation requires explicit unprivileged lab mode"
        )
    previous_run = _json(preparation / "run.json", run_sha)
    if previous_run.get("phase") != 1:
        raise HarnessError("phase-two configuration requires phase one")
    _, previous_source_sha = _reference(previous_run.get("source"))
    snapshot = restage_prepared_source(preparation, previous_source_sha)
    status = _json(collection / "collection.json", collection_sha)
    nonce = _pin(previous_run.get("nonce"))
    if (
        status.get("nonce") != nonce
        or status.get("collection") != "complete"
        or status.get("cleanup_failed") is not False
        or status.get("accepted") is not False
    ):
        raise HarnessError("phase-one collection has not completed cleanly")
    module = load_verified_source(
        snapshot / "privilege/lab/upgrade-pair-enrollment.py", "phase2_public_decoder"
    )
    if not _enrollment(module):
        raise HarnessError("public decoder missing")
    config = {key: previous_run[key] for key in _FIELDS}
    config["phase"] = 2
    config["source"] = {"path": str(source), "sha256": _pin(source_sha)}
    config["user_release"] = {"path": str(user_release), "sha256": _pin(release_sha)}
    config["previous"] = {"path": str(collection), "sha256": collection_sha}
    for role in ("main", "laptop"):
        extract_public(collection / role / "serial.log", role, nonce, module)
        root, data = collection / role / "root.qcow2", collection / role / "data.qcow2"
        config[role] = {
            "root": str(root),
            "root_sha256": _hash_file(root),
            "data": str(data),
            "data_sha256": _hash_file(data),
            "data_format": "qcow2",
        }
    validate_config(config)
    _path(str(output))
    if (
        output.parent.stat().st_uid != os.getuid()
        or output.parent.stat().st_mode & 0o777 != 0o700
    ):
        raise HarnessError("phase-two output parent must be private")
    encoded = _canonical(config)
    descriptor = os.open(
        output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())
    print("Phase-two config: " + str(output) + " sha256=" + _sha(encoded))


def _report_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def validate_blocker_report(
    serial: Path,
    *,
    expected: str | None,
    nonce: str,
    network: str,
    candidate: str,
    source: str,
) -> dict[str, object] | None:
    records = [
        normalize_serial_record(line, b"OMARCHY_UPGRADE_BLOCKER_REPORT")
        for line in _regular_bytes(serial, 16 * 1024 * 1024).splitlines()
        if b"OMARCHY_UPGRADE_BLOCKER_REPORT" in line
    ]
    if expected is None:
        if records:
            raise HarnessError("unrequested blocker report cannot establish acceptance")
        return None
    if len(records) != 1 or not records[0].startswith(
        b"OMARCHY_UPGRADE_BLOCKER_REPORT "
    ):
        raise HarnessError("requested blocker lacks one actual complete report")
    encoded = base64.b64decode(
        records[0].removeprefix(b"OMARCHY_UPGRADE_BLOCKER_REPORT "), validate=True
    )
    if len(encoded) > 128 * 1024:
        raise HarnessError("blocker report is oversized")
    report: object = json.loads(encoded, object_pairs_hook=_unique)
    if (
        not _object(report)
        or set(report)
        != {
            "version",
            "kind",
            "accepted",
            "config_sha256",
            "source_sha256",
            "nonce",
            "network_sha256",
            "candidate_sha256",
            "plan_sha256",
            "request_id",
            "refusal",
            "terminal",
            "inventory",
            "policy_preparation",
        }
        or _canonical(report) != encoded
    ):
        raise HarnessError("blocker report schema differs")
    if (
        type(report["version"]) is not int
        or report["version"] != 1
        or report["kind"] != "actual-paired-positive-blocker"
        or report["accepted"] is not False
        or report["config_sha256"] != expected
        or report["nonce"] != nonce
        or report["network_sha256"] != network
        or report["candidate_sha256"] != candidate
        or report["source_sha256"] != source
    ):
        raise HarnessError("actual blocker report binding differs")
    inventory, policy_preparation = (
        report.get("inventory"),
        report.get("policy_preparation"),
    )
    if not _object(inventory) or not _object(policy_preparation):
        raise HarnessError("actual inventory classification/policy provenance absent")
    _pin(inventory.get("inventory_sha256"))
    if inventory.get("kind") == "exact-current-37-role-catalogue":
        if (
            inventory.get("roles") != 37
            or inventory.get("compatibility_approval")
            != "verified-unused-non-authorizing"
        ):
            raise HarnessError("actual modern full-catalogue classification differs")
    elif inventory.get("kind") == "approved-captured-legacy":
        if (
            inventory.get("inventory_sha256")
            != "afc3cbce34e02123c1cbcfb52b523aca753d587088e71c2188be3d788d973fc4"
            or inventory.get("compatibility_approval")
            != "used-for-captured-legacy-inventory"
        ):
            raise HarnessError("actual legacy inventory approval binding differs")
    else:
        raise HarnessError("unknown actual runtime inventory classification")
    if (
        set(policy_preparation) != {"source", "review", "image"}
        or policy_preparation.get("source")
        not in ("collected-preview", "reused-after-fresh-live-native-measurement")
        or policy_preparation.get("review") not in ("new", "reused-byte-identical")
        or policy_preparation.get("image")
        not in ("built-current-preview", "reused-identical-content-addressed-profile")
    ):
        raise HarnessError("actual policy preparation provenance differs")
    _pin(report["plan_sha256"])
    request = report["request_id"]
    refusal, terminal = report["refusal"], report["terminal"]
    if (
        not isinstance(request, str)
        or re.fullmatch("[0-9a-f]{32}", request) is None
        or not _object(refusal)
        or not _object(terminal)
    ):
        raise HarnessError("actual blocker request/outcomes absent")
    count = refusal.get("actual_positive_count")
    journal = refusal.get("actual_journal")
    if (
        not _object(count)
        or type(count.get("active_committed_jobs")) is not int
        or count["active_committed_jobs"] != 1
        or count.get("admission_closed") is not True
        or count.get("scopes_closed") is not True
        or refusal.get("accepted") is not False
        or refusal.get("request_id") != request
        or refusal.get("plan_sha256") != report["plan_sha256"]
        or refusal.get("pmnt_closes_admission") is not True
        or type(refusal.get("upgrade_exit")) is not int
        or refusal["upgrade_exit"] == 0
        or not _object(journal)
        or journal.get("phase") != "prepared"
    ):
        raise HarnessError("actual positive-count native refusal evidence absent")
    _pin(journal.get("journal_sha256"))
    receipts: object = journal.get("verified_native_receipts")
    if not _report_list(receipts) or len(receipts) != 2:
        raise HarnessError("actual native inspect/reconcile receipt evidence absent")
    operations: list[str] = []
    for receipt in receipts:
        if not _object(receipt) or set(receipt) != {"operation", "sha256"}:
            raise HarnessError("actual native receipt record differs")
        operation = receipt.get("operation")
        if not isinstance(operation, str):
            raise HarnessError("actual native receipt operation absent")
        operations.append(operation)
        _pin(receipt.get("sha256"))
    if sorted(operations) != ["inspect", "reconcile"]:
        raise HarnessError("actual native inspect/reconcile receipt chain differs")
    if (
        terminal.get("accepted") is not False
        or terminal.get("request_id") != request
        or terminal.get("state") != "exited"
        or type(terminal.get("code")) is not int
        or terminal["code"] != 0
        or terminal.get("laptop_cli_exit_confirmation")
        != "root-controller-must-match-real-laptop-log"
    ):
        raise HarnessError("actual durable exit0 or honest Laptop boundary absent")
    _pin(terminal.get("actual_outcome_sha256"))
    return report


def run(preparation: Path, expected: str) -> Path:
    if os.getuid() == 0 or os.environ.get("OMARCHY_PRIVILEGE_LAB") != "1":
        raise HarnessError("run requires explicit unprivileged lab mode")
    config = _json(preparation / "run.json", expected)
    _, source_sha = _reference(config.get("source"))
    snapshot = restage_prepared_source(preparation, source_sha)
    module = load_verified_source(
        snapshot / "privilege/lab/upgrade-pair.py", "paired_run"
    )
    if not _pair(module):
        raise HarnessError("pair transport interface differs")
    images: dict[str, object] = {}
    for role in ("main", "laptop"):
        image = config.get(role)
        if not _object(image):
            raise HarnessError("prepared image fields missing")
        images[role] = module.GuestInputs(
            root=_path(image.get("root")),
            root_sha256=_pin(image.get("root_sha256")),
            data=_path(image.get("data")),
            data_sha256=_pin(image.get("data_sha256")),
            seed=_path(image.get("seed")),
            seed_sha256=_pin(image.get("seed_sha256")),
            data_format=image.get("data_format"),
            data_size_bytes=image.get("data_size_bytes"),
        )
    prepared, prepared_sha = _reference(config.get("prepared"))
    qemu = Path("/usr/bin/qemu-system-x86_64")
    module.verify_prepared_build(prepared, prepared_sha)
    graphics = config.get("graphics")
    if not _object(graphics):
        raise HarnessError("graphics inputs missing")
    result = module.collect_pair(
        main=images["main"],
        laptop=images["laptop"],
        attempts=preparation / "collections",
        prepared=prepared,
        prepared_sha256=prepared_sha,
        qemu=qemu,
        qemu_sha256="a2250f5e2b3b07c754473c0817df1cccf6c3c2443fc616dc474c4c311fa6ef1c",
        qemu_img_sha256=_pin(config.get("qemu_img_sha256")),
        collector=snapshot / "privilege/lab/upgrade-fixture.py",
        collector_sha256=_sha(
            _VETTED_SOURCE[snapshot / "privilege/lab/upgrade-fixture.py"]
        ),
        collector_bytes=_VETTED_SOURCE[snapshot / "privilege/lab/upgrade-fixture.py"],
        nonce=_pin(config.get("nonce")),
        graphics=module.GraphicsInputs(
            module_directory=_path(graphics.get("module_directory")),
            provenance=_path(graphics.get("provenance")),
        ),
    )
    enrollment = load_verified_source(
        snapshot / "privilege/lab/upgrade-pair-enrollment.py", "pair_run_public_decoder"
    )
    if not _enrollment(enrollment):
        raise HarnessError("public decoder interface differs")
    phase = config.get("phase")
    if type(phase) is not int:
        raise HarnessError("guest phase missing")
    semantic: dict[str, object] = {
        "version": 1,
        "accepted": False,
        "phase": phase,
        "guest_phase": "failed",
    }
    try:
        for role in ("main", "laptop"):
            validate_guest_boundary(
                result / role / "serial.log",
                role,
                phase,
                _pin(config.get("nonce")),
                enrollment,
            )
        blocker = config.get("blocker")
        _, source_sha = _reference(config.get("source"))
        blocker_candidate = ""
        if _object(blocker):
            _, blocker_candidate = _reference(blocker.get("candidate"))
        expected_report = (
            _pin(config.get("blocker_config_sha256")) if _object(blocker) else None
        )
        report = validate_blocker_report(
            result / "main/serial.log",
            expected=expected_report,
            nonce=_pin(config.get("nonce")),
            network=_sha(module.network_record("main", _pin(config.get("nonce")))),
            candidate=blocker_candidate,
            source=source_sha,
        )
        validate_blocker_report(
            result / "laptop/serial.log",
            expected=None,
            nonce="",
            network="",
            candidate="",
            source="",
        )
        semantic["blocker"] = (
            "actual-report-validated-laptop-cli-exit-unverified"
            if report is not None
            else "not-requested"
        )
        semantic["guest_phase"] = "setup-complete"
    finally:
        (result / "guest-validation.json").write_bytes(_canonical(semantic))
    print("Actual guest setup boundary observed without acceptance: " + str(result))
    return result


def guest_review(role: Literal["main", "laptop"], source: str) -> str:
    # Fixture independently verifies DMI; require paired guard before filesystem work.
    staging = Path("/var/lib/omarchy-privilege-staging")
    seed = Path("/run/omarchy-privilege-lab-pair-seed")
    guard_path = seed / "upgrade-pair-enrollment.py"
    if (
        os.getuid() != 0
        or Path("/sys/class/dmi/id/product_name").read_text().strip() != "PrivilegeLab"
    ):
        raise HarnessError("guest review guard requires disposable root guest")
    _VETTED_SOURCE[guard_path] = _regular_bytes(guard_path, 256 * 1024)
    module = load_verified_source(guard_path, "pair_review_guard")
    guard = getattr(module, "require_guest", None)
    if not callable(guard):
        raise HarnessError("paired review guard is absent")
    guard(
        role,
        (seed / "nonce").read_text().strip(),
        _sha((seed / "upgrade-pair-network.json").read_bytes()),
    )
    _pin(source)
    root = staging / "pair-review" / role
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    (root / ".nobackup").touch()
    target = root / "policy/main" / source
    target.parent.mkdir(mode=0o700, parents=True)
    shutil.copytree(staging / "policy" / role / source, target)
    fixture = Path(__file__).with_name("install-image-fixture.py")
    result = subprocess.run(
        (
            "/usr/bin/python3",
            "-B",
            "-I",
            str(fixture),
            "review",
            "--root",
            str(root),
            "--source-sha256",
            source,
            "--output-proof",
            "--postcommit-proof",
        ),
        check=True,
        capture_output=True,
        timeout=60,
        env=minimal_environment(),
    )
    match = re.fullmatch(rb"review_sha256=([0-9a-f]{64})\n", result.stdout)
    if match is None:
        raise HarnessError("actual review helper returned an invalid digest")
    pin = match[1].decode()
    encoded = (root / "policy-reviews/main" / (pin + ".json")).read_bytes()
    if _sha(encoded) != pin:
        raise HarnessError("review bytes differ")
    destination = staging / "policy-reviews" / role
    destination.mkdir(mode=0o700, parents=True)
    with (destination / (pin + ".json")).open("xb") as output:
        output.write(encoded)
    return pin


def main() -> int:
    try:
        match sys.argv[1:]:
            case ["prepare", config, digest, attempts]:
                prepare(_path(config), _pin(digest), _path(attempts))
            case [
                "phase2-config",
                preparation,
                run_sha,
                collection,
                collection_sha,
                output,
                source,
                source_sha,
                user_release,
                release_sha,
            ]:
                phase2_config(
                    _path(preparation),
                    _pin(run_sha),
                    _path(collection),
                    _pin(collection_sha),
                    _path(output),
                    _path(source),
                    _pin(source_sha),
                    _path(user_release),
                    _pin(release_sha),
                )
            case ["run", preparation, digest]:
                run(_path(preparation), _pin(digest))
            case ["guest-review", role, source] if role in {"main", "laptop"}:
                print(guest_review("main" if role == "main" else "laptop", source))
            case _:
                return 64
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("pair harness: " + str(error), file=sys.stderr)
        return 65
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
