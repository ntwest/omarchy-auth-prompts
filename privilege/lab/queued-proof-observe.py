#!/usr/bin/python3 -I
"""Read-only kernel observations required before a queued guest proof can begin."""

from __future__ import annotations

import hashlib
import os
import re
import select
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Final

_OUTCOMES_ROOT: Final = Path("/var/lib/omarchy-privilege/outcomes")
_OUTCOMES_LOCK: Final = "outcomes.lock"
_BROKER_SOCKET: Final = Path("/run/omarchy-privilege-broker/broker.sock")
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_SOCKET_LINK: Final = re.compile(r"socket:\[(\d+)\]")
_OFD_LOCK: Final = re.compile(
    r"lock:\s+\d+:\s+OFDLCK ADVISORY\s+WRITE -1 "
    r"([0-9a-fA-F]+):([0-9a-fA-F]+):(\d+) 0 EOF"
)


class ObserverError(RuntimeError):
    """The read-only observer could not establish a required kernel fact."""


@dataclass(frozen=True)
class BrokerExpectation:
    """Facts captured from the installed Broker before this observer is invoked."""

    pid: int
    start_time: int
    executable_sha256: str


@dataclass(frozen=True)
class ProcessIdentity:
    """A pidfd-bound process identity observed through procfs."""

    pid: int
    start_time: int
    executable_device: int
    executable_inode: int
    executable_sha256: str
    real_uid: int
    effective_uid: int
    pidfd: int


@dataclass(frozen=True)
class OutcomeLockEvidence:
    """The Broker FD and fdinfo record proving its whole-file OFD lock."""

    holder_pid: int
    lock_fd: int
    device: int
    inode: int
    lock_record: str


@dataclass(frozen=True)
class FixedPathEvidence:
    """A fixed production path's checked device and inode."""

    path: Path
    device: int
    inode: int


@dataclass(frozen=True)
class _ValidatedOutcomeLock:
    """The exact outcome-store paths checked without obtaining their lock."""

    root: FixedPathEvidence
    lock: FixedPathEvidence


@dataclass(frozen=True)
class ListenerEvidence:
    """The Broker FD and kernel socket inode for its listening SeqPacket socket."""

    holder_pid: int
    fd: int
    socket_inode: int


@dataclass(frozen=True)
class BrokerOwnerEvidence:
    """The narrow prerequisite evidence; it does not establish any guest-proof outcome."""

    identity: ProcessIdentity
    outcomes_root: FixedPathEvidence
    outcomes_lock_path: FixedPathEvidence
    listener_path: FixedPathEvidence
    outcome_lock: OutcomeLockEvidence
    listener: ListenerEvidence


def _raise_oserror(subject: str, error: OSError) -> ObserverError:
    return ObserverError(f"cannot read {subject}: {error.strerror or error}")


def _read_process_start_time(pid: int) -> int:
    try:
        record = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError as error:
        raise _raise_oserror(f"process {pid} stat", error) from error
    closing_parenthesis = record.rfind(")")
    fields = record[closing_parenthesis + 2 :].split()
    if closing_parenthesis < 0 or len(fields) <= 19:
        raise ObserverError(f"process {pid} stat is malformed")
    try:
        return int(fields[19])
    except ValueError as error:
        raise ObserverError(f"process {pid} start time is malformed") from error


def _read_process_uids(pid: int) -> tuple[int, int]:
    try:
        lines = Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise _raise_oserror(f"process {pid} status", error) from error
    for line in lines:
        if not line.startswith("Uid:"):
            continue
        fields = line.split()
        if len(fields) != 5:
            break
        try:
            return int(fields[1]), int(fields[2])
        except ValueError as error:
            raise ObserverError(f"process {pid} Uid record is malformed") from error
    raise ObserverError(f"process {pid} lacks a usable Uid record")


def _executable_evidence(pid: int) -> tuple[int, int, str]:
    return _executable_evidence_for_path(Path(f"/proc/{pid}/exe"))


def _executable_evidence_for_path(executable: Path) -> tuple[int, int, str]:
    try:
        descriptor = os.open(executable, os.O_RDONLY | os.O_CLOEXEC)
    except OSError as error:
        raise _raise_oserror(f"executable {executable}", error) from error
    try:
        metadata = os.fstat(descriptor)
        digest = hashlib.sha256()
        while chunk := os.read(descriptor, 65_536):
            digest.update(chunk)
        return metadata.st_dev, metadata.st_ino, digest.hexdigest()
    except OSError as error:
        raise _raise_oserror(f"executable {executable}", error) from error
    finally:
        os.close(descriptor)


def _pidfd_is_alive(pidfd: int) -> bool:
    try:
        ready, _, _ = select.select((pidfd,), (), (), 0)
    except OSError as error:
        raise _raise_oserror("broker pidfd", error) from error
    return not ready


def observe_process_identity(pid: int) -> ProcessIdentity:
    """Capture a process identity and retain a pidfd without changing that process."""
    if pid <= 0:
        raise ObserverError("broker PID must be positive")
    try:
        pidfd = os.pidfd_open(pid)
    except OSError as error:
        raise _raise_oserror(f"broker pidfd for {pid}", error) from error
    try:
        executable_device, executable_inode, executable_sha256 = _executable_evidence(
            pid
        )
        real_uid, effective_uid = _read_process_uids(pid)
        identity = ProcessIdentity(
            pid=pid,
            start_time=_read_process_start_time(pid),
            executable_device=executable_device,
            executable_inode=executable_inode,
            executable_sha256=executable_sha256,
            real_uid=real_uid,
            effective_uid=effective_uid,
            pidfd=pidfd,
        )
        if not _pidfd_is_alive(pidfd):
            raise ObserverError(f"broker process {pid} is dead")
        return identity
    except BaseException:
        os.close(pidfd)
        raise


def close_process_identity(identity: ProcessIdentity) -> None:
    """Release the observer-owned pidfd after the caller has finished using evidence."""
    try:
        os.close(identity.pidfd)
    except OSError as error:
        raise _raise_oserror("broker pidfd", error) from error


def require_process_unchanged(identity: ProcessIdentity) -> None:
    """Require the pidfd-bound process to retain the captured procfs identity."""
    if not _pidfd_is_alive(identity.pidfd):
        raise ObserverError(f"broker process {identity.pid} is dead")
    start_time = _read_process_start_time(identity.pid)
    executable_device, executable_inode, executable_sha256 = _executable_evidence(
        identity.pid
    )
    real_uid, effective_uid = _read_process_uids(identity.pid)
    if (
        start_time != identity.start_time
        or executable_device != identity.executable_device
        or executable_inode != identity.executable_inode
        or executable_sha256 != identity.executable_sha256
        or real_uid != identity.real_uid
        or effective_uid != identity.effective_uid
    ):
        raise ObserverError(f"broker process {identity.pid} changed")


def _fd_numbers(pid: int) -> tuple[int, ...]:
    try:
        with os.scandir(f"/proc/{pid}/fd") as entries:
            return tuple(
                int(entry.name)
                for entry in entries
                if entry.name.isascii() and entry.name.isdecimal()
            )
    except OSError as error:
        raise _raise_oserror(f"process {pid} file descriptors", error) from error


def _fd_path(pid: int, fd: int) -> Path:
    return Path(f"/proc/{pid}/fd/{fd}")


def _fdinfo_path(pid: int, fd: int) -> Path:
    return Path(f"/proc/{pid}/fdinfo/{fd}")


def _ofd_lock_record(fdinfo: Path, *, device: int, inode: int) -> str | None:
    try:
        records = fdinfo.read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise _raise_oserror(str(fdinfo), error) from error
    for record in records:
        match = _OFD_LOCK.fullmatch(record)
        if match is None:
            continue
        lock_device = os.makedev(int(match.group(1), 16), int(match.group(2), 16))
        if lock_device == device and int(match.group(3)) == inode:
            return record
    return None


def _observe_ofd_lock(
    pid: int, *, lock_path: Path, device: int, inode: int
) -> OutcomeLockEvidence:
    for fd in _fd_numbers(pid):
        proc_fd = _fd_path(pid, fd)
        try:
            opened = proc_fd.stat()
        except FileNotFoundError:
            continue
        if opened.st_dev != device or opened.st_ino != inode:
            continue
        record = _ofd_lock_record(_fdinfo_path(pid, fd), device=device, inode=inode)
        if record is not None:
            return OutcomeLockEvidence(
                holder_pid=pid,
                lock_fd=fd,
                device=device,
                inode=inode,
                lock_record=record,
            )
    raise ObserverError(
        f"broker process {pid} does not hold {lock_path} exact whole-file OFD lock"
    )


def observe_ofd_lock(pid: int, lock_path: Path) -> OutcomeLockEvidence:
    """Prove an exact process FD holds the file's whole-file OFD write lock."""
    try:
        target = lock_path.stat()
    except OSError as error:
        raise _raise_oserror(f"outcomes lock {lock_path}", error) from error
    if not stat.S_ISREG(target.st_mode):
        raise ObserverError(f"outcomes lock is not regular: {lock_path}")
    return _observe_ofd_lock(
        pid, lock_path=lock_path, device=target.st_dev, inode=target.st_ino
    )


def _socket_inode(link: str) -> int | None:
    match = _SOCKET_LINK.fullmatch(link)
    return int(match.group(1)) if match is not None else None


def _is_listening_seqpacket_socket(pid: int, *, inode: int, socket_path: Path) -> bool:
    try:
        rows = Path(f"/proc/{pid}/net/unix").read_text(encoding="ascii").splitlines()
    except OSError as error:
        raise _raise_oserror(f"process {pid} unix sockets", error) from error
    for row in rows[1:]:
        fields = row.split(maxsplit=7)
        if len(fields) != 8:
            continue
        flags, socket_type, state, row_inode, pathname = fields[3:]
        if (
            flags == "00010000"
            and socket_type == "0005"
            and state == "01"
            and row_inode == str(inode)
            and pathname == str(socket_path)
        ):
            return True
    return False


def observe_seqpacket_listener(pid: int, socket_path: Path) -> ListenerEvidence:
    """Prove a process FD is the pathname's listening SOCK_SEQPACKET socket."""
    for fd in _fd_numbers(pid):
        try:
            link = _fd_path(pid, fd).readlink().as_posix()
        except FileNotFoundError:
            continue
        socket_inode = _socket_inode(link)
        if socket_inode is None:
            continue
        if _is_listening_seqpacket_socket(
            pid, inode=socket_inode, socket_path=socket_path
        ):
            return ListenerEvidence(holder_pid=pid, fd=fd, socket_inode=socket_inode)
    raise ObserverError(
        f"broker process {pid} does not own listening SOCK_SEQPACKET {socket_path}"
    )


def _validated_outcomes_lock() -> _ValidatedOutcomeLock:
    return _validated_outcomes_lock_at(_OUTCOMES_ROOT)


def _validated_outcomes_lock_at(root: Path) -> _ValidatedOutcomeLock:
    try:
        root_metadata = root.lstat()
    except OSError as error:
        raise _raise_oserror(f"outcomes root {root}", error) from error
    if (
        not stat.S_ISDIR(root_metadata.st_mode)
        or root_metadata.st_uid != 0
        or stat.S_IMODE(root_metadata.st_mode) != 0o700
    ):
        raise ObserverError("outcomes root is not root-owned mode 0700 directory")
    try:
        directory = os.open(
            root,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
    except OSError as error:
        raise _raise_oserror(f"outcomes root {root}", error) from error
    try:
        directory_metadata = os.fstat(directory)
        if (
            not stat.S_ISDIR(directory_metadata.st_mode)
            or directory_metadata.st_uid != 0
            or stat.S_IMODE(directory_metadata.st_mode) != 0o700
        ):
            raise ObserverError("outcomes root changed after no-follow open")
        try:
            descriptor = os.open(
                _OUTCOMES_LOCK,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
        except OSError as error:
            raise _raise_oserror("outcomes.lock", error) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or metadata.st_nlink != 1
                or os.read(descriptor, 1) != b""
            ):
                raise ObserverError(
                    "outcomes.lock is not empty root-owned mode 0600 single-link file"
                )
            return _ValidatedOutcomeLock(
                root=FixedPathEvidence(
                    path=root,
                    device=directory_metadata.st_dev,
                    inode=directory_metadata.st_ino,
                ),
                lock=FixedPathEvidence(
                    path=root / _OUTCOMES_LOCK,
                    device=metadata.st_dev,
                    inode=metadata.st_ino,
                ),
            )
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def _validate_listener_path() -> FixedPathEvidence:
    try:
        metadata = _BROKER_SOCKET.lstat()
    except OSError as error:
        raise _raise_oserror(f"broker socket {_BROKER_SOCKET}", error) from error
    if (
        not stat.S_ISSOCK(metadata.st_mode)
        or metadata.st_uid != 0
        or stat.S_IMODE(metadata.st_mode) != 0o660
    ):
        raise ObserverError("broker socket is not root-owned mode 0660 unix socket")
    return FixedPathEvidence(
        path=_BROKER_SOCKET,
        device=metadata.st_dev,
        inode=metadata.st_ino,
    )


def _require_fixed_paths_unchanged(
    before_outcomes: _ValidatedOutcomeLock,
    before_listener: FixedPathEvidence,
    after_outcomes: _ValidatedOutcomeLock,
    after_listener: FixedPathEvidence,
) -> None:
    if before_outcomes != after_outcomes or before_listener != after_listener:
        raise ObserverError("fixed paths changed during broker ownership observation")


def observe_installed_broker(expectation: BrokerExpectation) -> BrokerOwnerEvidence:
    """Return the limited pre-proof Broker ownership evidence for fixed production paths."""
    if expectation.pid <= 0 or expectation.start_time <= 0:
        raise ObserverError("expected broker PID and start time must be positive")
    if _SHA256.fullmatch(expectation.executable_sha256) is None:
        raise ObserverError("expected broker executable hash is not lowercase SHA-256")
    identity = observe_process_identity(expectation.pid)
    try:
        if (
            identity.start_time != expectation.start_time
            or identity.executable_sha256 != expectation.executable_sha256
        ):
            raise ObserverError(
                "broker PID identity does not match the expected installed broker"
            )
        if identity.real_uid != 0 or identity.effective_uid != 0:
            raise ObserverError("broker real and effective UIDs must both be root")
        validated_lock = _validated_outcomes_lock()
        listener_path = _validate_listener_path()
        evidence = BrokerOwnerEvidence(
            identity=identity,
            outcomes_root=validated_lock.root,
            outcomes_lock_path=validated_lock.lock,
            listener_path=listener_path,
            outcome_lock=_observe_ofd_lock(
                identity.pid,
                lock_path=validated_lock.lock.path,
                device=validated_lock.lock.device,
                inode=validated_lock.lock.inode,
            ),
            listener=observe_seqpacket_listener(identity.pid, _BROKER_SOCKET),
        )
        _require_fixed_paths_unchanged(
            validated_lock,
            listener_path,
            _validated_outcomes_lock(),
            _validate_listener_path(),
        )
        require_process_unchanged(identity)
        return evidence
    except BaseException:
        close_process_identity(identity)
        raise


def close_broker_owner_evidence(evidence: BrokerOwnerEvidence) -> None:
    """Release the one pidfd retained by successful ``observe_installed_broker`` evidence."""
    close_process_identity(evidence.identity)
