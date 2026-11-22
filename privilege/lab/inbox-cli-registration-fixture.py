"""Exercise a real guest master, production seat controller, relay and native PICV."""

from __future__ import annotations

import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, final

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from typing import BinaryIO

    from privilege_enrollment import SelectedRoute
    from privilege_scope_launch import InteractiveLaunchRequest
    from privilege_ssh import PrivilegeSshLease, ProcessEntry
    from privilege_transport import PrivateRoutePlan

_RUNTIME = Path("/run/user/1000/omarchy-auth-prompts/privilege-connection")
_CRYPTO = Path("/usr/local/libexec/omarchy-privilege-lab-inbox-crypto")
_GUEST_SERIAL = Path("/run/omarchy-privilege-lab-inbox-serial")
_MAX_COLD_MASTER_STDERR_BYTES = 16 * 1024


def read_guest_serial() -> str:
    """Read the root-checked VM serial from its bounded record."""
    descriptor = os.open(
        _GUEST_SERIAL, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= 128
        ):
            raise ValueError("guest serial record is not root-owned and bounded")
        value = os.read(descriptor, 129)
        if len(value) != metadata.st_size:
            raise ValueError("guest serial record changed during read")
        return value.decode("ascii").strip()
    finally:
        os.close(descriptor)


def require_guest_user() -> None:
    """Refuse host execution before creating a socket or changing a process."""
    if (
        os.getuid() != 1000
        or os.geteuid() != 1000
        or Path("/sys/class/dmi/id/product_name").read_text().strip() != "PrivilegeLab"
        or read_guest_serial() != "omarchy-privilege-lab-v1"
        or Path("/etc/omarchy-privilege-lab-guest").read_text().strip()
        != "omarchy-privilege-lab-v1"
        or not Path("/var/lib/omarchy-privilege-lab-prepared").is_file()
        or Path("/sys/bus/usb/devices/usb1").exists()
        or any(path.name != "lo" for path in Path("/sys/class/net").iterdir())
    ):
        raise ValueError("registration fixture requires isolated guest UID1000")


def fresh_scope_stdio(cleanup: ExitStack) -> tuple[int, int, int]:
    """Own three distinct pipes with EOF input and the native required directions."""
    input_reader, input_writer = os.pipe2(os.O_CLOEXEC)
    cleanup.callback(os.close, input_reader)
    os.close(input_writer)
    output_reader, output_writer = os.pipe2(os.O_CLOEXEC)
    cleanup.callback(os.close, output_reader)
    cleanup.callback(os.close, output_writer)
    error_reader, error_writer = os.pipe2(os.O_CLOEXEC)
    cleanup.callback(os.close, error_reader)
    cleanup.callback(os.close, error_writer)
    return input_reader, output_writer, error_writer


def native_release_before_picv(
    request: InteractiveLaunchRequest, descriptors: tuple[int, ...], marker: Path
) -> None:
    """Send genuine PILK on an independently held socket without PICH or PICV."""
    require_guest_user()
    from privilege_local_channel import (
        MAX_PACKET_BYTES,
        BrokerSocketEndpoint,
        open_verified_broker_socket,
    )
    from privilege_route_client import BrokerErrorCode
    from privilege_scope_launch import (
        InteractiveScopeRefusal,
        decode_interactive_launch_prepared,
        decode_interactive_release,
        encode_interactive_acknowledgement,
        encode_interactive_launch,
    )
    from privilege_ssh import LocalRuntimeInspector

    if marker.exists():
        raise ValueError("native denial execution marker already exists")
    with ExitStack() as cleanup:
        endpoint = open_verified_broker_socket(
            BrokerSocketEndpoint.production(), timeout_seconds=5
        )
        cleanup.callback(endpoint.close)
        packet = encode_interactive_launch(request)
        if endpoint.sendmsg(
            [packet],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("3i", *descriptors))],
        ) != len(packet):
            raise ValueError("native denial PILS was partially sent")
        reply, ancillary, flags, _address = endpoint.recvmsg(
            MAX_PACKET_BYTES,
            socket.CMSG_SPACE(32 * struct.calcsize("i")),
            socket.MSG_CMSG_CLOEXEC,
        )
        received: list[int] = []
        valid_ancillary = True
        for level, kind, payload in ancillary:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                valid_ancillary = False
                continue
            usable = len(payload) - len(payload) % struct.calcsize("i")
            valid_ancillary = valid_ancillary and usable == len(payload)
            for (descriptor,) in struct.iter_unpack("i", payload[:usable]):
                cleanup.callback(os.close, descriptor)
                received.append(descriptor)
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not valid_ancillary:
            raise ValueError("native denial PILA descriptors were invalid")
        try:
            prepared = decode_interactive_launch_prepared(
                reply, expected_route_id=request.route_id
            )
        except InteractiveScopeRefusal as error:
            # All received FDs already have ExitStack closers. A typed refusal
            # carries no pidfd, and never gets to hide behind a success check.
            if received:
                raise ValueError(
                    "native denial PILA refusal transferred descriptors"
                ) from error
            raise
        if len(received) != 1:
            raise ValueError("native denial PILA descriptors were invalid")
        descriptor = received[0]
        if Path(f"/proc/self/fd/{descriptor}").readlink() != Path("anon_inode:[pidfd]"):
            raise ValueError("native denial PILA did not retain a pidfd")
        details = Path(f"/proc/self/fdinfo/{descriptor}").read_text().splitlines()
        identities = [line[4:].strip() for line in details if line.startswith("Pid:")]
        if identities != [str(prepared.launcher_pid)]:
            raise ValueError("native denial PILA pidfd changed its process")
        observed = LocalRuntimeInspector().inspect_process(prepared.launcher_pid)
        if (
            observed is None
            or observed.uid != 1000
            or observed.start_time != prepared.launcher_start_identity
        ):
            raise ValueError("native denial launcher identity changed")
        # The held child has dropped uid before exec, so /proc/PID/exe is
        # protected. Its kernel comm remains readable across this boundary.
        command_name = Path(f"/proc/{prepared.launcher_pid}/comm").read_text()
        packet = encode_interactive_acknowledgement(prepared)
        if endpoint.send(packet) != len(packet):
            raise ValueError("native denial PILK was partially sent")
        # Native control replies must never transfer descriptors. Close any unexpected
        # ones before rejecting the reply, exactly as at the preparation boundary.
        reply, ancillary, flags, _address = endpoint.recvmsg(
            MAX_PACKET_BYTES,
            socket.CMSG_SPACE(32 * struct.calcsize("i")),
            socket.MSG_CMSG_CLOEXEC,
        )
        for level, kind, payload in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                usable = len(payload) - len(payload) % struct.calcsize("i")
                for (descriptor,) in struct.iter_unpack("i", payload[:usable]):
                    cleanup.callback(os.close, descriptor)
        if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise ValueError("native denial PILK reply transferred control data")
        try:
            decode_interactive_release(reply, expected=prepared)
        except InteractiveScopeRefusal as error:
            if error.code is not BrokerErrorCode.denied:
                raise ValueError(
                    "native pre-PICV PILK returned a different refusal"
                ) from error
        else:
            raise ValueError("native broker released a child without PICV")
        time.sleep(0.1)
        remaining = LocalRuntimeInspector().inspect_process(prepared.launcher_pid)
        if remaining == observed:
            try:
                current_name = Path(f"/proc/{prepared.launcher_pid}/comm").read_text()
            except FileNotFoundError:
                # Native refusal may finish terminating the held launcher here.
                current_name = None
            if current_name is not None and current_name != command_name:
                raise ValueError(
                    "native denial launcher nevertheless executed a command"
                )
        if marker.exists():
            raise ValueError("native denial command nevertheless ran")
        print(
            "OMARCHY_INBOX_REGISTRATION native_pre_picv_release_refused=1", flush=True
        )


@final
class GuestMasterStarter:
    """Retain real child ownership while capturing bounded guest login diagnostics."""

    def __init__(self, log: Path) -> None:
        from privilege_ssh import SubprocessMasterStarter

        self._log = log
        self._stopper = SubprocessMasterStarter()
        self._children: dict[int, subprocess.Popen[bytes]] = {}
        self._collectors: dict[int, threading.Thread] = {}

    @staticmethod
    def _collect_stderr(*, stream: BinaryIO, errors: BinaryIO) -> None:
        """Drain child stderr while retaining only the safe diagnostic prefix."""

        remaining = _MAX_COLD_MASTER_STDERR_BYTES
        try:
            while chunk := stream.read(8192):
                captured = chunk[:remaining]
                if captured:
                    errors.write(captured)
                    remaining -= len(captured)
        finally:
            stream.close()
            errors.close()

    def start(self, argv: Sequence[str], *, environment: Mapping[str, str]) -> int:
        errors = self._log.open("xb")
        try:
            self._log.chmod(0o600)
            child = subprocess.Popen(
                list(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=dict(environment),
                start_new_session=True,
                close_fds=True,
            )
        except BaseException:
            errors.close()
            raise
        stream = child.stderr
        if stream is None:
            errors.close()
            child.terminate()
            child.wait(timeout=1)
            raise RuntimeError("guest master stderr collector has no pipe")
        collector = threading.Thread(
            target=self._collect_stderr,
            kwargs={"stream": stream, "errors": errors},
            daemon=True,
        )
        collector.start()
        self._children[child.pid] = child
        self._collectors[child.pid] = collector
        return child.pid

    def stop(self, owner: ProcessEntry) -> bool:
        child = self._children.get(owner.pid)
        if child is None:
            return False
        if child.poll() is None:
            if not self._stopper.stop(owner):
                return False
            try:
                child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                return False
        collector = self._collectors.pop(owner.pid, None)
        if collector is not None:
            collector.join(timeout=1)
        del self._children[owner.pid]
        return True

    def report_error(self) -> None:
        for collector in self._collectors.values():
            collector.join(timeout=1)
        try:
            with self._log.open("rb") as errors:
                diagnostic = errors.read(_MAX_COLD_MASTER_STDERR_BYTES)
        except OSError:
            diagnostic = b"login diagnostic unavailable"
        print(
            f"OMARCHY_INBOX_REGISTRATION cold_master_stderr={diagnostic!r}", flush=True
        )


@final
class LoopbackColdMaster:
    """Replace only desktop cold-login admission with the guest software key provider.

    The SSH executable, immutable argv, private files, process inspection, record
    producer and root-side validation all remain the production implementations.
    """

    def __init__(self, selected_route: SelectedRoute) -> None:
        from privilege_master_provider import PrivateMasterProvider

        self._starter = GuestMasterStarter(_RUNTIME.parent / "inbox-master.stderr")
        self._checker = PrivateMasterProvider(
            selected_route=selected_route, askpass="/usr/bin/false"
        )

    def open_connection(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        from privilege_connection import connection_record_key
        from privilege_ssh import (
            LocalRuntimeInspector,
            PrivilegeSshLease,
            PrivilegeSshPaths,
            ProcessMasterReaper,
            open_master,
        )

        parent = _RUNTIME / "m" / connection_record_key(plan)[:12]
        parent.mkdir(mode=0o700, parents=True)
        (parent / ".nobackup").touch()
        lease = PrivilegeSshLease.open(
            paths=PrivilegeSshPaths.for_runtime(parent / "template"),
            host=plan.host,
            now=time.monotonic(),
            lifetime_seconds=lifetime_seconds,
        )
        try:
            return open_master(
                lease=lease,
                clock=time.monotonic,
                inspector=LocalRuntimeInspector(),
                uid=1000,
                starter=self._starter,
                ssh="/usr/bin/ssh",
                environment={
                    "PATH": "/usr/bin:/bin",
                    "SSH_ASKPASS": "/usr/bin/false",
                    "SSH_SK_PROVIDER": str(
                        _CRYPTO / "regress/misc/sk-dummy/sk-dummy.so"
                    ),
                    "SSH_SK_HELPER": str(_CRYPTO / "software-key-helper.py"),
                    "DISPLAY": ":isolated-software-provider",
                },
                sleep=time.sleep,
                reaper=ProcessMasterReaper(),
                startup_timeout_seconds=10,
            )
        except OSError, ValueError:
            self._starter.report_error()
            raise

    def close_connection(
        self, *, plan: PrivateRoutePlan, lease: PrivilegeSshLease
    ) -> None:
        if lease.host != plan.host or lease.owner is None:
            raise ValueError("loopback master ownership changed")
        if not self._starter.stop(lease.owner):
            raise ValueError("loopback master did not stop")

    def ensure(
        self, *, plan: PrivateRoutePlan, lifetime_seconds: int
    ) -> PrivilegeSshLease:
        raise ValueError("guest fixture does not allow implicit master admission")

    def verify(
        self,
        *,
        plan: PrivateRoutePlan,
        lease: PrivilegeSshLease,
        minimum_lifetime_seconds: int,
    ) -> None:
        self._checker.verify(
            plan=plan,
            lease=lease,
            minimum_lifetime_seconds=minimum_lifetime_seconds,
        )


def main() -> int:
    """Retain bounded facts, then kill only this root-created UID1000 passenger."""
    require_guest_user()
    from privilege_connection import ManagedMasterProvider
    from privilege_enrollment import load_production_enrollment, load_root_owned
    from privilege_inbox_management import InboxManagementClient, InboxState
    from privilege_local_channel import LocalBrokerChannel
    from privilege_route_client import OpenRoute, RouteClient
    from privilege_scope_client import InboxVerificationStatus, InteractiveScopeClient
    from privilege_scope_launch import (
        InteractiveExitKind,
        InteractiveLaunchRequest,
        InteractiveScopeProtocolError,
        InteractiveTopology,
    )

    selected = load_root_owned(
        Path("/run/inbox-cli-seat-public.json")
    ).select_by_key_label(
        requester="main", target="main", seat="laptop", key_label="0407"
    )
    requester = load_production_enrollment()
    if requester.local_machine != "main":
        raise ValueError("requester fixture changed local machine")
    route_id = selected.route_id
    key = selected.key.fingerprint.encode("ascii")
    cold = LoopbackColdMaster(selected)
    master = ManagedMasterProvider(
        selected_route=selected,
        askpass="/usr/bin/false",
        provider=cold,
        runtime_root=_RUNTIME,
    )
    routes = RouteClient(transport=LocalBrokerChannel())
    management = InboxManagementClient()
    if master.status().state != "disconnected":
        raise ValueError("guest fixture refuses a preexisting retained connection")

    def disconnect_master() -> None:
        if master.disconnect().state != "disconnected":
            raise ValueError("owned guest master cleanup was not confirmed")

    def close_route() -> None:
        closed = routes.close(route_id)
        if closed.route_id != route_id or closed.remaining_lifetime_ns != 0:
            raise ValueError("owned guest route cleanup was not confirmed")

    with ExitStack() as cleanup:
        connection = master.connect(lifetime_seconds=120)
        cleanup.callback(disconnect_master)
        if connection.state != "connected" or connection.lease is None:
            raise ValueError(
                "production master cache did not retain a connected master"
            )
        lease = connection.lease
        route = routes.open(
            OpenRoute(
                route_id=route_id,
                requested_lifetime_ns=120_000_000_000,
                selected_key=key,
            )
        )
        cleanup.callback(close_route)
        request = InteractiveLaunchRequest(
            route_id=route.route_id,
            topology=InteractiveTopology.PIPES,
            argv=(b"/usr/bin/bash", b"-c", b"exit 42"),
            cwd=b"/home/ntw",
            environment=(b"LANG=C.UTF-8",),
        )
        marker = Path("/run/user/1000/inbox-cli-unregistered-release")
        native_release_before_picv(
            InteractiveLaunchRequest(
                route_id=route.route_id,
                topology=InteractiveTopology.PIPES,
                argv=(
                    b"/usr/bin/bash",
                    b"-c",
                    b"printf released > /run/user/1000/inbox-cli-unregistered-release",
                ),
                cwd=request.cwd,
                environment=request.environment,
            ),
            fresh_scope_stdio(cleanup),
            marker,
        )
        denied = InteractiveScopeClient().prepare(
            request, stdio_fds=fresh_scope_stdio(cleanup)
        )
        cleanup.callback(denied.close)
        denied.begin_inbox_registration()
        if (
            denied.verify_inbox_registration(timeout_seconds=1.0)
            is not InboxVerificationStatus.PENDING
        ):
            raise ValueError("inbox was registered without a production controller")
        try:
            denied.release()
        except InteractiveScopeProtocolError:
            print("OMARCHY_INBOX_REGISTRATION pre_picv_release_refused=1", flush=True)
        else:
            raise ValueError("scope released before inbox verification")
        finally:
            denied.close()

        scope = InteractiveScopeClient().prepare(
            request, stdio_fds=fresh_scope_stdio(cleanup)
        )
        cleanup.callback(scope.close)
        try:
            challenge = scope.begin_inbox_registration()
            cleanup.callback(management.close, route_id, key)
            if management.open(route_id, key) is not InboxState.ready:
                raise ValueError("production controller did not become ready")
            deadline = time.monotonic() + 5
            verified = False
            while time.monotonic() < deadline:
                if (
                    scope.verify_inbox_registration(timeout_seconds=1.0)
                    is InboxVerificationStatus.VERIFIED
                ):
                    verified = True
                    break
                time.sleep(0.025)
            if not verified:
                raise ValueError("native PICV did not verify the production SIC claim")
            scope.release()
            print("OMARCHY_INBOX_REGISTRATION production_picv_verified=1", flush=True)
            deadline = time.monotonic() + 5
            result = None
            scope.begin_exit_query()
            while time.monotonic() < deadline:
                result = scope.poll_exit_query()
                if result is not None:
                    if result.kind is not InteractiveExitKind.RUNNING:
                        break
                    scope.begin_exit_query()
                time.sleep(0.025)
            if result is None or result.kind is InteractiveExitKind.RUNNING:
                raise ValueError("registered scope exit timed out")
            if result.kind is not InteractiveExitKind.EXITED or result.code != 42:
                raise ValueError(
                    f"unexpected registered scope exit: {result.kind} {result.code}"
                )
            print("OMARCHY_INBOX_REGISTRATION registered_scope_exit=42", flush=True)
            if management.status(route_id, key) is not InboxState.ready:
                raise ValueError("controller lost readiness before passenger loss")
            passenger: int | None = None
            for entry in Path("/proc").iterdir():
                if not entry.name.isdecimal():
                    continue
                try:
                    if entry.stat().st_uid != 1000:
                        continue
                    argv = (entry / "cmdline").read_bytes().split(b"\0")
                except FileNotFoundError:
                    continue
                if (
                    argv[0] == b"/usr/bin/ssh"
                    and b"-oProxyCommand=/usr/bin/false" in argv
                    and b"/usr/libexec/omarchy-privilege/privilege-seat-inbox-relay"
                    in argv
                ):
                    if passenger is not None:
                        raise ValueError("production passenger was not unique")
                    passenger = int(entry.name)
            if passenger is None:
                raise ValueError("root-created passenger was not observable")
            os.kill(passenger, signal.SIGKILL)
            deadline = time.monotonic() + 5
            final = management.status(route_id, key)
            while final is InboxState.ready and time.monotonic() < deadline:
                time.sleep(0.025)
                final = management.status(route_id, key)
            if final is InboxState.ready:
                raise ValueError("controller remained ready after passenger loss")
            report = {
                "accepted": False,
                "case": "production-inbox-registration",
                "version": 1,
                "route_id": route_id.hex(),
                "scope_id": challenge.scope_id.hex(),
                "inbox_nonce": challenge.inbox_nonce.hex(),
                "master_pid": lease.owner.pid if lease.owner is not None else None,
                "passenger_pid": passenger,
                "pre_picv_release_refused": True,
                "native_pre_picv_release_refused": True,
                "production_picv_verified": True,
                "unprivileged_scope_exit": result.code,
                "relay_loss_invalidated_ready": True,
                "post_loss_state": final.name,
                "pap2_approval": "not-tested-no-wayland-seat",
                "privileged_output_exit": "not-tested",
            }
            print(
                "OMARCHY_INBOX_REGISTRATION " + json.dumps(report, sort_keys=True),
                flush=True,
            )
            Path("/run/user/1000/inbox-cli-registration.json").write_text(
                json.dumps(report)
            )
        finally:
            scope.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
