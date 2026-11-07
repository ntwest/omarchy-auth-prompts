"""Acceptance composition tests for ordinary SSH source route ownership."""

from __future__ import annotations

import os
import stat
import threading
import uuid
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, override

import pytest
from privilege_cli import (
    PreRouteOpenRefusal,
    PrivilegeCLIResponse,
    TransportError,
    TransportUnavailable,
)
from privilege_ssh_client import PrivateControlListener, SourceRouteCoordinator
from privilege_ssh_session import (
    CompletionObservation,
    ControlClient,
    SessionHint,
    SSHSessionError,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Generator


@pytest.fixture
def hint() -> Generator[SessionHint]:
    """Give every xdist case its own real route-lock name."""
    route_id = uuid.uuid4().bytes
    session_hint = SessionHint(
        seat="main",
        target="basement",
        key_label="0407",
        generation=7,
        route_id=route_id,
        session_nonce=bytes.fromhex("02" * 32),
        control_socket=Path("/run/user/1000/unused-ordinary-ssh-control.sock"),
    )
    yield session_hint
    lock_path = Path(
        f"/run/user/{os.getuid()}/omarchy-privilege-ssh-locks/{route_id.hex()}.lock"
    )
    try:
        metadata = os.lstat(lock_path)
    except FileNotFoundError:
        return
    if (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == os.getuid()
        and stat.S_IMODE(metadata.st_mode) == 0o600
    ):
        try:
            lock_path.unlink()
        except FileNotFoundError:
            return


@dataclass
class _Runtime:
    """The source runtime boundary, with an optional event-controlled cold open."""

    block_open: bool = False
    open_transport_failures: list[TransportError] = field(default_factory=list)
    calls: list[tuple[str, ...]] = field(default_factory=list)
    open_started: threading.Event = field(default_factory=threading.Event)
    allow_open: threading.Event = field(default_factory=threading.Event)
    close_started: threading.Event = field(default_factory=threading.Event)

    def request(self, arguments: tuple[str, ...]) -> PrivilegeCLIResponse:
        self.calls.append(arguments)
        if arguments[0] == "open":
            self.open_started.set()
            if self.block_open:
                assert self.allow_open.wait(timeout=2.0)
            if self.open_transport_failures:
                raise self.open_transport_failures.pop(0)
        elif arguments[0] == "close":
            self.close_started.set()
        return PrivilegeCLIResponse(0)


@dataclass
class _NativeStatus:
    """The authenticated native-status boundary used by completed attempts."""

    observations: list[CompletionObservation] = field(default_factory=list)

    def matches(self, _hint: SessionHint, observation: CompletionObservation) -> bool:
        self.observations.append(observation)
        return True


@dataclass
class _Background:
    """Capture a worker failure so every test can join it deterministically."""

    thread: threading.Thread
    completed: threading.Event
    started: threading.Event
    error: BaseException | None = None


@dataclass(slots=True)
class _InterleavingCoordinator(SourceRouteCoordinator):
    """Pause exactly after cold acquisition marks its route as opened."""

    opened_marked: threading.Event = field(default_factory=threading.Event)
    allow_acquire: threading.Event = field(default_factory=threading.Event)

    @override
    def __setattr__(self, name: str, value: object) -> None:
        super().__setattr__(name, value)
        if name == "_opened" and value is True:
            self.opened_marked.set()
            assert self.allow_acquire.wait(timeout=2.0)


def _start(operation: Callable[[], None]) -> _Background:
    completed = threading.Event()
    background = _Background(threading.Thread(), completed, threading.Event())

    def run() -> None:
        background.started.set()
        try:
            operation()
        except BaseException as error:
            background.error = error
        finally:
            completed.set()

    background.thread = threading.Thread(target=run)
    background.thread.start()
    return background


def _join(background: _Background) -> BaseException | None:
    assert background.completed.wait(timeout=2.0)
    background.thread.join(timeout=2.0)
    assert not background.thread.is_alive()
    return background.error


def _client(listener: PrivateControlListener) -> ControlClient:
    return ControlClient(
        replace(listener.hint, control_socket=listener.path), timeout=1.0
    )


def _observation(
    attempt_nonce: bytes,
    request_id: bytes,
    *,
    output_complete: bool = True,
) -> CompletionObservation:
    return CompletionObservation(
        attempt_nonce=attempt_nonce,
        request_id=request_id,
        kind="exited",
        code=0,
        output_complete=output_complete,
    )


def test_one_listener_releases_two_sequential_verified_requests(
    hint: SessionHint,
) -> None:
    """A coordinator must reopen after releasing a verified prior request."""
    runtime = _Runtime()
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    first_attempt = bytes.fromhex("03" * 16)
    first_request = bytes.fromhex("04" * 16)
    second_attempt = bytes.fromhex("05" * 16)
    second_request = bytes.fromhex("06" * 16)

    with PrivateControlListener(hint, coordinator) as listener:
        first = _client(listener)
        first.acquire(first_attempt)
        first.finish(_observation(first_attempt, first_request))

        second = _client(listener)
        second.acquire(second_attempt)
        second.finish(_observation(second_attempt, second_request))

    assert status.observations == [
        _observation(first_attempt, first_request),
        _observation(second_attempt, second_request),
    ]
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_known_nonexecution_releases_before_the_next_request(hint: SessionHint) -> None:
    """A confirmed unstarted attempt must not poison the next request."""
    runtime = _Runtime()
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    cancelled_attempt = bytes.fromhex("07" * 16)
    cancelled_request = bytes.fromhex("08" * 16)
    next_attempt = bytes.fromhex("09" * 16)
    next_request = bytes.fromhex("0a" * 16)
    cancelled = CompletionObservation(
        attempt_nonce=cancelled_attempt,
        request_id=cancelled_request,
        kind="not_started",
        code=None,
        output_complete=True,
    )

    with PrivateControlListener(hint, coordinator) as listener:
        first = _client(listener)
        first.acquire(cancelled_attempt)
        first.finish(cancelled)

        second = _client(listener)
        second.acquire(next_attempt)
        second.finish(_observation(next_attempt, next_request))

    assert status.observations == [cancelled, _observation(next_attempt, next_request)]
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_listener_survives_a_cold_route_transport_refusal(hint: SessionHint) -> None:
    """One refused cold route must not kill the source listener for the next request."""
    runtime = _Runtime(
        open_transport_failures=[
            PreRouteOpenRefusal("cold route transport is unavailable")
        ]
    )
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    refused_attempt = bytes.fromhex("11" * 16)
    next_attempt = bytes.fromhex("12" * 16)
    next_request = bytes.fromhex("13" * 16)

    with PrivateControlListener(hint, coordinator) as listener:
        with pytest.raises(SSHSessionError, match="session control failed"):
            _client(listener).acquire(refused_attempt)

        next_client = _client(listener)
        next_client.acquire(next_attempt)
        next_client.finish(_observation(next_attempt, next_request))

    assert status.observations == [_observation(next_attempt, next_request)]
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_listener_does_not_replay_an_uncertain_route_open(hint: SessionHint) -> None:
    """A generic transport failure may follow a partial open and must retain recovery."""
    runtime = _Runtime(
        open_transport_failures=[
            TransportUnavailable("route open outcome is uncertain")
        ]
    )
    coordinator = SourceRouteCoordinator(hint, runtime_request=runtime.request)
    refused_attempt = bytes.fromhex("14" * 16)
    retry_attempt = bytes.fromhex("15" * 16)

    with PrivateControlListener(hint, coordinator) as listener:
        with pytest.raises(SSHSessionError, match="session control failed"):
            _client(listener).acquire(refused_attempt)
        with pytest.raises(SSHSessionError, match="session control failed"):
            _client(listener).acquire(retry_attempt)

    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
    ]


@pytest.mark.parametrize(
    "observation",
    [
        CompletionObservation(
            attempt_nonce=bytes.fromhex("0b" * 16),
            request_id=None,
            kind="unknown",
            code=None,
            output_complete=False,
        ),
        _observation(
            bytes.fromhex("0b" * 16),
            bytes.fromhex("0c" * 16),
            output_complete=False,
        ),
    ],
)
def test_uncertain_completion_keeps_the_route_and_rejects_reuse(
    observation: CompletionObservation,
    hint: SessionHint,
) -> None:
    """A missing or incomplete native outcome must retain route recovery ownership."""
    runtime = _Runtime()
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    next_attempt = bytes.fromhex("0d" * 16)

    with PrivateControlListener(hint, coordinator) as listener:
        first = _client(listener)
        first.acquire(observation.attempt_nonce)
        with pytest.raises(SSHSessionError, match="session control failed"):
            first.finish(observation)

        with pytest.raises(SSHSessionError, match="session control failed"):
            _client(listener).acquire(next_attempt)

    assert status.observations == []
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
    ]


def test_abort_claims_a_cold_open_route_before_the_acquirer_can_close_it_again(
    hint: SessionHint,
) -> None:
    """An abort racing the post-open mark must issue one owned close, not two."""
    runtime = _Runtime()
    coordinator = _InterleavingCoordinator(hint, runtime_request=runtime.request)
    acquiring = _start(coordinator.acquire)
    aborting: _Background | None = None
    try:
        assert coordinator.opened_marked.wait(timeout=2.0)
        aborting = _start(coordinator.abort)
        assert aborting.started.wait(timeout=2.0)
        coordinator.allow_acquire.set()
        assert _join(acquiring) is None
        assert _join(aborting) is None
    finally:
        coordinator.allow_acquire.set()
        if aborting is not None:
            _join(aborting)
        _join(acquiring)

    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_disconnect_before_ready_closes_its_fresh_route_after_cold_open(
    hint: SessionHint,
) -> None:
    """A cold open completing after listener loss must close only the new owned route."""
    runtime = _Runtime(block_open=True)
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    listener = PrivateControlListener(hint, coordinator)
    listener.__enter__()
    acquiring = _start(lambda: _client(listener).acquire(bytes.fromhex("0e" * 16)))
    closing: _Background | None = None
    try:
        assert runtime.open_started.wait(timeout=2.0)
        closing = _start(lambda: listener.__exit__(None, None, None))
        error = _join(acquiring)
        assert isinstance(error, SSHSessionError)
        assert not closing.completed.wait(timeout=1.2)

        runtime.allow_open.set()
        assert _join(closing) is None
        assert runtime.close_started.wait(timeout=2.0)
    finally:
        runtime.allow_open.set()
        if closing is None:
            listener.__exit__(None, None, None)
        else:
            _join(closing)
        _join(acquiring)

    assert status.observations == []
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
        ("close", "--on", "basement"),
    ]


def test_disconnect_after_ready_never_eagerly_closes_unknown_native_work(
    hint: SessionHint,
) -> None:
    """A control-peer loss after readiness leaves possible native work recoverable."""
    runtime = _Runtime()
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )

    with PrivateControlListener(hint, coordinator) as listener:
        client = _client(listener)
        client.acquire(bytes.fromhex("0f" * 16))
        client.close()

    assert status.observations == []
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
    ]


def test_listener_teardown_ends_an_idle_ready_control_peer(hint: SessionHint) -> None:
    """Source teardown must wake a server blocked for an idle peer's completion."""
    runtime = _Runtime()
    status = _NativeStatus()
    coordinator = SourceRouteCoordinator(
        hint, runtime_request=runtime.request, status_matches=status.matches
    )
    listener = PrivateControlListener(hint, coordinator)
    listener.__enter__()
    client = _client(listener)
    client.acquire(bytes.fromhex("10" * 16))
    closing = _start(lambda: listener.__exit__(None, None, None))
    try:
        assert _join(closing) is None
    finally:
        client.close()
        _join(closing)

    assert status.observations == []
    assert runtime.calls == [
        ("open", "--on", "basement", "--key", "0407", "--ttl", "300s"),
    ]
