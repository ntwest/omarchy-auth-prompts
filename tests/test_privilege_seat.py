"""Red behavioral contracts for one combined, fully contextual privilege approval."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from importlib import import_module
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import pytest
from privilege_protocol import BrokerPurpose, Challenge, Invocation, encode_challenge

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType


@dataclass
class _Clock:
    value: float = 10.0

    def monotonic(self) -> float:
        return self.value


@dataclass
class _Popup:
    pin: bytearray | None = field(default_factory=lambda: bytearray(b"2468"))
    contexts: list[object] = field(default_factory=list)
    on_request: Callable[[], None] | None = None

    def request_pin(self, context: object) -> bytearray | None:
        self.contexts.append(context)
        if self.on_request is not None:
            self.on_request()
        return self.pin


@dataclass
class _Signer:
    calls: list[tuple[object, bytearray]] = field(default_factory=list)

    def sign(self, challenge: object, pin: bytearray) -> bytes:
        self.calls.append((challenge, pin))
        return b"software-signature"


@dataclass
class _Turns:
    locked: bool | None = False
    events: list[str] = field(default_factory=list)

    def acquire(self, kind: str) -> None:
        self.events.append(f"acquire:{kind}")

    def release(self, kind: str) -> None:
        self.events.append(f"release:{kind}")


@dataclass(frozen=True)
class _SoftwareBrokerPin:
    """A deterministic target-broker enrollment pin, never an SSH host alias."""

    fingerprint: str


_TARGET_BROKER = _SoftwareBrokerPin("SHA256:target-broker")
_BROKER_SIGNATURE = b"software-broker-signature"


@dataclass(frozen=True)
class _SignedChallenge:
    """An untrusted transport envelope; its presentation flag has no authority."""

    challenge: Challenge
    signed_frame: bytes
    signature: bytes | None
    broker_pin: _SoftwareBrokerPin
    purpose: BrokerPurpose
    presentation_verified: bool


@dataclass
class _NativeChallengeVerifier:
    """A software fake for the injected native verifier's exact-binding boundary."""

    expected_challenge: Challenge
    expected_broker_pin: _SoftwareBrokerPin = _TARGET_BROKER
    expected_purpose: BrokerPurpose = BrokerPurpose.CHALLENGE
    expected_signature: bytes = _BROKER_SIGNATURE
    calls: list[object] = field(default_factory=list)

    def verify(
        self,
        envelope: object,
        *,
        broker_pin: _SoftwareBrokerPin,
        purpose: BrokerPurpose,
    ) -> Challenge | None:
        self.calls.append(envelope)
        if (
            not isinstance(envelope, _SignedChallenge)
            or broker_pin != self.expected_broker_pin
            or purpose is not self.expected_purpose
            or envelope.broker_pin != self.expected_broker_pin
            or envelope.purpose is not self.expected_purpose
            or envelope.challenge.protocol_version != 1
            or envelope.signed_frame != encode_challenge(self.expected_challenge)
            or envelope.signature != self.expected_signature
        ):
            return None
        return self.expected_challenge


@dataclass(frozen=True)
class _TrustedRoster:
    """A fixed local enrollment map; the challenge carries no caller-supplied key alias."""

    entries: tuple[tuple[bytes, str], ...]

    def label_for(self, fingerprint: bytes) -> str | None:
        for enrolled_fingerprint, label in self.entries:
            if fingerprint == enrolled_fingerprint:
                return label
        return None


_ROSTER = _TrustedRoster(
    entries=(
        (b"SHA256:fixture-0406", "0406"),
        (b"SHA256:fixture-0407", "0407"),
    )
)


@runtime_checkable
class _Approval(Protocol):
    """The seat returns a signed approval, never a display-only acknowledgement."""

    signature: bytes


@runtime_checkable
class _CardContext(Protocol):
    """Every verified label that must remain visible while approval is pending."""

    requester: str
    target: str
    execution_account: str
    seat: str
    selected_key: str
    key_fingerprint: str
    request_id: str
    command: tuple[str, ...]
    approval_deadline_monotonic: float


@runtime_checkable
class _SeatController(Protocol):
    """Only the small injected controller seam is required by these tests."""

    def run(self, challenge: object) -> _Approval:
        """Approve one native-verified signed envelope or fail closed."""
        ...


def _challenge(
    *,
    remaining_nanoseconds: int = 5_000_000_000,
    selected_key: bytes = b"SHA256:fixture-0406",
) -> Challenge:
    """One complete signed context; all identities are software fixture values."""
    return Challenge(
        protocol_version=1,
        purpose=BrokerPurpose.CHALLENGE,
        request_id=b"r" * 16,
        nonce=b"n" * 32,
        broker_boot_identity=b"boot",
        policy_generation=1,
        route_id=b"o" * 16,
        approval_deadline_ns=remaining_nanoseconds,
        requester=b"omarchy-main",
        target=b"omarchy-basement",
        seat=b"omarchy-legion-laptop",
        caller_uid=1000,
        caller_pid=123,
        caller_start_identity=456,
        execution_uid=0,
        selected_key=selected_key,
        administrator_policy=b"profile",
        invocation=Invocation(
            argv=(b"/usr/bin/id", b"-u"),
            executable_path=b"/usr/bin/id",
            executable_identity=b"id:fixture",
            working_directory=b"/",
            environment_policy=b"empty",
            output_machine=b"omarchy-main",
            output_uid=1000,
        ),
    )


def _signed_challenge(
    challenge: Challenge,
    *,
    broker_pin: _SoftwareBrokerPin = _TARGET_BROKER,
    purpose: BrokerPurpose = BrokerPurpose.CHALLENGE,
    presentation_verified: bool = True,
    signed_frame: bytes | None = None,
    signature: bytes | None = _BROKER_SIGNATURE,
) -> _SignedChallenge:
    """Build a transport fixture with exact bytes from the canonical frame encoder."""
    return _SignedChallenge(
        challenge=challenge,
        signed_frame=encode_challenge(challenge) if signed_frame is None else signed_frame,
        signature=signature,
        broker_pin=broker_pin,
        purpose=purpose,
        presentation_verified=presentation_verified,
    )


def _seat_module() -> ModuleType:
    """Load the future controller without calling a real popup, key, or transport."""
    return import_module("privilege_seat")


def _controller(
    module: ModuleType,
    *,
    clock: _Clock,
    popup: _Popup,
    signer: _Signer,
    turns: _Turns,
    roster: _TrustedRoster = _ROSTER,
    verifier: _NativeChallengeVerifier | None = None,
) -> _SeatController:
    active_verifier = _NativeChallengeVerifier(_challenge()) if verifier is None else verifier
    controller = module.SeatController(
        clock=clock.monotonic,
        popup=popup,
        signer=signer,
        turns=turns,
        roster=roster,
        verifier=active_verifier,
        target_broker_pin=_TARGET_BROKER,
    )
    assert isinstance(controller, _SeatController)
    return controller


def test_complete_verified_context_is_visible_before_one_pin_and_one_signature() -> None:
    """The signed requester, target, account, seat, key, command, expiry, and ID reach the card."""
    module = _seat_module()
    clock = _Clock()
    popup = _Popup()
    signer = _Signer()
    turns = _Turns()
    controller = _controller(module, clock=clock, popup=popup, signer=signer, turns=turns)

    approval = controller.run(_signed_challenge(_challenge()))

    assert approval.signature == b"software-signature"
    assert len(popup.contexts) == 1
    context = popup.contexts[0]
    assert isinstance(context, _CardContext)
    assert context.requester == "omarchy-main"
    assert context.target == "omarchy-basement"
    assert context.execution_account == "root"
    assert context.seat == "omarchy-legion-laptop"
    assert context.selected_key == "0406"
    assert context.key_fingerprint == "SHA256:fixture-0406"
    assert context.request_id == "72" * 16
    assert context.command == ("/usr/bin/id", "-u")
    assert context.approval_deadline_monotonic == 15.0
    assert len(signer.calls) == 1


def test_seat_requires_exact_target_broker_verification_before_popup_or_pin() -> None:
    """A presentation flag and a plain challenge are not proof of a signed target invocation."""
    module = _seat_module()
    canonical = _challenge()
    verifier = _NativeChallengeVerifier(canonical)
    popup = _Popup()
    signer = _Signer()
    controller = _controller(
        module,
        clock=_Clock(),
        popup=popup,
        signer=signer,
        turns=_Turns(),
        verifier=verifier,
    )
    modified_invocation = replace(
        canonical,
        invocation=replace(canonical.invocation, argv=(b"/usr/bin/whoami",)),
    )
    altered_envelope = _signed_challenge(
        modified_invocation,
        signed_frame=encode_challenge(canonical),
        signature=_BROKER_SIGNATURE,
    )

    assert controller.run(altered_envelope).signature == b"software-signature"
    assert verifier.calls == [altered_envelope]
    assert len(popup.contexts) == 1
    context = popup.contexts[0]
    assert isinstance(context, _CardContext)
    assert context.command == ("/usr/bin/id", "-u")
    assert len(signer.calls) == 1
    assert signer.calls[0][0] is canonical

    unsupported_version = replace(canonical, protocol_version=2)
    rejected = (
        canonical,
        _signed_challenge(
            canonical,
            broker_pin=_SoftwareBrokerPin("SHA256:wrong-target-broker"),
            presentation_verified=True,
        ),
        _signed_challenge(canonical, purpose=BrokerPurpose.ORIGIN, presentation_verified=True),
        _signed_challenge(canonical, signature=None, presentation_verified=True),
        _signed_challenge(canonical, signature=b"forged-broker-signature", presentation_verified=True),
        _signed_challenge(
            unsupported_version,
            presentation_verified=True,
            signed_frame=b"unsupported-version-frame",
        ),
    )

    for envelope in rejected:
        with pytest.raises(module.UnverifiedChallenge):
            controller.run(envelope)
        assert len(popup.contexts) == 1
        assert len(signer.calls) == 1


def test_unknown_enrolled_key_fingerprint_refuses_before_popup_or_pin() -> None:
    """Only the trusted local roster may turn an enrolled fingerprint into a human key label."""
    module = _seat_module()
    popup = _Popup()
    signer = _Signer()
    unknown = _challenge(selected_key=b"SHA256:caller-supplied-alias")
    controller = _controller(
        module,
        clock=_Clock(),
        popup=popup,
        signer=signer,
        turns=_Turns(),
        verifier=_NativeChallengeVerifier(unknown),
    )

    with pytest.raises(module.UnknownEnrolledKey):
        controller.run(_signed_challenge(unknown))
    assert popup.contexts == []
    assert signer.calls == []


def test_injected_trusted_roster_label_is_shown_instead_of_a_hardcoded_label() -> None:
    """The card's human key label comes from the reviewed local roster, not the challenge."""
    module = _seat_module()
    popup = _Popup()
    signer = _Signer()
    replacement_roster = _TrustedRoster(entries=((b"SHA256:fixture-0406", "0407"),))
    controller = _controller(
        module,
        clock=_Clock(),
        popup=popup,
        signer=signer,
        turns=_Turns(),
        roster=replacement_roster,
    )

    controller.run(_signed_challenge(_challenge()))

    assert len(popup.contexts) == 1
    context = popup.contexts[0]
    assert isinstance(context, _CardContext)
    assert context.selected_key == "0407"
    assert context.key_fingerprint == "SHA256:fixture-0406"


def test_empty_trusted_roster_refuses_before_popup_or_pin() -> None:
    """An installed feature without an enrolled key mapping fails closed instead of guessing a label."""
    module = _seat_module()
    popup = _Popup()
    signer = _Signer()
    controller = _controller(
        module,
        clock=_Clock(),
        popup=popup,
        signer=signer,
        turns=_Turns(),
        roster=_TrustedRoster(entries=()),
    )

    with pytest.raises(module.UnknownEnrolledKey):
        controller.run(_signed_challenge(_challenge()))
    assert popup.contexts == []
    assert signer.calls == []


def test_unknown_or_locked_seat_refuses_before_popup_or_signer() -> None:
    """Both a known lock and an uncertain lock state are fail-closed before PIN entry."""
    module = _seat_module()
    for locked in (True, None):
        popup = _Popup()
        signer = _Signer()
        controller = _controller(
            module,
            clock=_Clock(),
            popup=popup,
            signer=signer,
            turns=_Turns(locked=locked),
        )

        with pytest.raises(module.SeatLocked):
            controller.run(_signed_challenge(_challenge()))
        assert popup.contexts == []
        assert signer.calls == []


def test_seat_uses_its_local_monotonic_expiry_without_extending_target_lifetime() -> None:
    """Transport delay cannot extend the signed remaining approval duration."""
    module = _seat_module()
    clock = _Clock(value=10.0)
    popup = _Popup(on_request=lambda: setattr(clock, "value", 15.1))
    signer = _Signer()
    controller = _controller(module, clock=clock, popup=popup, signer=signer, turns=_Turns())

    with pytest.raises(module.SeatExpired):
        controller.run(_signed_challenge(_challenge(remaining_nanoseconds=5_000_000_000)))
    assert len(popup.contexts) == 1
    context = popup.contexts[0]
    assert isinstance(context, _CardContext)
    assert context.approval_deadline_monotonic == 15.0
    assert popup.pin == bytearray(b"\0\0\0\0")
    assert signer.calls == []


def test_cancelled_popup_cleans_up_without_a_signature() -> None:
    """Escape/cancel clears the pending approval instead of retrying or retaining PIN data."""
    module = _seat_module()
    popup = _Popup(pin=None)
    signer = _Signer()
    turns = _Turns()
    controller = _controller(module, clock=_Clock(), popup=popup, signer=signer, turns=turns)

    with pytest.raises(module.SeatCancelled):
        controller.run(_signed_challenge(_challenge()))
    assert signer.calls == []
    assert turns.events == ["acquire:signer", "release:signer"]


def test_signer_turn_releases_before_the_target_authentication_turn() -> None:
    """Opposite-direction requests cannot deadlock the seat and target authentication queues."""
    module = _seat_module()
    turns = _Turns()
    controller = _controller(
        module,
        clock=_Clock(),
        popup=_Popup(),
        signer=_Signer(),
        turns=turns,
    )

    controller.run(_signed_challenge(_challenge()))

    assert turns.events == [
        "acquire:signer",
        "release:signer",
        "acquire:target",
        "release:target",
    ]
