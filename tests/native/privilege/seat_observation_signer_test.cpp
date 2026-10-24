#include "seat_observation_signer.hpp"

#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto one_byte(const char value) -> privilege::Bytes {
    return {static_cast<std::byte>(static_cast<unsigned char>(value))};
}

[[nodiscard]] auto id(const std::byte value) -> std::array<std::byte, 16> {
    std::array<std::byte, 16> result{};
    result.front() = value;
    return result;
}

[[nodiscard]] auto nonce(const std::byte value) -> privilege::Nonce {
    privilege::Nonce result{};
    result.value.front() = value;
    return result;
}

[[nodiscard]] auto challenge() -> privilege::SeatFreshnessChallenge {
    return {
        .context =
            {
                .request_id = {.value = id(std::byte{1})},
                .route_id = {.value = id(std::byte{2})},
                .target_preflight_nonce = nonce(std::byte{3}),
                .seat_broker = {.pinned_key = one_byte('s')},
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
            },
        .freshness_nonce = nonce(std::byte{5}),
        .sequence = 1U,
    };
}

class FixtureChallengeVerifier final : public privilege::SeatObservationChallengeVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::SeatObservationSigningRequest &request)
        -> privilege::Result<privilege::VerifiedSeatObservationChallenge> override {
        ++calls;
        if (reject || request.target_challenge_record != one_byte('c') ||
            request.target_challenge_signature != one_byte('v')) {
            return std::unexpected{privilege::Error::denied};
        }
        return privilege::VerifiedSeatObservationChallenge{
            .challenge = returned_challenge,
            .target_broker = returned_target,
        };
    }

    privilege::SeatFreshnessChallenge returned_challenge{challenge()};
    privilege::MachineIdentity returned_target{.pinned_key = one_byte('t')};
    unsigned int calls{};
    bool reject{};
};

class FixtureLockSource final : public privilege::SeatObservationSeatLockSource {
  public:
    [[nodiscard]] auto state() const
        -> privilege::Result<privilege::SeatObservationSeatLockState> override {
        ++calls;
        return next_state;
    }

    mutable unsigned int calls{};
    privilege::SeatObservationSeatLockState next_state{
        privilege::SeatObservationSeatLockState::unlocked,
    };
};

class FixtureIssuer final : public privilege::SeatObservationIssuer {
  public:
    [[nodiscard]] auto sign(const privilege::SeatObservationSignaturePurpose purpose,
                            const privilege::MachineIdentity &issuer,
                            const privilege::ByteView record)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        last_purpose = purpose;
        last_issuer = issuer;
        last_record.assign(record.begin(), record.end());
        if (change_lock != nullptr) {
            change_lock->next_state = privilege::SeatObservationSeatLockState::locked;
        }
        return fail ? privilege::Result<privilege::Bytes>{std::unexpected{
                          privilege::Error::unavailable}}
                    : privilege::Result<privilege::Bytes>{one_byte('z')};
    }

    mutable unsigned int calls{};
    bool fail{};
    FixtureLockSource *change_lock{};
    privilege::SeatObservationSignaturePurpose last_purpose{
        privilege::SeatObservationSignaturePurpose::seat_observation_v1,
    };
    privilege::MachineIdentity last_issuer{};
    privilege::Bytes last_record;
};

class FixtureNonceSource final : public privilege::SeatObservationNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override { return next_nonce; }

    privilege::Nonce next_nonce{nonce(std::byte{5})};
};

class FixtureClock final : public privilege::SeatObservationClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return current; }

    std::chrono::nanoseconds current{};
};

class FixtureObservationVerifier final : public privilege::SeatObservationVerifier {
  public:
    [[nodiscard]] auto verify_seat_observation(
        const privilege::SeatObservationSignaturePurpose purpose,
        const privilege::MachineIdentity &identity, const privilege::SeatObservation &,
        const privilege::ByteView signature) const -> privilege::Result<void> override {
        ++calls;
        return purpose == privilege::SeatObservationSignaturePurpose::seat_observation_v1 &&
                       identity.pinned_key == one_byte('s') &&
                       std::ranges::equal(signature, one_byte('z'))
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    mutable unsigned int calls{};
};

[[nodiscard]] auto policy() -> privilege::SeatObservationSigningPolicy {
    return {
        .route_id = {.value = id(std::byte{2})},
        .target_broker = {.pinned_key = one_byte('t')},
        .seat_broker = {.pinned_key = one_byte('s')},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .maximum_tracked_challenges = 4U,
    };
}

[[nodiscard]] auto request() -> privilege::SeatObservationSigningRequest {
    return {
        .challenge = challenge(),
        .target_broker = {.pinned_key = one_byte('t')},
        .target_challenge_record = one_byte('c'),
        .target_challenge_signature = one_byte('v'),
    };
}

[[nodiscard]] auto make_service(FixtureChallengeVerifier &challenge_verifier,
                                FixtureLockSource &lock_source, FixtureIssuer &issuer)
    -> privilege::Result<std::unique_ptr<privilege::SeatObservationSigningService>> {
    return privilege::SeatObservationSigningService::create(policy(), challenge_verifier,
                                                            lock_source, issuer);
}

[[nodiscard]] auto signs_only_a_verified_unlocked_challenge() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    const auto service = make_service(challenge_verifier, lock_source, issuer);
    if (!service.has_value()) {
        return false;
    }
    const auto signed_observation = (*service)->sign(request());
    const auto decoded = signed_observation.has_value()
                             ? privilege::decode_seat_observation_record(issuer.last_record)
                             : privilege::Result<privilege::SeatObservation>{
                                   std::unexpected{privilege::Error::denied}};
    return check(signed_observation.has_value(), "verified unlocked challenge is signed") &&
           check(signed_observation->signature == one_byte('z'), "issuer signature is returned") &&
           check(issuer.calls == 1U, "issuer receives one canonical record") &&
           check(lock_source.calls == 2U, "lock is checked before and after signing") &&
           check(issuer.last_purpose ==
                     privilege::SeatObservationSignaturePurpose::seat_observation_v1,
                 "issuer receives dedicated observation purpose") &&
           check(issuer.last_issuer.pinned_key == one_byte('s'), "issuer is enrolled seat") &&
           check(decoded.has_value() && decoded->context.request_id.value == id(std::byte{1}) &&
                     decoded->state == privilege::SeatObservationState::unlocked,
                 "canonical record binds verified unlocked challenge");
}

[[nodiscard]] auto rejects_untrusted_or_locked_inputs() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    const auto service = make_service(challenge_verifier, lock_source, issuer);
    if (!service.has_value()) {
        return false;
    }
    challenge_verifier.reject = true;
    const auto unverifiable = (*service)->sign(request());
    challenge_verifier.reject = false;
    lock_source.next_state = privilege::SeatObservationSeatLockState::locked;
    const auto locked = (*service)->sign(request());
    lock_source.next_state = privilege::SeatObservationSeatLockState::uncertain;
    const auto uncertain = (*service)->sign(request());
    lock_source.next_state = privilege::SeatObservationSeatLockState::unlocked;
    auto wrong_route = request();
    wrong_route.challenge.context.route_id.value = id(std::byte{9});
    const auto route = (*service)->sign(wrong_route);
    auto wrong_target = request();
    wrong_target.target_broker.pinned_key = one_byte('x');
    const auto target = (*service)->sign(wrong_target);
    return check(!unverifiable.has_value() && !locked.has_value() && !uncertain.has_value() &&
                     !route.has_value() && !target.has_value(),
                 "untrusted, locked, uncertain, and mismatched inputs are refused") &&
           check(issuer.calls == 0U, "refused inputs never reach root signer");
}

[[nodiscard]] auto consumes_a_challenge_once_and_hides_signature_on_lock_transition() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    const auto service = make_service(challenge_verifier, lock_source, issuer);
    if (!service.has_value()) {
        return false;
    }
    issuer.change_lock = &lock_source;
    const auto transitioned = (*service)->sign(request());
    lock_source.next_state = privilege::SeatObservationSeatLockState::unlocked;
    const auto replay = (*service)->sign(request());
    return check(!transitioned.has_value() && transitioned.error() == privilege::Error::denied,
                 "post-sign lock transition hides signature") &&
           check(!replay.has_value() && replay.error() == privilege::Error::denied,
                 "post-sign transition consumes challenge") &&
           check(issuer.calls == 1U, "replay never signs twice");
}

[[nodiscard]] auto consumes_a_challenge_when_the_issuer_outcome_is_ambiguous() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    issuer.fail = true;
    const auto service = make_service(challenge_verifier, lock_source, issuer);
    if (!service.has_value()) {
        return false;
    }
    const auto failed = (*service)->sign(request());
    issuer.fail = false;
    const auto replay = (*service)->sign(request());
    return check(!failed.has_value() && failed.error() == privilege::Error::unavailable,
                 "an unavailable issuer result is refused") &&
           check(!replay.has_value() && replay.error() == privilege::Error::denied,
                 "an ambiguous issuer result still consumes the challenge") &&
           check(issuer.calls == 1U, "an ambiguous issuer result is never retried");
}

[[nodiscard]] auto target_clock_alone_bounds_the_fresh_signed_observation() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    FixtureNonceSource nonces;
    FixtureClock target_clock;
    FixtureObservationVerifier observation_verifier;
    const privilege::SeatObservationPolicy target_policy{
        .maximum_pending = 1U,
        .maximum_tracked_requests = 1U,
    };
    const auto target = privilege::SeatObservationSession::create(
        target_policy, nonces, observation_verifier, target_clock);
    const auto service = make_service(challenge_verifier, lock_source, issuer);
    if (!target.has_value() || !service.has_value()) {
        return false;
    }
    const auto issued = (*target)->begin(challenge().context);
    if (!issued.has_value()) {
        return false;
    }
    auto target_request = request();
    target_request.challenge = *issued;
    challenge_verifier.returned_challenge = *issued;
    const auto signed_observation = (*service)->sign(target_request);
    if (!signed_observation.has_value()) {
        return false;
    }
    const auto accepted = (*target)->accept(*signed_observation);
    const auto fresh = (*target)->is_fresh(issued->context.request_id);
    target_clock.current = std::chrono::seconds{2};
    const auto expired = (*target)->is_fresh(issued->context.request_id);
    return check(accepted.has_value() && fresh.has_value(),
                 "target accepts a matching signed observation before its own expiry") &&
           check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "target expires the observation at its two-second clock boundary") &&
           check(observation_verifier.calls == 1U,
                 "target verifies the dedicated seat observation signature once");
}

[[nodiscard]] auto rejects_invalid_policy_and_bounds_tombstones() -> bool {
    FixtureChallengeVerifier challenge_verifier;
    FixtureLockSource lock_source;
    FixtureIssuer issuer;
    auto invalid = policy();
    invalid.maximum_tracked_challenges = 0U;
    const auto invalid_service = privilege::SeatObservationSigningService::create(
        invalid, challenge_verifier, lock_source, issuer);
    auto bounded = policy();
    bounded.maximum_tracked_challenges = 1U;
    const auto service = privilege::SeatObservationSigningService::create(
        bounded, challenge_verifier, lock_source, issuer);
    if (!service.has_value()) {
        return false;
    }
    const auto first = (*service)->sign(request());
    auto next = request();
    next.challenge.context.request_id.value = id(std::byte{8});
    challenge_verifier.returned_challenge = next.challenge;
    const auto saturated = (*service)->sign(next);
    return check(!invalid_service.has_value(), "invalid signer policy is refused") &&
           check(first.has_value(), "first challenge uses bounded tombstone") &&
           check(!saturated.has_value() && saturated.error() == privilege::Error::denied,
                 "tombstone capacity refuses a second challenge");
}

} // namespace

auto main() -> int {
    const bool passed = signs_only_a_verified_unlocked_challenge() &&
                        rejects_untrusted_or_locked_inputs() &&
                        consumes_a_challenge_once_and_hides_signature_on_lock_transition() &&
                        consumes_a_challenge_when_the_issuer_outcome_is_ambiguous() &&
                        target_clock_alone_bounds_the_fresh_signed_observation() &&
                        rejects_invalid_policy_and_bounds_tombstones();
    return passed ? 0 : 1;
}
