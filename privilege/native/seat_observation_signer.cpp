#include "seat_observation_signer.hpp"

#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr std::size_t seat_boot_identity_bytes{32U};
constexpr std::size_t maximum_seat_broker_bytes{512U};
constexpr std::size_t maximum_target_broker_bytes{512U};
constexpr std::size_t maximum_tracked_challenges{1'024U};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_context(const SeatObservationContext &context) noexcept -> bool {
    return nonzero(context.request_id.value) && nonzero(context.route_id.value) &&
           nonzero(context.target_preflight_nonce.value) &&
           !context.seat_broker.pinned_key.empty() &&
           context.seat_broker.pinned_key.size() <= maximum_seat_broker_bytes &&
           context.seat_boot_identity.value.size() == seat_boot_identity_bytes;
}

[[nodiscard]] auto same_challenge(const SeatFreshnessChallenge &left,
                                  const SeatFreshnessChallenge &right) noexcept -> bool {
    return left.context.request_id.value == right.context.request_id.value &&
           left.context.route_id.value == right.context.route_id.value &&
           left.context.target_preflight_nonce.value ==
               right.context.target_preflight_nonce.value &&
           left.context.seat_broker.pinned_key == right.context.seat_broker.pinned_key &&
           left.context.seat_boot_identity.value == right.context.seat_boot_identity.value &&
           left.freshness_nonce.value == right.freshness_nonce.value &&
           left.sequence == right.sequence;
}

[[nodiscard]] auto valid_challenge(const SeatFreshnessChallenge &challenge) noexcept -> bool {
    return valid_context(challenge.context) && nonzero(challenge.freshness_nonce.value) &&
           challenge.sequence != 0U;
}

[[nodiscard]] auto valid_policy(const SeatObservationSigningPolicy &policy) noexcept -> bool {
    return nonzero(policy.route_id.value) && !policy.target_broker.pinned_key.empty() &&
           policy.target_broker.pinned_key.size() <= maximum_target_broker_bytes &&
           !policy.seat_broker.pinned_key.empty() &&
           policy.seat_broker.pinned_key.size() <= maximum_seat_broker_bytes &&
           policy.seat_boot_identity.value.size() == seat_boot_identity_bytes &&
           policy.maximum_tracked_challenges > 0U &&
           policy.maximum_tracked_challenges <= maximum_tracked_challenges;
}

} // namespace

auto SeatObservationSigningService::create(
    SeatObservationSigningPolicy policy,
    std::unique_ptr<SeatObservationChallengeVerifier> challenge_verifier,
    std::unique_ptr<SeatObservationSeatLockSource> lock_source,
    std::unique_ptr<SeatObservationIssuer> issuer)
    -> Result<std::unique_ptr<SeatObservationSigningService>> {
    if (!valid_policy(policy) || !challenge_verifier || !lock_source || !issuer) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<SeatObservationSigningService>(
        std::move(policy), std::move(challenge_verifier), std::move(lock_source), std::move(issuer),
        ConstructionToken{});
}

auto SeatObservationSigningService::lock_is_unlocked() const -> Result<void> {
    const auto state = lock_source_->state();
    if (!state.has_value()) {
        return std::unexpected{state.error()};
    }
    return *state == SeatObservationSeatLockState::unlocked
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto SeatObservationSigningService::valid_verified_challenge(
    const SeatObservationSigningRequest &request,
    const VerifiedSeatObservationChallenge &verified) const -> Result<void> {
    const SeatFreshnessChallenge &challenge = verified.challenge;
    if (!valid_challenge(request.challenge) || !valid_challenge(challenge) ||
        !same_challenge(request.challenge, challenge) ||
        verified.target_broker.pinned_key != request.target_broker.pinned_key ||
        verified.target_broker.pinned_key != policy_.target_broker.pinned_key ||
        challenge.context.route_id.value != policy_.route_id.value ||
        challenge.context.seat_broker.pinned_key != policy_.seat_broker.pinned_key ||
        challenge.context.seat_boot_identity.value != policy_.seat_boot_identity.value) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto SeatObservationSigningService::nonce_key(const SeatFreshnessChallenge &challenge) noexcept
    -> std::array<std::byte, 56> {
    std::array<std::byte, 56> result{};
    std::ranges::copy(challenge.context.request_id.value, result.begin());
    std::ranges::copy(challenge.freshness_nonce.value, result.begin() + 16U);
    for (std::size_t index{}; index < 8U; ++index) {
        const auto shift = static_cast<unsigned int>((7U - index) * 8U);
        result[48U + index] = static_cast<std::byte>(challenge.sequence >> shift);
    }
    return result;
}

auto SeatObservationSigningService::sign(const SeatObservationSigningRequest &request)
    -> Result<SignedSeatObservation> {
    const auto verified = challenge_verifier_->verify(request);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto valid = valid_verified_challenge(request, *verified);
    if (!valid.has_value()) {
        return std::unexpected{valid.error()};
    }
    const auto unlocked = lock_is_unlocked();
    if (!unlocked.has_value()) {
        return std::unexpected{unlocked.error()};
    }

    const auto key = nonce_key(verified->challenge);
    {
        const std::scoped_lock lock{mutex_};
        if (consumed_challenges_.size() >= policy_.maximum_tracked_challenges ||
            !consumed_challenges_.insert(key).second) {
            return std::unexpected{Error::denied};
        }
    }

    const SeatObservation observation{
        .context = verified->challenge.context,
        .freshness_nonce = verified->challenge.freshness_nonce,
        .sequence = verified->challenge.sequence,
        .state = SeatObservationState::unlocked,
    };
    const auto record = encode_seat_observation_record(observation);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature = issuer_->sign(SeatObservationSignaturePurpose::seat_observation_v1,
                                         policy_.seat_broker, *record);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::unavailable : signature.error()};
    }
    const auto still_unlocked = lock_is_unlocked();
    if (!still_unlocked.has_value()) {
        return std::unexpected{still_unlocked.error()};
    }
    return SignedSeatObservation{.observation = observation, .signature = *signature};
}

} // namespace omarchy::privilege
