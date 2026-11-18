#include "seat_observation.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr auto freshness_lifetime = seat_observation_freshness_lifetime;
constexpr std::size_t maximum_tracked_requests_limit{
    Limits::maximum_pending_jobs_per_uid * 64U,
};

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_context(const SeatObservationContext &context) noexcept -> bool {
    return nonzero(context.request_id.value) && nonzero(context.route_id.value) &&
           nonzero(context.target_preflight_nonce.value) &&
           !context.seat_broker.pinned_key.empty() &&
           context.seat_boot_identity.value.size() == 32U &&
           std::ranges::any_of(context.seat_boot_identity.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto same_context(const SeatObservationContext &left,
                                const SeatObservationContext &right) noexcept -> bool {
    return left.request_id.value == right.request_id.value &&
           left.route_id.value == right.route_id.value &&
           left.target_preflight_nonce.value == right.target_preflight_nonce.value &&
           left.seat_broker.pinned_key == right.seat_broker.pinned_key &&
           left.seat_boot_identity.value == right.seat_boot_identity.value;
}

[[nodiscard]] auto valid_policy(const SeatObservationPolicy &policy) noexcept -> bool {
    return policy.maximum_pending > 0U &&
           policy.maximum_pending <= Limits::maximum_pending_jobs_per_uid &&
           policy.maximum_tracked_requests >= policy.maximum_pending &&
           policy.maximum_tracked_requests <= maximum_tracked_requests_limit;
}

} // namespace

auto SeatObservationSession::last_unlocked_expired(const Pending &pending,
                                                   const std::chrono::nanoseconds now) noexcept
    -> bool {
    return pending.has_unlocked_observation &&
           (now < pending.last_unlocked_at || now >= pending.last_unlocked_fresh_until);
}

auto SeatObservationSession::create(SeatObservationPolicy policy,
                                    SeatObservationNonceSource &nonces,
                                    SeatObservationVerifier &verifier,
                                    const SeatObservationClock &clock)
    -> Result<std::unique_ptr<SeatObservationSession>> {
    if (!valid_policy(policy)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<SeatObservationSession>(policy, nonces, verifier, clock,
                                                    ConstructionToken{});
}

auto SeatObservationSession::issue_locked(Pending &pending) -> Result<SeatFreshnessChallenge> {
    if (pending.terminal || pending.nonce_outstanding || pending.expected_sequence == 0U) {
        return std::unexpected{Error::denied};
    }
    const auto issued_at = clock_.now();
    if (issued_at > std::chrono::nanoseconds::max() - freshness_lifetime) {
        pending.terminal = true;
        return std::unexpected{Error::expired};
    }
    const auto nonce = nonces_.next();
    if (!nonce.has_value()) {
        return std::unexpected{nonce.error()};
    }
    if (!nonzero(nonce->value)) {
        return std::unexpected{Error::unavailable};
    }
    const bool reused_by_other_request =
        std::ranges::any_of(pending_, [&nonce, &pending](const auto &entry) {
            return &entry.second != &pending && entry.second.nonce_outstanding &&
                   entry.second.freshness_nonce.value == nonce->value;
        });
    if (reused_by_other_request) {
        return std::unexpected{Error::unavailable};
    }
    pending.freshness_nonce = *nonce;
    pending.expires_at = issued_at + freshness_lifetime;
    pending.nonce_outstanding = true;
    return SeatFreshnessChallenge{
        .context = pending.context,
        .freshness_nonce = *nonce,
        .sequence = pending.expected_sequence,
    };
}

auto SeatObservationSession::begin(const SeatObservationContext &context)
    -> Result<SeatFreshnessChallenge> {
    if (!valid_context(context)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    if (pending_.size() >= policy_.maximum_pending ||
        used_request_ids_.size() >= policy_.maximum_tracked_requests ||
        used_request_ids_.contains(context.request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const auto tombstone = used_request_ids_.insert(context.request_id.value);
    if (!tombstone.second) {
        return std::unexpected{Error::denied};
    }
    Pending initial{};
    initial.context = context;
    const auto inserted = pending_.emplace(context.request_id.value, std::move(initial));
    if (!inserted.second) {
        used_request_ids_.erase(tombstone.first);
        return std::unexpected{Error::denied};
    }
    const auto challenge = issue_locked(inserted.first->second);
    if (!challenge.has_value()) {
        pending_.erase(inserted.first);
        used_request_ids_.erase(tombstone.first);
        return std::unexpected{challenge.error()};
    }
    return *challenge;
}

auto SeatObservationSession::issue_next(const RequestId &request_id)
    -> Result<SeatFreshnessChallenge> {
    if (!nonzero(request_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(request_id.value);
    if (found == pending_.end()) {
        return std::unexpected{Error::denied};
    }
    if (found->second.terminal) {
        return std::unexpected{Error::cancelled};
    }
    const auto now = clock_.now();
    if (last_unlocked_expired(found->second, now)) {
        found->second.terminal = true;
        found->second.nonce_outstanding = false;
        return std::unexpected{Error::expired};
    }
    if (found->second.nonce_outstanding) {
        if (now >= found->second.expires_at) {
            found->second.terminal = true;
            found->second.nonce_outstanding = false;
            return std::unexpected{Error::expired};
        }
        return std::unexpected{Error::denied};
    }
    return issue_locked(found->second);
}

auto SeatObservationSession::accept(const SignedSeatObservation &submission) -> Result<void> {
    if (submission.signature.empty() || !valid_context(submission.observation.context) ||
        !nonzero(submission.observation.freshness_nonce.value) ||
        submission.observation.sequence == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    Pending pending{};
    {
        const std::scoped_lock lock{mutex_};
        const auto found = pending_.find(submission.observation.context.request_id.value);
        if (found == pending_.end() || found->second.terminal || !found->second.nonce_outstanding ||
            found->second.verification_in_flight) {
            return std::unexpected{Error::denied};
        }
        const auto now = clock_.now();
        if (last_unlocked_expired(found->second, now) || now >= found->second.expires_at) {
            found->second.terminal = true;
            found->second.nonce_outstanding = false;
            return std::unexpected{Error::expired};
        }
        if (!same_context(found->second.context, submission.observation.context) ||
            found->second.freshness_nonce.value != submission.observation.freshness_nonce.value ||
            found->second.expected_sequence != submission.observation.sequence) {
            return std::unexpected{Error::denied};
        }
        found->second.verification_in_flight = true;
        pending = found->second;
    }
    const auto verified = verifier_.verify_seat_observation(
        SeatObservationSignaturePurpose::seat_observation_v1, pending.context.seat_broker,
        submission.observation, submission.signature);
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(submission.observation.context.request_id.value);
    if (found != pending_.end()) {
        found->second.verification_in_flight = false;
    }
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    if (found == pending_.end() || found->second.terminal || !found->second.nonce_outstanding ||
        !same_context(found->second.context, submission.observation.context) ||
        found->second.freshness_nonce.value != submission.observation.freshness_nonce.value ||
        found->second.expected_sequence != submission.observation.sequence) {
        return std::unexpected{Error::denied};
    }
    const auto now = clock_.now();
    if (last_unlocked_expired(found->second, now) || now >= found->second.expires_at) {
        found->second.terminal = true;
        found->second.nonce_outstanding = false;
        return std::unexpected{Error::expired};
    }
    found->second.nonce_outstanding = false;
    if (submission.observation.state != SeatObservationState::unlocked) {
        found->second.terminal = true;
        return std::unexpected{Error::cancelled};
    }
    if (found->second.expected_sequence == std::numeric_limits<std::uint64_t>::max()) {
        found->second.terminal = true;
        return std::unexpected{Error::denied};
    }
    ++found->second.expected_sequence;
    found->second.last_unlocked_at = now;
    found->second.last_unlocked_fresh_until = found->second.expires_at;
    found->second.has_unlocked_observation = true;
    return {};
}

auto SeatObservationSession::is_fresh(const RequestId &request_id) const -> Result<void> {
    if (!nonzero(request_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(request_id.value);
    if (found == pending_.end()) {
        return std::unexpected{Error::denied};
    }
    if (found->second.terminal) {
        return std::unexpected{Error::cancelled};
    }
    if (!found->second.has_unlocked_observation) {
        return std::unexpected{Error::denied};
    }
    const auto now = clock_.now();
    if (last_unlocked_expired(found->second, now)) {
        return std::unexpected{Error::expired};
    }
    return {};
}

auto SeatObservationSession::retire(const RequestId &request_id) -> Result<void> {
    if (!nonzero(request_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    // The request ID deliberately remains in used_request_ids_ until session destruction.
    return pending_.erase(request_id.value) == 1U ? Result<void>{}
                                                  : Result<void>{std::unexpected{Error::denied}};
}

} // namespace omarchy::privilege
