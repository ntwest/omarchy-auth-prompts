#include "seat_observation.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <type_traits>

namespace privilege = omarchy::privilege;

namespace {

static_assert(
    !std::is_convertible_v<privilege::SignedPurpose, privilege::SeatObservationSignaturePurpose>);

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const char value) -> privilege::Bytes {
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

[[nodiscard]] auto context(const std::byte request) -> privilege::SeatObservationContext {
    return {
        .request_id = {.value = id(request)},
        .route_id = {.value = id(std::byte{2})},
        .target_preflight_nonce = nonce(std::byte{3}),
        .seat_broker = {.pinned_key = bytes('s')},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
    };
}

class FixtureNonces final : public privilege::SeatObservationNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        if (repeat) {
            return nonce(std::byte{1});
        }
        ++issued;
        return nonce(static_cast<std::byte>(issued));
    }

    unsigned int issued{};
    bool repeat{};
};

class FixtureClock final : public privilege::SeatObservationClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }

    std::chrono::nanoseconds value{std::chrono::seconds{1}};
};

class FixtureVerifier final : public privilege::SeatObservationVerifier {
  public:
    [[nodiscard]] auto verify_seat_observation(
        const privilege::SeatObservationSignaturePurpose purpose,
        const privilege::MachineIdentity &identity, const privilege::SeatObservation &observation,
        const privilege::ByteView signature) const -> privilege::Result<void> override {
        ++calls_;
        if (advance_clock_ != nullptr) {
            advance_clock_->value += advance_by_;
            advance_clock_ = nullptr;
        }
        return purpose == privilege::SeatObservationSignaturePurpose::seat_observation_v1 &&
                       identity.pinned_key == expected_identity_.pinned_key &&
                       observation.context.request_id.value == expected_request_.value &&
                       std::ranges::equal(signature, expected_signature_)
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto call_count() const noexcept -> unsigned int { return calls_; }
    auto expect_request(const privilege::RequestId &request) noexcept -> void {
        expected_request_ = request;
    }
    auto advance_clock_on_verify(FixtureClock &clock,
                                 const std::chrono::nanoseconds amount) noexcept -> void {
        advance_clock_ = &clock;
        advance_by_ = amount;
    }

  private:
    privilege::MachineIdentity expected_identity_{.pinned_key = bytes('s')};
    privilege::RequestId expected_request_{.value = id(std::byte{1})};
    privilege::Bytes expected_signature_{bytes('v')};
    mutable unsigned int calls_{};
    mutable FixtureClock *advance_clock_{};
    std::chrono::nanoseconds advance_by_{};
};

[[nodiscard]] auto make_session(FixtureNonces &nonces, privilege::SeatObservationVerifier &verifier,
                                const FixtureClock &clock, const std::size_t maximum_pending = 4U,
                                const std::size_t maximum_tracked_requests = 64U)
    -> privilege::Result<std::unique_ptr<privilege::SeatObservationSession>> {
    return privilege::SeatObservationSession::create(
        {
            .maximum_pending = maximum_pending,
            .maximum_tracked_requests = maximum_tracked_requests,
        },
        nonces, verifier, clock);
}

[[nodiscard]] auto
observation(const privilege::SeatFreshnessChallenge &challenge,
            const privilege::SeatObservationState state = privilege::SeatObservationState::unlocked)
    -> privilege::SignedSeatObservation {
    return {
        .observation =
            {
                .context = challenge.context,
                .freshness_nonce = challenge.freshness_nonce,
                .sequence = challenge.sequence,
                .state = state,
            },
        .signature = bytes('v'),
    };
}

class ReentrantVerifier final : public privilege::SeatObservationVerifier {
  public:
    [[nodiscard]] auto verify_seat_observation(privilege::SeatObservationSignaturePurpose,
                                               const privilege::MachineIdentity &,
                                               const privilege::SeatObservation &,
                                               privilege::ByteView) const
        -> privilege::Result<void> override {
        ++calls;
        if (calls == 1U && session != nullptr) {
            nested_result = session->accept(submission);
        }
        return {};
    }

    privilege::SeatObservationSession *session{};
    privilege::SignedSeatObservation submission{};
    mutable privilege::Result<void> nested_result;
    mutable unsigned int calls{};
};

[[nodiscard]] auto concurrent_verification_reserves_the_nonce() -> bool {
    FixtureNonces nonces;
    ReentrantVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto challenge = (*session)->begin(context(std::byte{1}));
    if (!challenge.has_value()) {
        return false;
    }
    verifier.session = session->get();
    verifier.submission = observation(*challenge);
    const auto accepted = (*session)->accept(verifier.submission);
    return check(accepted.has_value() && !verifier.nested_result.has_value() &&
                     verifier.nested_result.error() == privilege::Error::denied &&
                     verifier.calls == 1U,
                 "a pending verification prevents a second submission reaching "
                 "the verifier");
}

[[nodiscard]] auto unbound_seat_boot_cannot_start_a_request() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    auto unbound = context(std::byte{1});
    unbound.seat_boot_identity.value.assign(32U, std::byte{});
    const auto denied = (*session)->begin(unbound);
    return check(!denied.has_value() && denied.error() == privilege::Error::invalid_input &&
                     nonces.issued == 0U,
                 "target refuses an unbound seat boot before issuing a freshness nonce");
}

[[nodiscard]] auto basic_acceptance_and_replay() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value()) {
        return false;
    }
    const auto accepted = (*session)->accept(observation(*initial));
    const auto fresh = (*session)->is_fresh(initial->context.request_id);
    const auto replay = (*session)->accept(observation(*initial));
    const auto next = (*session)->issue_next(initial->context.request_id);
    return check(accepted.has_value(), "unlocked observation is accepted") &&
           check(fresh.has_value(), "accepted observation is fresh") &&
           check(!replay.has_value() && replay.error() == privilege::Error::denied,
                 "replay is refused") &&
           check(next.has_value() && next->sequence == 2U &&
                     next->freshness_nonce.value != initial->freshness_nonce.value,
                 "next nonce follows accepted observation") &&
           check(verifier.call_count() == 1U, "replay does not reach verifier");
}

[[nodiscard]] auto rejects_wrong_binding() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value()) {
        return false;
    }
    auto wrong_route = observation(*initial);
    wrong_route.observation.context.route_id.value = id(std::byte{9});
    auto wrong_preflight = observation(*initial);
    wrong_preflight.observation.context.target_preflight_nonce = nonce(std::byte{9});
    auto wrong_seat = observation(*initial);
    wrong_seat.observation.context.seat_broker.pinned_key = bytes('x');
    auto wrong_boot = observation(*initial);
    wrong_boot.observation.context.seat_boot_identity.value.front() = std::byte{9};
    auto wrong_sequence = observation(*initial);
    ++wrong_sequence.observation.sequence;
    auto wrong_request = observation(*initial);
    wrong_request.observation.context.request_id.value = id(std::byte{9});
    const auto route = (*session)->accept(wrong_route);
    const auto preflight = (*session)->accept(wrong_preflight);
    const auto seat = (*session)->accept(wrong_seat);
    const auto boot = (*session)->accept(wrong_boot);
    const auto sequence = (*session)->accept(wrong_sequence);
    const auto request = (*session)->accept(wrong_request);
    auto wrong_signature = observation(*initial);
    wrong_signature.signature = bytes('x');
    const auto signature = (*session)->accept(wrong_signature);
    const auto accepted = (*session)->accept(observation(*initial));
    return check(!route.has_value() && !preflight.has_value() && !seat.has_value() &&
                     !boot.has_value() && !sequence.has_value() && !request.has_value() &&
                     !signature.has_value(),
                 "mismatched binding is refused") &&
           check(accepted.has_value(), "bad binding does not consume nonce") &&
           check(verifier.call_count() == 2U, "only signed matching observations reach verifier");
}

[[nodiscard]] auto expires_and_cancels_on_locked_state() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto first = (*session)->begin(context(std::byte{1}));
    if (!first.has_value()) {
        return false;
    }
    clock.value += privilege::seat_observation_freshness_lifetime;
    const auto expired = (*session)->accept(observation(*first));
    const auto second = (*session)->begin(context(std::byte{2}));
    if (!second.has_value()) {
        return false;
    }
    verifier.expect_request(second->context.request_id);
    const auto locked =
        (*session)->accept(observation(*second, privilege::SeatObservationState::locked));
    const auto after_lock = (*session)->issue_next(second->context.request_id);
    const auto fresh = (*session)->is_fresh(second->context.request_id);
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "expired nonce is refused") &&
           check(!locked.has_value() && locked.error() == privilege::Error::cancelled,
                 "locked seat cancels request") &&
           check(!after_lock.has_value() && after_lock.error() == privilege::Error::cancelled,
                 "locked request has no next nonce") &&
           check(!fresh.has_value() && fresh.error() == privilege::Error::cancelled,
                 "locked request cannot become fresh");
}

[[nodiscard]] auto handles_uncertain_and_independent_requests() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock, 2U);
    if (!session.has_value()) {
        return false;
    }
    const auto first = (*session)->begin(context(std::byte{1}));
    const auto second = (*session)->begin(context(std::byte{2}));
    if (!first.has_value() || !second.has_value()) {
        return false;
    }
    verifier.expect_request(second->context.request_id);
    const auto accepted_second = (*session)->accept(observation(*second));
    verifier.expect_request(first->context.request_id);
    const auto uncertain =
        (*session)->accept(observation(*first, privilege::SeatObservationState::uncertain));
    const auto second_fresh = (*session)->is_fresh(second->context.request_id);
    const auto first_fresh = (*session)->is_fresh(first->context.request_id);
    return check(accepted_second.has_value(), "independent request is accepted") &&
           check(!uncertain.has_value() && uncertain.error() == privilege::Error::cancelled,
                 "uncertain seat cancels request") &&
           check(second_fresh.has_value(), "other request remains fresh") &&
           check(!first_fresh.has_value() && first_fresh.error() == privilege::Error::cancelled,
                 "uncertain request is terminal");
}

[[nodiscard]] auto freshness_expires_at_the_lifetime() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value() || !(*session)->accept(observation(*initial)).has_value()) {
        return false;
    }
    clock.value += privilege::seat_observation_freshness_lifetime - std::chrono::milliseconds{1};
    const auto fresh = (*session)->is_fresh(initial->context.request_id);
    clock.value += std::chrono::milliseconds{1};
    const auto expired = (*session)->is_fresh(initial->context.request_id);
    return check(fresh.has_value(), "observation stays fresh before its lifetime") &&
           check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "observation expires at its lifetime");
}

[[nodiscard]] auto delayed_reply_does_not_extend_freshness() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value()) {
        return false;
    }
    const auto before_reply = (*session)->is_fresh(initial->context.request_id);
    clock.value += privilege::seat_observation_freshness_lifetime - std::chrono::milliseconds{1};
    const auto accepted = (*session)->accept(observation(*initial));
    const auto briefly_fresh = (*session)->is_fresh(initial->context.request_id);
    clock.value += std::chrono::milliseconds{1};
    const auto expired = (*session)->is_fresh(initial->context.request_id);
    return check(!before_reply.has_value(), "no unlock observation is not fresh") &&
           check(accepted.has_value() && briefly_fresh.has_value(),
                 "delayed reply is fresh before original nonce deadline") &&
           check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "delayed reply expires at original nonce deadline");
}

[[nodiscard]] auto verifier_delay_cannot_refresh_observation() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value()) {
        return false;
    }
    verifier.advance_clock_on_verify(clock, privilege::seat_observation_freshness_lifetime);
    const auto delayed = (*session)->accept(observation(*initial));
    const auto fresh = (*session)->is_fresh(initial->context.request_id);
    return check(!delayed.has_value() && delayed.error() == privilege::Error::expired,
                 "verifier delay expires observation") &&
           check(!fresh.has_value(), "expired verifier result cannot become fresh");
}

[[nodiscard]] auto late_heartbeat_cannot_revive_request() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value() || !(*session)->accept(observation(*initial)).has_value()) {
        return false;
    }
    const auto heartbeat = (*session)->issue_next(initial->context.request_id);
    if (!heartbeat.has_value()) {
        return false;
    }
    clock.value += privilege::seat_observation_freshness_lifetime;
    const auto expired = (*session)->issue_next(initial->context.request_id);
    const auto late = (*session)->accept(observation(*heartbeat));
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "late heartbeat terminally expires request") &&
           check(!late.has_value() && late.error() == privilege::Error::denied,
                 "late heartbeat cannot revive request");
}

[[nodiscard]] auto retired_request_id_stays_tombstoned() -> bool {
    FixtureNonces nonces;
    nonces.repeat = true;
    FixtureVerifier verifier;
    const FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock, 1U, 1U);
    if (!session.has_value()) {
        return false;
    }
    const auto first = (*session)->begin(context(std::byte{1}));
    if (!first.has_value() || !(*session)->retire(first->context.request_id).has_value()) {
        return false;
    }
    const auto rebegin = (*session)->begin(context(std::byte{1}));
    const auto stale = (*session)->accept(observation(*first));
    const auto new_request = (*session)->begin(context(std::byte{2}));
    return check(!rebegin.has_value() && rebegin.error() == privilege::Error::denied,
                 "retired request ID remains tombstoned") &&
           check(!stale.has_value() && stale.error() == privilege::Error::denied,
                 "replayed nonce has no revived request") &&
           check(!new_request.has_value() && new_request.error() == privilege::Error::denied,
                 "tombstone capacity fails closed without eviction");
}

[[nodiscard]] auto clock_overflow_fails_closed() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    clock.value = std::chrono::nanoseconds::max() - std::chrono::seconds{1};
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto refused = (*session)->begin(context(std::byte{1}));
    return check(!refused.has_value() && refused.error() == privilege::Error::expired,
                 "clock overflow refuses challenge");
}

[[nodiscard]] auto wide_clock_jump_fails_closed() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    clock.value = std::chrono::nanoseconds::min();
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value() || !(*session)->accept(observation(*initial)).has_value()) {
        return false;
    }
    clock.value = std::chrono::nanoseconds::max();
    const auto expired = (*session)->is_fresh(initial->context.request_id);
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "wide clock jump expires observation");
}

// The seat sends the first observation after one round trip. Each later observation waits out
// that round trip plus the default half-second interval. The previous challenge's original
// deadline still applies, so the third observation is the steady-state check.
[[nodiscard]] auto keep_three_observations(const std::chrono::milliseconds route) -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto interval = std::chrono::milliseconds{500};
    const auto first = (*session)->begin(context(std::byte{1}));
    if (!first.has_value()) {
        return false;
    }
    clock.value += route;
    if (!(*session)->accept(observation(*first)).has_value()) {
        return false;
    }
    const auto second = (*session)->issue_next(first->context.request_id);
    if (!second.has_value()) {
        return false;
    }
    clock.value += route + interval;
    if (!(*session)->accept(observation(*second)).has_value()) {
        return false;
    }
    const auto third = (*session)->issue_next(first->context.request_id);
    if (!third.has_value()) {
        return false;
    }
    clock.value += route + interval;
    const auto accepted = (*session)->accept(observation(*third));
    const auto fresh = (*session)->is_fresh(first->context.request_id);
    return accepted.has_value() && fresh.has_value();
}

[[nodiscard]] auto measured_route_keeps_three_observations() -> bool {
    return check(keep_three_observations(std::chrono::milliseconds{2'300}),
                 "a 2300 ms route keeps three observations");
}

[[nodiscard]] auto admitted_route_keeps_three_observations() -> bool {
    return check(keep_three_observations(std::chrono::milliseconds{4'999}),
                 "a 4999 ms route keeps three observations");
}

[[nodiscard]] auto reply_at_the_freshness_lifetime_is_expired() -> bool {
    FixtureNonces nonces;
    FixtureVerifier verifier;
    FixtureClock clock;
    const auto session = make_session(nonces, verifier, clock);
    if (!session.has_value()) {
        return false;
    }
    const auto initial = (*session)->begin(context(std::byte{1}));
    if (!initial.has_value()) {
        return false;
    }
    clock.value += privilege::seat_observation_freshness_lifetime;
    const auto expired = (*session)->accept(observation(*initial));
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "a reply at the freshness lifetime is expired");
}

} // namespace

auto main() -> int {
    return basic_acceptance_and_replay() && concurrent_verification_reserves_the_nonce() &&
                   unbound_seat_boot_cannot_start_a_request() && rejects_wrong_binding() &&
                   expires_and_cancels_on_locked_state() &&
                   handles_uncertain_and_independent_requests() &&
                   freshness_expires_at_the_lifetime() &&
                   measured_route_keeps_three_observations() &&
                   admitted_route_keeps_three_observations() &&
                   reply_at_the_freshness_lifetime_is_expired() &&
                   delayed_reply_does_not_extend_freshness() &&
                   verifier_delay_cannot_refresh_observation() &&
                   late_heartbeat_cannot_revive_request() &&
                   retired_request_id_stays_tombstoned() && clock_overflow_fails_closed() &&
                   wide_clock_jump_fails_closed()
               ? 0
               : 1;
}
