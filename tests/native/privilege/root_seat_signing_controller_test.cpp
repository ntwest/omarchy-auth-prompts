#include "root_seat_signing_controller.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"

#include "seat_signing_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool value, const std::string_view name) -> bool {
    if (!value) {
        std::cerr << "failed: " << name << '\n';
    }
    return value;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const unsigned char first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto boot_request(const std::byte request_marker)
    -> privilege::SeatSigningBootProofWireRequest {
    return {
        .target_challenge_record = privilege::Bytes{request_marker},
        .target_challenge_signature = bytes("target-signature"),
    };
}

[[nodiscard]] auto freshness(const std::byte request_marker, const std::uint64_t sequence)
    -> privilege::SeatSigningObservationWireRequest {
    return {
        .challenge =
            {
                .context =
                    {
                        .request_id =
                            {
                                .value =
                                    filled<16U>(std::to_integer<unsigned char>(request_marker)),
                            },
                        .route_id = {.value = filled<16U>(31U)},
                        .target_preflight_nonce = {.value = filled<32U>(51U)},
                        .seat_broker = {.pinned_key = bytes("seat-broker")},
                        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{71})},
                    },
                .freshness_nonce = {.value = filled<32U>(91U)},
                .sequence = sequence,
            },
    };
}

[[nodiscard]] auto proof_for(const std::byte request_marker) -> privilege::SignedSeatBootProof {
    return {
        .proof =
            {
                .request_id =
                    {
                        .value = filled<16U>(std::to_integer<unsigned char>(request_marker)),
                    },
                .route_id = {.value = filled<16U>(31U)},
                .target_preflight_nonce = {.value = filled<32U>(51U)},
                .target_broker = {.pinned_key = bytes("target-broker")},
                .target_route = {.pinned_key = bytes("target-route")},
                .seat_broker = {.pinned_key = bytes("seat-broker")},
                .seat_route = {.pinned_key = bytes("seat-route")},
                .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{61})},
                .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{71})},
            },
        .signature = bytes("boot-proof-signature"),
    };
}

[[nodiscard]] auto observation_for(const privilege::SeatFreshnessChallenge &challenge)
    -> privilege::SignedSeatObservation {
    return {
        .observation =
            {
                .context = challenge.context,
                .freshness_nonce = challenge.freshness_nonce,
                .sequence = challenge.sequence,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = bytes("observation-signature"),
    };
}

class FixtureClock final : public privilege::SeatSigningClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value_; }

    auto advance(const std::chrono::nanoseconds duration) noexcept -> void { value_ += duration; }

  private:
    std::chrono::nanoseconds value_{};
};

class FixtureExchange final : public privilege::SeatSigningExchange {
  public:
    explicit FixtureExchange(const std::byte marker) : proof_{proof_for(marker)} {}

    [[nodiscard]] auto issue_boot_proof()
        -> privilege::Result<privilege::SignedSeatBootProof> override {
        ++boot_calls_;
        return allow_boot_ ? privilege::Result<privilege::SignedSeatBootProof>{proof_}
                           : privilege::Result<privilege::SignedSeatBootProof>{
                                 std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto observe(const privilege::SeatFreshnessChallenge &challenge)
        -> privilege::Result<privilege::SignedSeatObservation> override {
        ++observation_calls_;
        last_challenge_ = challenge;
        return allow_observation_
                   ? privilege::Result<privilege::SignedSeatObservation>{observation_for(challenge)}
                   : privilege::Result<privilege::SignedSeatObservation>{
                         std::unexpected{privilege::Error::denied}};
    }

    [[nodiscard]] auto boot_calls() const noexcept -> unsigned int { return boot_calls_; }
    [[nodiscard]] auto observation_calls() const noexcept -> unsigned int {
        return observation_calls_;
    }

  private:
    privilege::SignedSeatBootProof proof_;
    unsigned int boot_calls_{};
    unsigned int observation_calls_{};
    bool allow_boot_{true};
    bool allow_observation_{true};
    privilege::SeatFreshnessChallenge last_challenge_{};
};

class FixtureFactory final : public privilege::SeatSigningExchangeFactory {
  public:
    [[nodiscard]] auto request_id(const privilege::SeatSigningBootProofWireRequest &request) const
        -> privilege::Result<privilege::RequestId> override {
        if (request.target_challenge_record.size() != 1U) {
            return std::unexpected{privilege::Error::denied};
        }
        return privilege::RequestId{
            .value = filled<16U>(
                std::to_integer<unsigned char>(request.target_challenge_record.front())),
        };
    }

    [[nodiscard]] auto open(const privilege::SeatSigningBootProofWireRequest &request)
        -> privilege::Result<std::unique_ptr<privilege::SeatSigningExchange>> override {
        ++open_calls_;
        last_request_ = request;
        if (!allow_open_ || request.target_challenge_record.size() != 1U) {
            return std::unexpected{privilege::Error::denied};
        }
        const std::byte marker =
            wrong_proof_marker_.value_or(request.target_challenge_record.front());
        auto exchange = std::make_unique<FixtureExchange>(marker);
        last_exchange_ = exchange.get();
        return exchange;
    }

    auto set_wrong_proof_marker(const std::byte marker) noexcept -> void {
        wrong_proof_marker_ = marker;
    }
    [[nodiscard]] auto open_calls() const noexcept -> unsigned int { return open_calls_; }
    [[nodiscard]] auto last_request() const noexcept
        -> const privilege::SeatSigningBootProofWireRequest & {
        return last_request_;
    }
    [[nodiscard]] auto last_exchange() const noexcept -> const FixtureExchange * {
        return last_exchange_;
    }

  private:
    unsigned int open_calls_{};
    bool allow_open_{true};
    std::optional<std::byte> wrong_proof_marker_;
    privilege::SeatSigningBootProofWireRequest last_request_{};
    FixtureExchange *last_exchange_{};
};

struct Fixture final {
    FixtureClock *clock{};
    FixtureFactory *factory{};
    std::unique_ptr<privilege::RootSeatSigningController> controller;
};

[[nodiscard]] auto fixture(const std::size_t maximum_active = 2U,
                           const std::chrono::nanoseconds lifetime = std::chrono::seconds{2})
    -> privilege::Result<Fixture> {
    auto clock = std::make_unique<FixtureClock>();
    auto factory = std::make_unique<FixtureFactory>();
    FixtureClock *const clock_view = clock.get();
    FixtureFactory *const factory_view = factory.get();
    auto controller = privilege::RootSeatSigningController::create_for_testing(
        {.maximum_active = maximum_active, .retention_lifetime = lifetime},
        {.clock = std::move(clock), .factory = std::move(factory)});
    if (!controller.has_value()) {
        return std::unexpected{controller.error()};
    }
    return Fixture{
        .clock = clock_view,
        .factory = factory_view,
        .controller = std::move(*controller),
    };
}

[[nodiscard]] auto boot_then_observation_retains_exact_exchange() -> bool {
    const auto state = fixture();
    if (!check(state.has_value(), "controller fixture constructs")) {
        return false;
    }
    const auto before_boot =
        state->controller->handle(privilege::SeatSigningWireRequest{freshness(std::byte{1}, 1U)});
    const auto boot =
        state->controller->handle(privilege::SeatSigningWireRequest{boot_request(std::byte{1})});
    const auto observation =
        state->controller->handle(privilege::SeatSigningWireRequest{freshness(std::byte{1}, 1U)});
    const auto *const boot_value = std::get_if<privilege::SeatSigningBootProofWireSuccess>(&boot);
    const auto *const observation_value =
        std::get_if<privilege::SeatSigningObservationWireSuccess>(&observation);
    return check(std::holds_alternative<privilege::SeatSigningWireRefusal>(before_boot),
                 "observation before a successful boot proof refuses") &&
           check(boot_value != nullptr, "boot proof is returned") &&
           check(observation_value != nullptr, "retained exchange signs freshness observation") &&
           check(state->factory->open_calls() == 1U &&
                     state->factory->last_request().target_challenge_record ==
                         privilege::Bytes{std::byte{1}},
                 "factory receives exact target challenge bytes once") &&
           check(state->factory->last_exchange() != nullptr &&
                     state->factory->last_exchange()->boot_calls() == 1U &&
                     state->factory->last_exchange()->observation_calls() == 1U,
                 "observation is routed only to retained signed exchange");
}

[[nodiscard]] auto rejects_replay_unknown_expired_and_saturated_requests() -> bool {
    const auto state = fixture(1U, std::chrono::milliseconds{10});
    if (!state.has_value()) {
        return false;
    }
    const privilege::SeatSigningWireRequest first{boot_request(std::byte{1})};
    const auto accepted = state->controller->handle(first);
    const auto replay = state->controller->handle(first);
    const auto saturated =
        state->controller->handle(privilege::SeatSigningWireRequest{boot_request(std::byte{2})});
    const auto unknown =
        state->controller->handle(privilege::SeatSigningWireRequest{freshness(std::byte{2}, 1U)});
    state->clock->advance(std::chrono::milliseconds{10});
    state->controller->tick();
    const auto expired =
        state->controller->handle(privilege::SeatSigningWireRequest{freshness(std::byte{1}, 1U)});
    return check(std::holds_alternative<privilege::SeatSigningBootProofWireSuccess>(accepted),
                 "first boot request is accepted") &&
           check(std::holds_alternative<privilege::SeatSigningWireRefusal>(replay) &&
                     std::holds_alternative<privilege::SeatSigningWireRefusal>(saturated) &&
                     std::holds_alternative<privilege::SeatSigningWireRefusal>(unknown) &&
                     std::holds_alternative<privilege::SeatSigningWireRefusal>(expired),
                 "replay unknown expired and saturated requests refuse") &&
           check(state->factory->open_calls() == 1U,
                 "refused boot requests never reach signing factory");
}

[[nodiscard]] auto rejects_a_boot_proof_for_another_request_before_retention() -> bool {
    const auto state = fixture();
    if (!state.has_value()) {
        return false;
    }
    state->factory->set_wrong_proof_marker(std::byte{2});
    const auto boot =
        state->controller->handle(privilege::SeatSigningWireRequest{boot_request(std::byte{1})});
    const auto observation =
        state->controller->handle(privilege::SeatSigningWireRequest{freshness(std::byte{1}, 1U)});
    return check(std::holds_alternative<privilege::SeatSigningWireRefusal>(boot),
                 "mismatched boot proof refuses") &&
           check(std::holds_alternative<privilege::SeatSigningWireRefusal>(observation),
                 "mismatched boot proof does not retain an observation signer");
}

[[nodiscard]] auto accepts_the_configurable_six_hundred_second_limit_only() -> bool {
    const auto accepted = fixture(1U, std::chrono::seconds{600});
    const auto refused = fixture(1U, std::chrono::seconds{601});
    return check(accepted.has_value(), "six hundred second retention is accepted") &&
           check(!refused.has_value(), "retention longer than six hundred seconds is refused");
}

} // namespace

auto main() -> int {
    return boot_then_observation_retains_exact_exchange() &&
                   rejects_replay_unknown_expired_and_saturated_requests() &&
                   rejects_a_boot_proof_for_another_request_before_retention() &&
                   accepts_the_configurable_six_hundred_second_limit_only()
               ? 0
               : 1;
}
