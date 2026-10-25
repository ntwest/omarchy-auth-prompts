#include "root_seat_signing_controller.hpp"

#include "broker.hpp"
#include "policy_image.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_lock_source.hpp"
#include "seat_observation.hpp"
#include "seat_observation_issuer.hpp"
#include "seat_observation_signer.hpp"
#include "seat_runtime_sources.hpp"
#include "seat_service_configuration.hpp"
#include "seat_signing_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_active_exchanges{64U};
constexpr std::size_t maximum_observations_per_exchange{1'024U};

[[nodiscard]] auto nonzero(const std::array<std::byte, 16> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_policy(const SeatSigningControllerPolicy &policy) noexcept -> bool {
    return policy.maximum_active > 0U && policy.maximum_active <= maximum_active_exchanges &&
           policy.retention_lifetime > std::chrono::nanoseconds{} &&
           policy.retention_lifetime <= Limits::maximum_approval_duration;
}

class SystemSigningClock final : public SeatSigningClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override {
        return clock_.now();
    }

  private:
    SystemSeatObservationClock clock_;
};

class RootSeatSigningExchange final : public SeatSigningExchange {
  public:
    RootSeatSigningExchange(std::unique_ptr<RootSeatBootProofIssuer> boot_issuer,
                            std::unique_ptr<SeatObservationSigningService> observations,
                            SeatSigningBootProofWireRequest request,
                            MachineIdentity target_broker) noexcept
        : boot_issuer_{std::move(boot_issuer)}, observations_{std::move(observations)},
          request_{std::move(request)}, target_broker_{std::move(target_broker)} {}

    [[nodiscard]] auto issue_boot_proof() -> Result<SignedSeatBootProof> override {
        return boot_issuer_ == nullptr ? Result<SignedSeatBootProof>{std::unexpected{Error::denied}}
                                       : boot_issuer_->issue(request_.target_challenge_record,
                                                             request_.target_challenge_signature);
    }

    [[nodiscard]] auto observe(const SeatFreshnessChallenge &challenge)
        -> Result<SignedSeatObservation> override {
        if (observations_ == nullptr) {
            return std::unexpected{Error::denied};
        }
        return observations_->sign({
            .challenge = challenge,
            .target_broker = target_broker_,
            .target_challenge_record = request_.target_challenge_record,
            .target_challenge_signature = request_.target_challenge_signature,
        });
    }

  private:
    std::unique_ptr<RootSeatBootProofIssuer> boot_issuer_;
    std::unique_ptr<SeatObservationSigningService> observations_;
    SeatSigningBootProofWireRequest request_;
    MachineIdentity target_broker_;
};

class RootSeatSigningExchangeFactory final : public SeatSigningExchangeFactory {
  public:
    RootSeatSigningExchangeFactory(std::vector<RouteEnrollment> routes,
                                   SeatLockSourceConfiguration lock_source,
                                   SeatObservationIssuerConfiguration issuer,
                                   BootIdentity boot_at_start) noexcept
        : routes_{std::move(routes)}, lock_source_{std::move(lock_source)},
          issuer_{std::move(issuer)}, boot_at_start_{std::move(boot_at_start)} {}

    [[nodiscard]] auto request_id(const SeatSigningBootProofWireRequest &request) const
        -> Result<RequestId> override {
        const auto challenge = canonical_challenge(request.target_challenge_record);
        return challenge.has_value() ? Result<RequestId>{challenge->request_id}
                                     : Result<RequestId>{std::unexpected{challenge.error()}};
    }

    [[nodiscard]] auto open(const SeatSigningBootProofWireRequest &request)
        -> Result<std::unique_ptr<SeatSigningExchange>> override {
        const auto challenge = canonical_challenge(request.target_challenge_record);
        if (!challenge.has_value() || request.target_challenge_signature.empty()) {
            return std::unexpected{challenge.has_value() ? Error::denied : challenge.error()};
        }
        const auto route = std::ranges::find_if(routes_, [&challenge](const RouteEnrollment &item) {
            return item.route.id.value == challenge->route_id.value;
        });
        if (route == routes_.end()) {
            return std::unexpected{Error::denied};
        }
        const auto verification = build_seat_observation_route_configuration(
            *route, *challenge, issuer_.issuer, boot_at_start_);
        if (!verification.has_value()) {
            return std::unexpected{verification.error()};
        }
        auto boot_issuer =
            RootSeatBootProofIssuer::create_root_owned(*verification, issuer_.private_key);
        auto challenge_verifier =
            RootSeatObservationChallengeVerifier::create_root_owned(*verification);
        auto lock = SystemSeatLockSource::create_root_owned(lock_source_);
        auto observation_issuer = RootSeatObservationIssuer::create_root_owned(issuer_);
        if (!boot_issuer.has_value() || !challenge_verifier.has_value() || !lock.has_value() ||
            !observation_issuer.has_value()) {
            return std::unexpected{Error::denied};
        }
        auto observations = SeatObservationSigningService::create(
            {
                .route_id = verification->route_id,
                .target_broker = verification->target_broker,
                .seat_broker = verification->seat_broker,
                .seat_boot_identity = verification->seat_boot_identity,
                .maximum_tracked_challenges = maximum_observations_per_exchange,
            },
            std::move(*challenge_verifier), std::move(*lock), std::move(*observation_issuer));
        if (!observations.has_value()) {
            return std::unexpected{observations.error()};
        }
        return std::make_unique<RootSeatSigningExchange>(std::move(*boot_issuer),
                                                         std::move(*observations), request,
                                                         verification->target_broker);
    }

  private:
    [[nodiscard]] static auto canonical_challenge(const ByteView record) -> Result<ChallengeV2> {
        const auto challenge = decode_challenge_v2(record);
        if (!challenge.has_value()) {
            return std::unexpected{challenge.error()};
        }
        const auto canonical = encode_challenge_v2(*challenge);
        if (!canonical.has_value() || !std::ranges::equal(*canonical, record)) {
            return std::unexpected{Error::denied};
        }
        return *challenge;
    }

    std::vector<RouteEnrollment> routes_;
    SeatLockSourceConfiguration lock_source_;
    SeatObservationIssuerConfiguration issuer_;
    BootIdentity boot_at_start_;
};

} // namespace

struct RootSeatSigningController::Entry final {
    std::unique_ptr<SeatSigningExchange> exchange;
    std::chrono::nanoseconds expires_at{};
};

RootSeatSigningController::RootSeatSigningController(SeatSigningControllerPolicy policy,
                                                     SeatSigningControllerDependencies dependencies,
                                                     ConstructionToken) noexcept
    : policy_{policy}, dependencies_{std::move(dependencies)} {}

RootSeatSigningController::~RootSeatSigningController() = default;

auto RootSeatSigningController::create(SeatSigningControllerPolicy policy,
                                       SeatSigningControllerDependencies dependencies)
    -> Result<std::unique_ptr<RootSeatSigningController>> {
    if (!valid_policy(policy) || !dependencies.clock || !dependencies.factory) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootSeatSigningController>(policy, std::move(dependencies),
                                                       ConstructionToken{});
}

auto RootSeatSigningController::create_for_testing(SeatSigningControllerPolicy policy,
                                                   SeatSigningControllerDependencies dependencies)
    -> Result<std::unique_ptr<RootSeatSigningController>> {
    return create(policy, std::move(dependencies));
}

auto RootSeatSigningController::create_root_owned(
    RootSeatSigningControllerConfiguration configuration)
    -> Result<std::unique_ptr<RootSeatSigningController>> {
    if (::geteuid() != 0 || configuration.routes.empty() ||
        configuration.issuer.private_key.empty() ||
        configuration.issuer.issuer.pinned_key.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto boot = current_boot_identity();
    if (!boot.has_value()) {
        return std::unexpected{boot.error()};
    }
    SeatSigningControllerDependencies dependencies{
        .clock = std::make_unique<SystemSigningClock>(),
        .factory = std::make_unique<RootSeatSigningExchangeFactory>(
            std::move(configuration.routes), std::move(configuration.lock_source),
            std::move(configuration.issuer), *boot),
    };
    return create(configuration.policy, std::move(dependencies));
}

auto RootSeatSigningController::prune_locked(const std::chrono::nanoseconds now) -> void {
    for (auto entry = entries_.begin(); entry != entries_.end();) {
        entry = now >= entry->second.expires_at ? entries_.erase(entry) : std::next(entry);
    }
}

auto RootSeatSigningController::boot(const SeatSigningBootProofWireRequest &request)
    -> Result<SeatSigningBootProofWireSuccess> {
    const auto request_id = dependencies_.factory->request_id(request);
    if (!request_id.has_value() || !nonzero(request_id->value)) {
        return std::unexpected{request_id.has_value() ? Error::denied : request_id.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto now = dependencies_.clock->now();
    prune_locked(now);
    if (entries_.contains(request_id->value) || entries_.size() >= policy_.maximum_active ||
        now > std::chrono::nanoseconds::max() - policy_.retention_lifetime) {
        return std::unexpected{Error::denied};
    }
    auto exchange = dependencies_.factory->open(request);
    if (!exchange.has_value() || !*exchange) {
        return std::unexpected{exchange.has_value() ? Error::denied : exchange.error()};
    }
    const auto proof = (*exchange)->issue_boot_proof();
    if (!proof.has_value() || proof->signature.empty() ||
        proof->proof.request_id.value != request_id->value) {
        return std::unexpected{proof.has_value() ? Error::denied : proof.error()};
    }
    const auto [ignored, inserted] =
        entries_.emplace(request_id->value, Entry{
                                                .exchange = std::move(*exchange),
                                                .expires_at = now + policy_.retention_lifetime,
                                            });
    static_cast<void>(ignored);
    if (!inserted) {
        return std::unexpected{Error::denied};
    }
    return SeatSigningBootProofWireSuccess{.proof = *proof};
}

auto RootSeatSigningController::observation(const SeatSigningObservationWireRequest &request)
    -> Result<SeatSigningObservationWireSuccess> {
    if (!nonzero(request.challenge.context.request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const std::scoped_lock lock{mutex_};
    prune_locked(dependencies_.clock->now());
    const auto entry = entries_.find(request.challenge.context.request_id.value);
    if (entry == entries_.end() || !entry->second.exchange) {
        return std::unexpected{Error::denied};
    }
    const auto signed_observation = entry->second.exchange->observe(request.challenge);
    return signed_observation.has_value()
               ? Result<SeatSigningObservationWireSuccess>{SeatSigningObservationWireSuccess{
                     .observation = *signed_observation,
                 }}
               : Result<SeatSigningObservationWireSuccess>{
                     std::unexpected{signed_observation.error()}};
}

auto RootSeatSigningController::handle(const SeatSigningWireRequest &request)
    -> SeatSigningWireResponse {
    if (const auto *const boot_request = std::get_if<SeatSigningBootProofWireRequest>(&request);
        boot_request != nullptr) {
        const auto result = boot(*boot_request);
        return result.has_value() ? SeatSigningWireResponse{*result}
                                  : SeatSigningWireResponse{SeatSigningWireRefusal{
                                        .operation = SeatSigningOperation::boot_proof,
                                        .error = result.error(),
                                    }};
    }
    const auto &observation_request = std::get<SeatSigningObservationWireRequest>(request);
    const auto result = observation(observation_request);
    return result.has_value() ? SeatSigningWireResponse{*result}
                              : SeatSigningWireResponse{SeatSigningWireRefusal{
                                    .operation = SeatSigningOperation::observation,
                                    .error = result.error(),
                                }};
}

auto RootSeatSigningController::tick() -> void {
    const std::scoped_lock lock{mutex_};
    prune_locked(dependencies_.clock->now());
}

} // namespace omarchy::privilege
