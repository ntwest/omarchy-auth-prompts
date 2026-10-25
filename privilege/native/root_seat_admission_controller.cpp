#include "root_seat_admission_controller.hpp"

#include "broker.hpp"
#include "popup_admission.hpp"
#include "popup_admission_issuer.hpp"
#include "protocol.hpp"
#include "root_popup_reply_endpoint.hpp"
#include "seat_admission_wire.hpp"
#include "seat_lock_source.hpp"
#include "seat_popup_request_verifier.hpp"
#include "seat_popup_service.hpp"
#include "seat_runtime_sources.hpp"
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

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto request_key(const Bytes &challenge_record) -> Result<std::array<std::byte, 16>> {
    const auto challenge = decode_challenge_v2(challenge_record);
    if (!challenge.has_value()) {
        return std::unexpected{challenge.error()};
    }
    return challenge->request_id.value;
}

[[nodiscard]] auto same_begin(const SeatAdmissionBeginWireRequest &request,
                              const RootRetainedPopupBegin &retained) noexcept -> bool {
    return request.route_id.value == retained.route_id.value &&
           std::ranges::equal(request.target_challenge_record, retained.target_challenge_record) &&
           std::ranges::equal(request.target_challenge_signature,
                              retained.target_challenge_signature) &&
           std::ranges::equal(request.requester_origin_record, retained.origin_proof_record) &&
           std::ranges::equal(request.requester_origin_signature, retained.origin_proof_signature);
}

[[nodiscard]] auto valid_policy(const SeatPopupAdmissionPolicy &policy) noexcept -> bool {
    return policy.maximum_active != 0U &&
           policy.maximum_tracked_requests >= policy.maximum_active &&
           policy.admission_open_lifetime > std::chrono::nanoseconds{} &&
           policy.maximum_reply_lifetime > std::chrono::nanoseconds{};
}

constexpr char root_policy_path[] = "/etc/omarchy-privilege/root-policy-v1.json";
constexpr auto maximum_begin_lifetime = std::chrono::seconds{2};

class RootPolicyKeyResolver final : public PopupAdmissionKeyResolver {
  public:
    explicit RootPolicyKeyResolver(RootPolicy policy) noexcept : policy_{std::move(policy)} {}

    [[nodiscard]] auto resolve_displayed_key(const ByteView label)
        -> Result<HardwareKeyFingerprint> override {
        return policy_.resolve_displayed_key(label);
    }

  private:
    RootPolicy policy_;
};

class FixedSeatAdmissionAuthority final : public SeatAdmissionAuthority {
  public:
    [[nodiscard]] auto create_exchange(RootRetainedPopupBegin begin, SeatPopupClock &clock)
        -> Result<std::unique_ptr<AuthenticatedTargetExchange>> override {
        return AuthenticatedTargetExchange::create_root_owned(std::move(begin), clock);
    }

    [[nodiscard]] auto create_request_verifier(const SeatPopupTrustedTargetSession &session,
                                               SeatPopupClock &clock)
        -> Result<std::unique_ptr<RootSeatPopupRequestVerifier>> override {
        return RootSeatPopupRequestVerifier::create_root_owned(session, clock);
    }
};

class RootOwnedPopupLockSource final : public SeatPopupLockSource {
  public:
    explicit RootOwnedPopupLockSource(std::unique_ptr<SystemSeatLockSource> source) noexcept
        : source_{std::move(source)} {}

    [[nodiscard]] auto state() const -> Result<SeatPopupLockState> override {
        return source_->popup_state();
    }

  private:
    std::unique_ptr<SystemSeatLockSource> source_;
};

} // namespace

struct RootSeatAdmissionController::Pending final {
    RootRetainedPopupBegin begin;
    std::unique_ptr<AuthenticatedTargetExchange> exchange;
    bool admitted{};
    std::chrono::nanoseconds deadline{};
};

class RootSeatAdmissionController::DispatchVerifier final : public SeatPopupRequestVerifier {
  public:
    [[nodiscard]] auto install(const RequestId &request_id,
                               std::unique_ptr<RootSeatPopupRequestVerifier> verifier)
        -> Result<void> {
        if (!verifier) {
            return std::unexpected{Error::invalid_input};
        }
        const auto [ignored, inserted] = verifiers_.emplace(request_id.value, std::move(verifier));
        static_cast<void>(ignored);
        return inserted ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
    }

    auto erase(const RequestId &request_id) noexcept -> void { verifiers_.erase(request_id.value); }

    [[nodiscard]] auto verify(const SeatPopupAdmissionRequest &request)
        -> Result<VerifiedSeatPopupAdmission> override {
        const auto id = request_key(request.target_challenge_record);
        if (!id.has_value()) {
            return std::unexpected{id.error()};
        }
        const auto found = verifiers_.find(*id);
        return found == verifiers_.end()
                   ? Result<VerifiedSeatPopupAdmission>{std::unexpected{Error::denied}}
                   : found->second->verify(request);
    }

  private:
    std::map<std::array<std::byte, 16>, std::unique_ptr<RootSeatPopupRequestVerifier>> verifiers_;
};

RootSeatAdmissionController::RootSeatAdmissionController(
    SeatPopupAdmissionPolicy policy, SeatAdmissionControllerDependencies dependencies,
    ConstructionToken) noexcept
    : policy_{policy}, dependencies_{std::move(dependencies)} {}

RootSeatAdmissionController::~RootSeatAdmissionController() = default;

auto RootSeatAdmissionController::create_for_testing(
    SeatPopupAdmissionPolicy policy, SeatAdmissionControllerDependencies dependencies)
    -> Result<std::unique_ptr<RootSeatAdmissionController>> {
    return create(policy, std::move(dependencies));
}

auto RootSeatAdmissionController::create(SeatPopupAdmissionPolicy policy,
                                         SeatAdmissionControllerDependencies dependencies)
    -> Result<std::unique_ptr<RootSeatAdmissionController>> {
    if (!valid_policy(policy) || !dependencies.clock || !dependencies.nonces ||
        !dependencies.lock_source || !dependencies.reply_listener || !dependencies.issuer ||
        !dependencies.key_resolver || !dependencies.authority) {
        return std::unexpected{Error::invalid_input};
    }
    auto controller = std::make_unique<RootSeatAdmissionController>(policy, std::move(dependencies),
                                                                    ConstructionToken{});
    controller->dispatch_verifier_ = std::make_unique<DispatchVerifier>();
    auto service = SeatPopupAdmissionService::create(
        controller->policy_, *controller->dispatch_verifier_,
        *controller->dependencies_.lock_source, *controller->dependencies_.clock,
        *controller->dependencies_.nonces, *controller->dependencies_.reply_listener,
        *controller->dependencies_.issuer, *controller->dependencies_.key_resolver);
    if (!service.has_value()) {
        return std::unexpected{service.error()};
    }
    controller->popup_service_ = std::move(*service);
    return controller;
}

auto RootSeatAdmissionController::create_root_owned(
    RootSeatAdmissionControllerConfiguration configuration)
    -> Result<std::unique_ptr<RootSeatAdmissionController>> {
    if (::geteuid() != 0 || configuration.popup_uid == 0U ||
        configuration.issuer.private_key.empty() ||
        configuration.issuer.issuer.pinned_key.empty()) {
        return std::unexpected{Error::denied};
    }
    auto lock = SystemSeatLockSource::create_root_owned(std::move(configuration.lock_source));
    auto listener = RootPopupReplySocketListener::create(configuration.popup_uid);
    auto issuer = RootPopupAdmissionIssuer::create_root_owned(std::move(configuration.issuer));
    auto policy = RootPolicy::load_root_owned(root_policy_path);
    if (!lock.has_value() || !listener.has_value() || !issuer.has_value() || !policy.has_value()) {
        return std::unexpected{Error::denied};
    }
    SeatAdmissionControllerDependencies dependencies{
        .clock = std::make_unique<SystemSeatPopupClock>(),
        .nonces = std::make_unique<SystemSeatPopupNonceSource>(),
        .lock_source = std::make_unique<RootOwnedPopupLockSource>(std::move(*lock)),
        .reply_listener = std::move(*listener),
        .issuer = std::move(*issuer),
        .key_resolver = std::make_unique<RootPolicyKeyResolver>(std::move(*policy)),
        .authority = std::make_unique<FixedSeatAdmissionAuthority>(),
    };
    return create(configuration.admission_policy, std::move(dependencies));
}

auto RootSeatAdmissionController::popup_service() noexcept -> SeatPopupAdmissionService & {
    return *popup_service_;
}

auto RootSeatAdmissionController::retire_locked(const RequestId &request_id,
                                                const std::chrono::nanoseconds deadline) -> void {
    dispatch_verifier_->erase(request_id);
    pending_.erase(request_id.value);
    if (deadline > dependencies_.clock->now()) {
        retired_.emplace(request_id.value, deadline);
    }
}

auto RootSeatAdmissionController::prune_locked(const std::chrono::nanoseconds now) -> void {
    for (auto pending = pending_.begin(); pending != pending_.end();) {
        const bool begin_deadline_overflow =
            pending->second.begin.receipt_at >
            std::chrono::nanoseconds::max() - maximum_begin_lifetime;
        const bool stale_begin = !pending->second.admitted &&
                                 (begin_deadline_overflow ||
                                  now >= pending->second.begin.receipt_at + maximum_begin_lifetime);
        const bool stale_admission = pending->second.admitted && now >= pending->second.deadline;
        if (!stale_begin && !stale_admission) {
            ++pending;
            continue;
        }
        const RequestId request_id{.value = pending->first};
        if (stale_admission) {
            const auto cancelled = popup_service_->cancel(request_id);
            static_cast<void>(cancelled);
            dispatch_verifier_->erase(request_id);
        }
        pending = pending_.erase(pending);
    }
    for (auto retired = retired_.begin(); retired != retired_.end();) {
        retired = now >= retired->second ? retired_.erase(retired) : std::next(retired);
    }
}

auto RootSeatAdmissionController::claim_pin(const RequestId &request_id) -> Result<Bytes> {
    {
        const std::scoped_lock lock{mutex_};
        const auto pending = pending_.find(request_id.value);
        if (pending == pending_.end() || !pending->second.admitted) {
            return std::unexpected{Error::denied};
        }
    }
    const auto pin = popup_service_->claim_pin(request_id);
    const std::scoped_lock lock{mutex_};
    const auto pending = pending_.find(request_id.value);
    if (pending != pending_.end() && pending->second.admitted) {
        retire_locked(request_id, pending->second.deadline);
    }
    return pin;
}

auto RootSeatAdmissionController::tick() -> void {
    const std::scoped_lock lock{mutex_};
    prune_locked(dependencies_.clock->now());
}

auto RootSeatAdmissionController::handle(const SeatAdmissionWireRequestMessage &request)
    -> SeatAdmissionWireResponse {
    if (const auto *const value = std::get_if<SeatAdmissionBeginWireRequest>(&request);
        value != nullptr) {
        const auto result = begin(*value);
        return result.has_value() ? SeatAdmissionWireResponse{*result}
                                  : SeatAdmissionWireResponse{SeatAdmissionWireRefusal{
                                        .operation = SeatAdmissionOperation::begin,
                                        .error = result.error(),
                                    }};
    }
    if (const auto *const value = std::get_if<SeatAdmissionWireRequest>(&request);
        value != nullptr) {
        const auto result = admit(*value);
        return result.has_value() ? SeatAdmissionWireResponse{*result}
                                  : SeatAdmissionWireResponse{SeatAdmissionWireRefusal{
                                        .operation = SeatAdmissionOperation::admit,
                                        .error = result.error(),
                                    }};
    }
    const auto &value = std::get<SeatAdmissionCancelWireRequest>(request);
    const auto result = cancel(value);
    return result.has_value() ? SeatAdmissionWireResponse{*result}
                              : SeatAdmissionWireResponse{SeatAdmissionWireRefusal{
                                    .operation = SeatAdmissionOperation::cancel,
                                    .error = result.error(),
                                }};
}

auto RootSeatAdmissionController::begin(const SeatAdmissionBeginWireRequest &request)
    -> Result<SeatAdmissionBeginWireSuccess> {
    const auto id = request_key(request.target_challenge_record);
    if (!id.has_value()) {
        return std::unexpected{id.error()};
    }
    const auto nonce = dependencies_.nonces->next();
    if (!nonce.has_value()) {
        return std::unexpected{nonce.error()};
    }
    RootRetainedPopupBegin retained{
        .route_id = request.route_id,
        .target_challenge_record = request.target_challenge_record,
        .target_challenge_signature = request.target_challenge_signature,
        .origin_proof_record = request.requester_origin_record,
        .origin_proof_signature = request.requester_origin_signature,
        .seat_nonce = *nonce,
        .receipt_at = dependencies_.clock->now(),
    };
    auto exchange = dependencies_.authority->create_exchange(retained, *dependencies_.clock);
    if (!exchange.has_value()) {
        return std::unexpected{exchange.error()};
    }
    const std::scoped_lock lock{mutex_};
    prune_locked(dependencies_.clock->now());
    if (pending_.contains(*id) || retired_.contains(*id) ||
        pending_.size() + retired_.size() >= policy_.maximum_tracked_requests) {
        return std::unexpected{Error::denied};
    }
    pending_.emplace(*id, Pending{.begin = std::move(retained), .exchange = std::move(*exchange)});
    return SeatAdmissionBeginWireSuccess{.nonce = *nonce};
}

auto RootSeatAdmissionController::admit(const SeatAdmissionWireRequest &request)
    -> Result<SeatAdmissionWireSuccess> {
    const auto id = request_key(request.begin.target_challenge_record);
    if (!id.has_value()) {
        return std::unexpected{id.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(*id);
    if (found == pending_.end() || found->second.admitted ||
        !same_begin(request.begin, found->second.begin)) {
        return std::unexpected{Error::denied};
    }
    const auto session = found->second.exchange->admit(request.target_live_proof_record,
                                                       request.target_live_proof_signature);
    if (!session.has_value()) {
        pending_.erase(found);
        return std::unexpected{session.error()};
    }
    auto verifier =
        dependencies_.authority->create_request_verifier(*session, *dependencies_.clock);
    if (!verifier.has_value()) {
        pending_.erase(found);
        return std::unexpected{verifier.error()};
    }
    const RequestId request_id{.value = *id};
    const auto installed = dispatch_verifier_->install(request_id, std::move(*verifier));
    if (!installed.has_value()) {
        pending_.erase(found);
        return std::unexpected{installed.error()};
    }
    const SeatPopupAdmissionRequest popup_request{
        .route_id = found->second.begin.route_id,
        .target_challenge_record = found->second.begin.target_challenge_record,
        .target_challenge_signature = found->second.begin.target_challenge_signature,
        .origin_proof_record = found->second.begin.origin_proof_record,
        .origin_proof_signature = found->second.begin.origin_proof_signature,
    };
    const auto reply = popup_service_->admit(popup_request);
    if (!reply.has_value()) {
        dispatch_verifier_->erase(request_id);
        pending_.erase(found);
        return std::unexpected{reply.error()};
    }
    found->second.exchange.reset();
    found->second.admitted = true;
    found->second.deadline = reply->reply_deadline;
    const auto admission_record = encode_popup_admission_record(reply->admission.admission);
    const auto card_record = encode_popup_admission_card(reply->card);
    if (!admission_record.has_value() || !card_record.has_value() ||
        reply->admission.signature.empty()) {
        const auto cancelled = popup_service_->cancel(request_id);
        static_cast<void>(cancelled);
        retire_locked(request_id, found->second.deadline);
        return std::unexpected{Error::denied};
    }
    return SeatAdmissionWireSuccess{
        .admission_record = *admission_record,
        .admission_signature = reply->admission.signature,
        .card_record = *card_record,
    };
}

auto RootSeatAdmissionController::cancel(const SeatAdmissionCancelWireRequest &request)
    -> Result<SeatAdmissionCancelWireSuccess> {
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(request.request_id.value);
    if (found == pending_.end()) {
        return std::unexpected{Error::denied};
    }
    if (found->second.admitted) {
        const auto cancelled = popup_service_->cancel(request.request_id);
        if (!cancelled.has_value() && cancelled.error() != Error::denied) {
            return std::unexpected{cancelled.error()};
        }
        retire_locked(request.request_id, found->second.deadline);
        return SeatAdmissionCancelWireSuccess{.request_id = request.request_id};
    }
    pending_.erase(found);
    return SeatAdmissionCancelWireSuccess{.request_id = request.request_id};
}

} // namespace omarchy::privilege
