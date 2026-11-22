#include "root_seat_admission_controller.hpp"

#include "approval_verification.hpp"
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
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string.h> // NOLINT(modernize-deprecated-headers): explicit_bzero has no C++ header.
#include <string>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr unsigned int claim_pin_stage{13U};
constexpr unsigned int before_signing_stage{14U};
// Approval-guard refusals. Each guard failure ends the attempt, so each logs at most once.
constexpr unsigned int guard_attempt_stage{19U};
constexpr unsigned int guard_lock_stage{20U};
// A v4 approval signed: names the root label of the key that signed and the helper runs it took.
constexpr unsigned int signed_key_stage{21U};

// These messages deliberately carry no request, route, credential, PIN or socket data. The
// journal timestamp and the serialized admission flow provide the correlation needed for a live
// diagnosis without turning the journal into a second copy of authentication material.
auto log_admission_event(const char *const event) -> void {
    std::cerr << "omarchy-privilege seat-admission event=" << event << '\n';
}

auto log_admission_event(const char *const event, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-admission event=" << event
              << " error=" << static_cast<int>(error) << '\n';
}

auto log_pending_retirement(const char *const reason, const std::chrono::nanoseconds now,
                            const std::chrono::nanoseconds receipt_at) -> void {
    const auto elapsed = now > receipt_at ? now - receipt_at : std::chrono::nanoseconds{};
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();
    std::cerr << "omarchy-privilege seat-admission event=pending_retired reason=" << reason
              << " elapsed_ms=" << elapsed_ms << '\n';
}

auto log_guard_lock_state(const int observed) -> void {
    std::cerr << "omarchy-privilege seat-hardware stage=" << guard_lock_stage
              << " lock=" << observed << " exit=0\n";
}

// valid_key_label has already admitted only [0-9A-Za-z_-], so the label is safe to log as is.
auto log_signed_key(const ByteView label, const std::size_t tries) -> void {
    std::string text;
    for (const std::byte value : label) {
        text.push_back(static_cast<char>(value));
    }
    std::cerr << "omarchy-privilege seat-hardware stage=" << signed_key_stage << " used=" << text
              << " tries=" << tries << " exit=0\n";
}

auto log_admission_failure(const unsigned int stage, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-hardware stage=" << stage
              << " error=" << static_cast<int>(error) << " exit=0\n";
}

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

class WipePin final {
  public:
    explicit WipePin(Bytes &pin) noexcept : pin_{pin} {}
    WipePin(const WipePin &) = delete;
    auto operator=(const WipePin &) -> WipePin & = delete;
    WipePin(WipePin &&) = delete;
    auto operator=(WipePin &&) -> WipePin & = delete;
    ~WipePin() { ::explicit_bzero(pin_.data(), pin_.size()); }

  private:
    Bytes &pin_;
};

// The one signer call for an approval: a v2 record is fixed before signing, and a v4 signer picks
// one of the listed keys within the approval time left.
[[nodiscard]] auto run_signer(SeatHardwareApprovalSigner &signer, const ChallengeV2 &challenge,
                              const std::optional<ApprovalRecordV2> &fixed_record,
                              const ByteView pin, const SeatHardwareApprovalGuard &guard,
                              const SeatPopupClock &clock, const std::chrono::nanoseconds deadline)
    -> Result<SignedSeatKeyApproval> {
    if (!fixed_record.has_value()) {
        return signer.sign_listed(challenge, pin, guard, deadline - clock.now(),
                                  ApprovalVerification::pin, nullptr, {});
    }
    auto signature = signer.sign(*fixed_record, pin, guard);
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    return SignedSeatKeyApproval{
        .record = *fixed_record,
        .signature = std::move(*signature),
        .key_label = {},
        .tries = 1U,
    };
}

// The returned v4 record must be the one this challenge derives for a listed key: the signer
// never chooses a key outside the list or changes the record's other fields. Logs stage 21.
[[nodiscard]] auto checked_listed_record(const ChallengeV2 &challenge,
                                         const SignedSeatKeyApproval &signed_approval)
    -> Result<Bytes> {
    const auto expected =
        approval_record_for_onward_challenge(challenge, signed_approval.record.selected_key);
    const auto encoded = expected.has_value() ? encode_approval_record_v2(*expected)
                                              : Result<Bytes>{std::unexpected{expected.error()}};
    const auto returned = encode_approval_record_v2(signed_approval.record);
    if (!encoded.has_value() || !returned.has_value() || *encoded != *returned ||
        !valid_key_label(signed_approval.key_label) || signed_approval.tries == 0U ||
        signed_approval.tries > challenge.allowed_keys.size()) {
        return std::unexpected{Error::denied};
    }
    log_signed_key(signed_approval.key_label, signed_approval.tries);
    return encoded;
}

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
    bool signing{};
    std::chrono::nanoseconds deadline{};
};

class RootSeatAdmissionController::ApprovalGuard final : public SeatHardwareApprovalGuard {
  public:
    ApprovalGuard(RootSeatAdmissionController &controller, RequestId request_id,
                  const std::chrono::nanoseconds deadline, Nonce nonce) noexcept
        : controller_{controller}, request_id_{request_id}, deadline_{deadline}, nonce_{nonce} {}
    ~ApprovalGuard() override {
        const std::scoped_lock lock{controller_.mutex_};
        const auto pending = controller_.pending_.find(request_id_.value);
        if (pending != controller_.pending_.end() &&
            pending->second.begin.seat_nonce.value == nonce_.value) {
            log_pending_retirement("approval_finished", controller_.dependencies_.clock->now(),
                                   pending->second.begin.receipt_at);
            controller_.retire_locked(request_id_, deadline_);
        }
    }
    ApprovalGuard(const ApprovalGuard &) = delete;
    auto operator=(const ApprovalGuard &) -> ApprovalGuard & = delete;
    ApprovalGuard(ApprovalGuard &&) = delete;
    auto operator=(ApprovalGuard &&) -> ApprovalGuard & = delete;

    [[nodiscard]] auto check() const -> Result<void> override {
        const auto before = current_attempt();
        if (!before.has_value()) {
            log_admission_failure(guard_attempt_stage, before.error());
            return std::unexpected{before.error()};
        }
        const auto state = controller_.dependencies_.lock_source->state();
        if (!state.has_value() || *state != SeatPopupLockState::unlocked) {
            // lock= is the observed state: 1 locked, 2 uncertain, -1 when the source failed.
            log_guard_lock_state(state.has_value() ? static_cast<int>(*state) : -1);
            return std::unexpected{Error::cancelled};
        }
        const auto after = current_attempt();
        if (!after.has_value()) {
            log_admission_failure(guard_attempt_stage, after.error());
        }
        return after;
    }

  private:
    [[nodiscard]] auto current_attempt() const -> Result<void> {
        const std::scoped_lock lock{controller_.mutex_};
        const auto found = controller_.pending_.find(request_id_.value);
        if (found == controller_.pending_.end() || !found->second.signing ||
            found->second.begin.seat_nonce.value != nonce_.value) {
            log_admission_event("approval_guard_rejected", Error::cancelled);
            return std::unexpected{Error::cancelled};
        }
        if (controller_.dependencies_.clock->now() >= deadline_) {
            log_admission_event("approval_guard_rejected", Error::expired);
            return std::unexpected{Error::expired};
        }
        return {};
    }

    RootSeatAdmissionController &controller_;
    RequestId request_id_;
    std::chrono::nanoseconds deadline_;
    Nonce nonce_;
};

namespace {

class PostPinCancellationGuard final : public SeatHardwareApprovalGuard {
  public:
    PostPinCancellationGuard(const SeatHardwareApprovalGuard &approval_guard,
                             SeatPopupAdmissionService::ClaimedPin &claimed_pin) noexcept
        : approval_guard_{approval_guard}, claimed_pin_{claimed_pin} {}

    [[nodiscard]] auto check() const -> Result<void> override {
        const auto live = approval_guard_.check();
        if (!live.has_value()) {
            return std::unexpected{live.error()};
        }
        return claimed_pin_.check_cancellation();
    }

  private:
    const SeatHardwareApprovalGuard &approval_guard_;
    SeatPopupAdmissionService::ClaimedPin &claimed_pin_;
};

} // namespace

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

    [[nodiscard]] auto offers_key_choice(const RequestId &request_id) const -> std::optional<bool> {
        const auto found = verifiers_.find(request_id.value);
        if (found == verifiers_.end()) {
            return std::nullopt;
        }
        return found->second->offers_key_choice();
    }

    [[nodiscard]] auto approval_factor(const RequestId &request_id,
                                       const HardwareKeyFingerprint &key) const -> ApprovalFactor {
        const auto found = verifiers_.find(request_id.value);
        return found == verifiers_.end() ? ApprovalFactor::pin
                                         : found->second->approval_factor(key);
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
            std::chrono::nanoseconds::max() - maximum_begin_to_probe_age;
        const bool stale_begin =
            !pending->second.admitted &&
            (begin_deadline_overflow ||
             now >= pending->second.begin.receipt_at + maximum_begin_to_probe_age);
        const bool stale_admission = pending->second.admitted && now >= pending->second.deadline;
        if (!stale_begin && !stale_admission) {
            ++pending;
            continue;
        }
        const RequestId request_id{.value = pending->first};
        if (stale_admission) {
            log_pending_retirement("approval_deadline", now, pending->second.begin.receipt_at);
            const auto cancelled = popup_service_->cancel(request_id);
            static_cast<void>(cancelled);
            dispatch_verifier_->erase(request_id);
        } else {
            log_pending_retirement(begin_deadline_overflow ? "begin_clock_overflow"
                                                           : "begin_deadline",
                                   now, pending->second.begin.receipt_at);
        }
        pending = pending_.erase(pending);
    }
    for (auto retired = retired_.begin(); retired != retired_.end();) {
        retired = now >= retired->second ? retired_.erase(retired) : std::next(retired);
    }
}

auto RootSeatAdmissionController::prepare_signing(const RequestId &request_id)
    -> Result<PreparedSigning> {
    // A v2 challenge fixes its record before signing; a v4 record names the key that signs.
    // An unflagged v4 challenge tries the touch class before any PIN. The class is the enrolled
    // field, not the label text. Key choice keeps one PIN for every listed handle.
    PreparedSigning prepared;
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(request_id.value);
    if (found == pending_.end() || !found->second.admitted || found->second.signing) {
        log_admission_event("approval_start_refused", Error::denied);
        return std::unexpected{Error::denied};
    }
    auto decoded = decode_challenge_v2(found->second.begin.target_challenge_record);
    if (!decoded.has_value()) {
        log_admission_event("approval_start_refused", Error::denied);
        return std::unexpected{Error::denied};
    }
    if (!is_challenge_v4(*decoded)) {
        const auto derived = approval_record_v2_for_challenge(*decoded);
        if (!derived.has_value()) {
            log_admission_event("approval_start_refused", derived.error());
            return std::unexpected{derived.error()};
        }
        prepared.fixed_record = *derived;
    }
    prepared.challenge = std::move(*decoded);
    if (!prepared.fixed_record.has_value() && is_challenge_v4(prepared.challenge)) {
        const auto choice = dispatch_verifier_->offers_key_choice(request_id);
        if (choice.has_value() && !*choice) {
            prepared.touch_first = true;
            for (const HardwareKeyFingerprint &key : prepared.challenge.allowed_keys) {
                if (dispatch_verifier_->approval_factor(request_id, key) == ApprovalFactor::touch) {
                    prepared.touch_keys.push_back(key);
                } else {
                    prepared.pin_keys.push_back(key);
                }
            }
        }
    }
    prepared.deadline = found->second.deadline;
    prepared.nonce = found->second.begin.seat_nonce;
    found->second.signing = true;
    log_admission_event("approval_started");
    return prepared;
}

auto RootSeatAdmissionController::sign_touch_or_pin(const RequestId &request_id,
                                                    SeatHardwareApprovalSigner &signer,
                                                    const PreparedSigning &prepared,
                                                    const ApprovalGuard &guard) -> SigningAttempt {
    SigningAttempt attempt;
    bool needs_pin = true;
    if (prepared.touch_first && !prepared.touch_keys.empty()) {
        bool touch_missed = false;
        log_admission_event("approval_signing_started");
        auto touch = signer.sign_listed(
            prepared.challenge, ByteView{}, guard, prepared.deadline - dependencies_.clock->now(),
            ApprovalVerification::touch, &touch_missed, prepared.touch_keys);
        if (touch.has_value() || !touch_missed) {
            // The touch try is finished. Close the card without reading a PIN.
            const auto closed = popup_service_->cancel(request_id);
            static_cast<void>(closed);
            attempt.signed_approval = std::move(touch);
            needs_pin = false;
            const auto after_touch = guard.check();
            if (!after_touch.has_value()) {
                log_admission_event("approval_stopped_after_signing", after_touch.error());
                attempt.stopped = after_touch.error();
                return attempt;
            }
        }
    }
    if (needs_pin && prepared.touch_first && prepared.pin_keys.empty()) {
        const auto closed = popup_service_->cancel(request_id);
        static_cast<void>(closed);
        log_admission_event("approval_signing_failed", Error::denied);
        attempt.stopped = Error::denied;
        return attempt;
    }
    if (!needs_pin) {
        return attempt;
    }
    auto claimed_pin = popup_service_->claim_pin(request_id, &guard);
    if (!claimed_pin.has_value()) {
        log_admission_failure(claim_pin_stage, claimed_pin.error());
        log_admission_event("approval_pin_unavailable", claimed_pin.error());
        attempt.stopped = claimed_pin.error();
        return attempt;
    }
    log_admission_event("approval_pin_claimed");
    const PostPinCancellationGuard cancellation_guard{guard, *claimed_pin};
    {
        const WipePin wipe{claimed_pin->pin};
        // The root endpoint bounds and validates the PIN. Always erase its only returned
        // buffer, including when cancellation arrives between receiving the PIN and starting
        // the helper. For v4 every handle try reuses this one buffer, and it is erased once,
        // here. A touch fallback signs only the PIN-class keys.
        const auto before_signing = cancellation_guard.check();
        if (!before_signing.has_value()) {
            log_admission_failure(before_signing_stage, before_signing.error());
            log_admission_event("approval_stopped_before_signing", before_signing.error());
            attempt.signed_approval = std::unexpected{before_signing.error()};
        } else {
            log_admission_event("approval_signing_started");
            attempt.signed_approval =
                prepared.touch_first
                    ? signer.sign_listed(prepared.challenge, claimed_pin->pin, cancellation_guard,
                                         prepared.deadline - dependencies_.clock->now(),
                                         ApprovalVerification::pin, nullptr, prepared.pin_keys)
                    : run_signer(signer, prepared.challenge, prepared.fixed_record,
                                 claimed_pin->pin, cancellation_guard, *dependencies_.clock,
                                 prepared.deadline);
        }
    }
    const auto after_signing = cancellation_guard.check();
    if (!after_signing.has_value()) {
        log_admission_event("approval_stopped_after_signing", after_signing.error());
        attempt.stopped = after_signing.error();
    }
    return attempt;
}

auto RootSeatAdmissionController::sign_approval(const RequestId &request_id,
                                                SeatHardwareApprovalSigner &signer)
    -> Result<SignedSeatHardwareApproval> {
    auto prepared = prepare_signing(request_id);
    if (!prepared.has_value()) {
        return std::unexpected{prepared.error()};
    }
    const ApprovalGuard guard{*this, request_id, prepared->deadline, prepared->nonce};
    const auto live = guard.check();
    if (!live.has_value()) {
        log_admission_event("approval_stopped_before_pin", live.error());
        const auto cancelled = popup_service_->cancel(request_id);
        static_cast<void>(cancelled);
        return std::unexpected{live.error()};
    }
    auto attempt = sign_touch_or_pin(request_id, signer, *prepared, guard);
    if (attempt.stopped.has_value()) {
        return std::unexpected{*attempt.stopped};
    }
    auto signed_approval = std::move(attempt.signed_approval);
    if (!signed_approval.has_value() || signed_approval->signature.empty() ||
        signed_approval->signature.size() > Limits::maximum_frame_bytes) {
        const Error error = signed_approval.has_value() ? Error::denied : signed_approval.error();
        log_admission_event("approval_signing_failed", error);
        return std::unexpected{error};
    }
    const auto encoded = prepared->fixed_record.has_value()
                             ? encode_approval_record_v2(*prepared->fixed_record)
                             : checked_listed_record(prepared->challenge, *signed_approval);
    if (!encoded.has_value()) {
        log_admission_event("approval_record_refused", encoded.error());
        return std::unexpected{encoded.error()};
    }
    log_admission_event("approval_signed");
    return SignedSeatHardwareApproval{
        .record = *encoded,
        .signature = std::move(signed_approval->signature),
    };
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
    if (std::holds_alternative<SeatAdmissionApprovalWireRequest>(request)) {
        return SeatAdmissionWireRefusal{
            .operation = SeatAdmissionOperation::approval,
            .error = Error::unsupported_operation,
        };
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
        log_admission_event("begin_refused", Error::denied);
        return std::unexpected{Error::denied};
    }
    pending_.emplace(*id, Pending{.begin = std::move(retained), .exchange = std::move(*exchange)});
    log_admission_event("begin_accepted");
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
        log_pending_retirement("target_session_refused", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
        pending_.erase(found);
        return std::unexpected{session.error()};
    }
    auto verifier =
        dependencies_.authority->create_request_verifier(*session, *dependencies_.clock);
    if (!verifier.has_value()) {
        log_pending_retirement("popup_verifier_refused", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
        pending_.erase(found);
        return std::unexpected{verifier.error()};
    }
    const RequestId request_id{.value = *id};
    const auto installed = dispatch_verifier_->install(request_id, std::move(*verifier));
    if (!installed.has_value()) {
        log_pending_retirement("popup_verifier_duplicate", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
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
        log_pending_retirement("popup_admission_refused", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
        dispatch_verifier_->erase(request_id);
        pending_.erase(found);
        return std::unexpected{reply.error()};
    }
    found->second.exchange.reset();
    found->second.admitted = true;
    found->second.deadline = reply->reply_deadline;
    log_admission_event("admission_accepted");
    const auto admission_record = encode_popup_admission_record(reply->admission.admission);
    const auto card_record = encode_popup_admission_card(reply->card);
    if (!admission_record.has_value() || !card_record.has_value() ||
        reply->admission.signature.empty()) {
        log_pending_retirement("popup_record_refused", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
        const auto cancelled = popup_service_->cancel(request_id);
        static_cast<void>(cancelled);
        retire_locked(request_id, found->second.deadline);
        return std::unexpected{Error::denied};
    }
    log_admission_event("seat_card_ready_for_delivery");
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
        log_admission_event("cancel_refused", Error::denied);
        return std::unexpected{Error::denied};
    }
    if (found->second.admitted) {
        log_admission_event("cancel_received");
        const auto cancelled = popup_service_->cancel(request.request_id);
        if (!cancelled.has_value() && cancelled.error() != Error::denied) {
            log_admission_event("cancel_popup_failed", cancelled.error());
            return std::unexpected{cancelled.error()};
        }
        log_pending_retirement("explicit_cancel", dependencies_.clock->now(),
                               found->second.begin.receipt_at);
        retire_locked(request.request_id, found->second.deadline);
        return SeatAdmissionCancelWireSuccess{.request_id = request.request_id};
    }
    log_pending_retirement("explicit_cancel_before_admission", dependencies_.clock->now(),
                           found->second.begin.receipt_at);
    pending_.erase(found);
    return SeatAdmissionCancelWireSuccess{.request_id = request.request_id};
}

} // namespace omarchy::privilege
