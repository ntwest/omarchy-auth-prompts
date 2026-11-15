#include "seat_popup_service.hpp"

#include "popup_admission.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <string.h> // NOLINT(modernize-deprecated-headers): explicit_bzero has no C++ header.
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId root_uid{0U};
constexpr std::size_t request_key_bytes{32U};
constexpr auto maximum_admission_open_lifetime = std::chrono::seconds{2};

// Bounded diagnostics: a fixed stage number and error code only, never request material.
// Stages 15-18 extend the controller's seat-hardware stages 13 and 14.
constexpr unsigned int await_context_stage{15U};
constexpr unsigned int claim_lookup_stage{16U};
constexpr unsigned int lock_before_pin_stage{17U};
constexpr unsigned int receive_pin_stage{18U};

auto log_claim_failure(const unsigned int stage, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-hardware stage=" << stage
              << " error=" << static_cast<int>(error) << " exit=0\n";
}

auto log_context_refusal(const unsigned int stage, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-context stage=" << stage
              << " error=" << static_cast<int>(error) << "\n";
}

auto log_context_claimed() -> void { std::cerr << "omarchy-privilege seat-context claimed\n"; }

template <std::size_t Size>
[[nodiscard]] auto is_nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto is_nonzero(const std::span<const std::byte> value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_request_key(const ByteView value) noexcept -> bool {
    return value.size() == request_key_bytes &&
           std::ranges::all_of(value, [](const std::byte byte) {
               const auto character = std::to_integer<unsigned char>(byte);
               return (character >= static_cast<unsigned char>('0') &&
                       character <= static_cast<unsigned char>('9')) ||
                      (character >= static_cast<unsigned char>('a') &&
                       character <= static_cast<unsigned char>('f'));
           });
}

// The root service takes fresh entropy twice: the first value creates the private reply key and
// the second remains the signed PUA nonce. They must never share a value or a purpose.
[[nodiscard]] auto request_key_from_nonce(const Nonce &nonce) -> Result<Bytes> {
    const auto reply_key_entropy =
        std::span<const std::byte>{nonce.value}.first(request_key_bytes / 2U);
    if (!is_nonzero(reply_key_entropy)) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::array<char, 16> hexadecimal{
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    Bytes key;
    key.reserve(request_key_bytes);
    for (std::size_t index{}; index < request_key_bytes / 2U; ++index) {
        const auto value = std::to_integer<unsigned char>(nonce.value[index]);
        key.push_back(static_cast<std::byte>(hexadecimal[value >> 4U]));
        key.push_back(static_cast<std::byte>(hexadecimal[value & 0x0FU]));
    }
    return valid_request_key(key) ? Result<Bytes>{std::move(key)}
                                  : Result<Bytes>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto valid_reply_identity(const RootPopupReplyIdentity &identity) noexcept -> bool {
    return !identity.abstract_socket_address.empty() &&
           identity.abstract_socket_address.size() <= 108U &&
           identity.abstract_socket_address.front() == std::byte{} && identity.uid == root_uid &&
           identity.pid > 0 && identity.start_identity != 0U;
}

auto wipe(Bytes &value) noexcept -> void {
    if (!value.empty()) {
        ::explicit_bzero(value.data(), value.size());
    }
}

auto wipe(PopupAdmission &value) noexcept -> void {
    wipe(value.request_key);
    wipe(value.target_challenge_digest.value);
    wipe(value.displayed_card_digest.value);
    wipe(value.reply_socket_address);
    wipe(value.issuer_broker.pinned_key);
    wipe(value.issuer_boot_identity.value);
    wipe(value.approval_seat.pinned_key);
    wipe(value.selected_key.value);
}

auto wipe(SignedPopupAdmission &value) noexcept -> void {
    wipe(value.admission);
    wipe(value.signature);
}

} // namespace

SeatPopupAdmissionService::Pending::~Pending() {
    wipe(admission);
    wipe(request_key);
    wipe(admission_record);
    wipe(card_record);
}

SeatPopupAdmissionService::ClaimedPin::ClaimedPin(
    Bytes pin_value, std::unique_ptr<RootPopupReplyEndpoint> endpoint_value,
    const RequestId request_id_value, Bytes request_key_value,
    const std::chrono::nanoseconds deadline_value) noexcept
    : pin{std::move(pin_value)}, endpoint{std::move(endpoint_value)}, request_id{request_id_value},
      request_key{std::move(request_key_value)}, deadline{deadline_value} {}

SeatPopupAdmissionService::ClaimedPin::~ClaimedPin() {
    wipe(pin);
    wipe(request_key);
}

auto SeatPopupAdmissionService::ClaimedPin::check_cancellation() -> Result<void> {
    if (!endpoint) {
        return std::unexpected{Error::denied};
    }
    if (cancelled) {
        return std::unexpected{Error::cancelled};
    }
    const auto checked = endpoint->check_cancellation(request_id, request_key, deadline);
    if (!checked.has_value() && checked.error() == Error::cancelled) {
        cancelled = true;
    }
    return checked;
}

auto SeatPopupAdmissionService::create(
    SeatPopupAdmissionPolicy policy, SeatPopupRequestVerifier &request_verifier,
    SeatPopupLockSource &lock_source, SeatPopupClock &clock, SeatPopupNonceSource &nonces,
    RootPopupReplyListener &reply_listener, PopupAdmissionIssuer &issuer,
    PopupAdmissionKeyResolver &key_resolver) -> Result<std::unique_ptr<SeatPopupAdmissionService>> {
    if (policy.maximum_active == 0U || policy.maximum_tracked_requests == 0U ||
        policy.maximum_active > policy.maximum_tracked_requests ||
        policy.admission_open_lifetime <= std::chrono::nanoseconds{} ||
        policy.admission_open_lifetime > maximum_admission_open_lifetime ||
        policy.maximum_reply_lifetime <= policy.admission_open_lifetime ||
        policy.maximum_reply_lifetime > Limits::maximum_approval_duration) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<SeatPopupAdmissionService>(policy, request_verifier, lock_source, clock,
                                                       nonces, reply_listener, issuer, key_resolver,
                                                       ConstructionToken{});
}

auto SeatPopupAdmissionService::admit(const SeatPopupAdmissionRequest &request)
    -> Result<SeatPopupAdmissionReply> {
    const auto receipt_at = clock_.now();
    const auto initial_lock = lock_is_unlocked();
    if (!initial_lock.has_value()) {
        return std::unexpected{initial_lock.error()};
    }
    const auto verified = request_verifier_.verify(request);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto valid = valid_verified_request(request, *verified);
    if (!valid.has_value()) {
        return std::unexpected{valid.error()};
    }
    const auto reserved = reserve(verified->request_id);
    if (!reserved.has_value()) {
        return std::unexpected{reserved.error()};
    }
    struct Reservation final {
        SeatPopupAdmissionService &service;
        RequestId request_id;
        bool release{true};
        Reservation(SeatPopupAdmissionService &service_value, RequestId request_id_value) noexcept
            : service{service_value}, request_id{request_id_value} {}
        Reservation(const Reservation &) = delete;
        auto operator=(const Reservation &) -> Reservation & = delete;
        Reservation(Reservation &&) = delete;
        auto operator=(Reservation &&) -> Reservation & = delete;
        ~Reservation() {
            if (release) {
                service.release_reservation(request_id);
            }
        }
    } reservation{*this, verified->request_id};
    const auto completed = complete_reserved(*verified, receipt_at);
    if (!completed.has_value()) {
        return std::unexpected{completed.error()};
    }
    reservation.release = false;
    return *completed;
}

auto SeatPopupAdmissionService::valid_verified_request(const SeatPopupAdmissionRequest &request,
                                                       const VerifiedSeatPopupAdmission &verified)
    -> Result<void> {
    if (!is_nonzero(verified.request_id.value) ||
        verified.route_id.value != request.route_id.value ||
        verified.target_challenge_digest.value.size() != 32U ||
        verified.card.request_id.value != verified.request_id.value) {
        return std::unexpected{Error::denied};
    }
    // A v2 card resolves its one label; a v4 card resolves every listed label, and its key field
    // must be the key-set fingerprint of the verified list in the same order.
    const auto enrolled = resolve_card_keys(verified.card, key_resolver_);
    if (!enrolled.has_value() ||
        verified.card.key_fingerprint.value != verified.selected_key.value) {
        return std::unexpected{Error::denied};
    }
    const bool key_set = !verified.card.allowed_key_labels.empty();
    const bool keys_match = key_set ? std::ranges::equal(*enrolled, verified.allowed_keys,
                                                         [](const HardwareKeyFingerprint &left,
                                                            const HardwareKeyFingerprint &right) {
                                                             return left.value == right.value;
                                                         })
                                    : verified.allowed_keys.empty();
    if (!keys_match) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto SeatPopupAdmissionService::issue_pending(const VerifiedSeatPopupAdmission &verified,
                                              const std::chrono::nanoseconds receipt_at)
    -> Result<Pending> {
    const auto after_verify_lock = lock_is_unlocked();
    if (!after_verify_lock.has_value()) {
        return std::unexpected{after_verify_lock.error()};
    }
    const auto digest = popup_admission_card_digest(verified.card);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    auto card_record = encode_popup_admission_card(verified.card);
    if (!card_record.has_value()) {
        return std::unexpected{card_record.error()};
    }
    if (receipt_at > std::chrono::nanoseconds::max() - verified.card.target_remaining_lifetime) {
        return std::unexpected{Error::expired};
    }
    const auto target_reply_deadline = receipt_at + verified.card.target_remaining_lifetime;
    if (clock_.now() >= target_reply_deadline) {
        return std::unexpected{Error::expired};
    }
    const auto reply_key_nonce = nonces_.next();
    if (!reply_key_nonce.has_value()) {
        return std::unexpected{reply_key_nonce.error()};
    }
    const auto request_key = request_key_from_nonce(*reply_key_nonce);
    if (!request_key.has_value()) {
        return std::unexpected{request_key.error()};
    }
    const auto nonce = nonces_.next();
    if (!nonce.has_value()) {
        return std::unexpected{nonce.error()};
    }
    if (!is_nonzero(nonce->value) || nonce->value == reply_key_nonce->value) {
        return std::unexpected{Error::unavailable};
    }
    auto endpoint = reply_listener_.open(verified.request_id);
    if (!endpoint.has_value()) {
        return std::unexpected{endpoint.error()};
    }
    if (*endpoint == nullptr || !valid_reply_identity((*endpoint)->identity())) {
        return std::unexpected{Error::denied};
    }
    const auto issued_at = clock_.now();
    if (issued_at > std::chrono::nanoseconds::max() - policy_.maximum_reply_lifetime) {
        return std::unexpected{Error::expired};
    }
    const auto local_reply_deadline = issued_at + policy_.maximum_reply_lifetime;
    const auto reply_deadline = std::min(local_reply_deadline, target_reply_deadline);
    if (reply_deadline <= issued_at ||
        issued_at > std::chrono::nanoseconds::max() - policy_.admission_open_lifetime) {
        return std::unexpected{Error::expired};
    }
    const auto admission_open_deadline = issued_at + policy_.admission_open_lifetime;
    if (admission_open_deadline <= issued_at || reply_deadline <= admission_open_deadline) {
        return std::unexpected{Error::expired};
    }
    const RootPopupReplyIdentity &identity = (*endpoint)->identity();
    const PopupAdmission unsigned_admission{
        .request_id = verified.request_id,
        .request_key = *request_key,
        .target_challenge_digest = verified.target_challenge_digest,
        .displayed_card_digest = *digest,
        .reply_socket_address = identity.abstract_socket_address,
        .reply_server_uid = identity.uid,
        .reply_server_pid = identity.pid,
        .reply_server_start = identity.start_identity,
        .issued_at = issued_at,
        .admission_open_expires_at = admission_open_deadline,
        .reply_expires_at = reply_deadline,
        .issuer_broker = verified.issuer_broker,
        .issuer_boot_identity = verified.issuer_boot_identity,
        .approval_seat = verified.approval_seat,
        .selected_key = verified.selected_key,
        .one_use_nonce = *nonce,
    };
    auto expected_record = encode_popup_admission_record(unsigned_admission);
    if (!expected_record.has_value()) {
        return std::unexpected{expected_record.error()};
    }
    const auto issued = issuer_.issue(unsigned_admission);
    if (!issued.has_value()) {
        return std::unexpected{issued.error()};
    }
    const auto actual_record = encode_popup_admission_record(issued->admission);
    if (!actual_record.has_value() || *actual_record != *expected_record ||
        issued->signature.empty()) {
        return std::unexpected{Error::denied};
    }
    const auto after_issue_lock = lock_is_unlocked();
    if (!after_issue_lock.has_value()) {
        return std::unexpected{after_issue_lock.error()};
    }
    if (clock_.now() >= admission_open_deadline) {
        return std::unexpected{Error::expired};
    }
    Pending pending{};
    pending.admission = *issued;
    pending.endpoint = std::move(*endpoint);
    pending.request_key = issued->admission.request_key;
    pending.admission_record = std::move(*expected_record);
    pending.card_record = std::move(*card_record);
    pending.reply_deadline = reply_deadline;
    return pending;
}

auto SeatPopupAdmissionService::store_pending(const RequestId &request_id, Pending pending)
    -> Result<void> {
    const auto key = request_key(request_id);
    const auto now = clock_.now();
    std::vector<std::unique_ptr<RootPopupReplyEndpoint>> expired;
    {
        const std::scoped_lock lock{mutex_};
        expired = prune_expired_locked(now);
        if (!reservations_.contains(key) || reservations_.size() > policy_.maximum_active ||
            pending_.size() > policy_.maximum_active - reservations_.size() ||
            reservations_.size() > policy_.maximum_tracked_requests ||
            tracked_requests_.size() > policy_.maximum_tracked_requests - reservations_.size()) {
            return std::unexpected{Error::unavailable};
        }
        const auto [tracked, tracked_inserted] =
            tracked_requests_.emplace(key, pending.reply_deadline);
        if (!tracked_inserted) {
            return std::unexpected{Error::denied};
        }
        const bool inserted = pending_.emplace(key, std::move(pending)).second;
        if (!inserted) {
            tracked_requests_.erase(tracked);
            return std::unexpected{Error::denied};
        }
        reservations_.erase(key);
    }
    return {};
}

auto SeatPopupAdmissionService::complete_reserved(const VerifiedSeatPopupAdmission &verified,
                                                  const std::chrono::nanoseconds receipt_at)
    -> Result<SeatPopupAdmissionReply> {
    auto pending = issue_pending(verified, receipt_at);
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    SeatPopupAdmissionReply reply{
        .card = verified.card,
        .admission = pending->admission,
        .admission_open_deadline = pending->admission.admission.admission_open_expires_at,
        .reply_deadline = pending->reply_deadline,
    };
    const auto stored = store_pending(verified.request_id, std::move(*pending));
    if (!stored.has_value()) {
        return std::unexpected{stored.error()};
    }
    return reply;
}

auto SeatPopupAdmissionService::cancel(const RequestId &request_id) -> Result<void> {
    const auto key = request_key(request_id);
    std::unique_ptr<RootPopupReplyEndpoint> endpoint;
    {
        const std::scoped_lock lock{mutex_};
        const auto pending = pending_.find(key);
        if (pending == pending_.end()) {
            return std::unexpected{Error::denied};
        }
        endpoint = std::move(pending->second.endpoint);
        pending_.erase(pending);
    }
    return {};
}

auto SeatPopupAdmissionService::verifier_context(const PopupVerifierContextRequest &request)
    -> Result<PopupVerifierContext> {
    if (request.admission_record.empty() || request.signature.empty() ||
        request.card_record.empty() ||
        request.admission_record.size() > Limits::maximum_frame_bytes ||
        request.signature.size() > Limits::maximum_frame_bytes ||
        request.card_record.size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    const auto supplied_admission = decode_popup_admission_record(request.admission_record);
    if (!supplied_admission.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto key = request_key(supplied_admission->request_id);
    std::unique_ptr<RootPopupReplyEndpoint> expired_endpoint;
    PopupVerifierContext context{};
    bool issued{};
    Error failure{Error::denied};
    {
        const std::scoped_lock lock{mutex_};
        const auto found = pending_.find(key);
        if (found == pending_.end()) {
            log_context_refusal(1U, Error::denied);
            return std::unexpected{Error::denied};
        }
        const auto now = clock_.now();
        if (now >= found->second.admission.admission.admission_open_expires_at) {
            expired_endpoint = std::move(found->second.endpoint);
            pending_.erase(found);
            failure = Error::expired;
        } else if (found->second.verifier_context_claimed ||
                   !std::ranges::equal(found->second.admission_record, request.admission_record) ||
                   !std::ranges::equal(found->second.admission.signature, request.signature) ||
                   !std::ranges::equal(found->second.card_record, request.card_record)) {
            failure = Error::denied;
        } else {
            const auto current_lock = lock_is_unlocked();
            if (!current_lock.has_value()) {
                expired_endpoint = std::move(found->second.endpoint);
                pending_.erase(found);
                failure = current_lock.error();
            } else {
                const auto card = decode_popup_admission_card(found->second.card_record);
                const PopupAdmission &admission = found->second.admission.admission;
                if (!card.has_value() || card->request_id.value != admission.request_id.value ||
                    card->key_fingerprint.value != admission.selected_key.value ||
                    found->second.request_key != admission.request_key) {
                    expired_endpoint = std::move(found->second.endpoint);
                    pending_.erase(found);
                    failure = Error::denied;
                } else {
                    found->second.verifier_context_claimed = true;
                    context_changed_.notify_all();
                    context = {
                        .request_id = admission.request_id,
                        .request_key = admission.request_key,
                        .target_challenge_digest = admission.target_challenge_digest,
                        .issuer_broker = admission.issuer_broker,
                        .issuer_boot_identity = admission.issuer_boot_identity,
                        .approval_seat = admission.approval_seat,
                        .selected_key_label = card->selected_key_label,
                        .allowed_key_labels = card->allowed_key_labels,
                        .selected_key_fingerprint = card->key_fingerprint,
                        .reply_receiver =
                            {
                                .abstract_socket_address = admission.reply_socket_address,
                                .uid = admission.reply_server_uid,
                                .pid = admission.reply_server_pid,
                                .start_identity = admission.reply_server_start,
                            },
                    };
                    issued = true;
                }
            }
        }
    }
    if (!issued) {
        log_context_refusal(2U, failure);
        return std::unexpected{failure};
    }
    log_context_claimed();
    return context;
}

auto SeatPopupAdmissionService::await_verifier_context(const RequestId &request_id,
                                                       const SeatPopupReplyGuard &guard)
    -> Result<void> {
    for (;;) {
        const auto live = guard.check();
        if (!live.has_value()) {
            return std::unexpected{live.error()};
        }
        std::unique_lock lock{mutex_};
        const auto found = pending_.find(request_key(request_id));
        if (found == pending_.end()) {
            return std::unexpected{Error::denied};
        }
        if (clock_.now() >= found->second.reply_deadline) {
            return std::unexpected{Error::expired};
        }
        if (found->second.verifier_context_claimed) {
            return {};
        }
        context_changed_.wait_for(lock, std::chrono::milliseconds{50}, [this, &request_id] {
            const auto pending = pending_.find(request_key(request_id));
            return pending == pending_.end() || pending->second.verifier_context_claimed;
        });
    }
}

auto SeatPopupAdmissionService::claim_pin(const RequestId &request_id,
                                          const SeatPopupReplyGuard *guard) -> Result<ClaimedPin> {
    if (guard != nullptr) {
        const auto context = await_verifier_context(request_id, *guard);
        if (!context.has_value()) {
            log_claim_failure(await_context_stage, context.error());
            const auto cancelled = cancel(request_id);
            static_cast<void>(cancelled);
            return std::unexpected{context.error()};
        }
    }
    const auto key = request_key(request_id);
    Pending pending{};
    std::unique_ptr<RootPopupReplyEndpoint> expired_endpoint;
    bool expired{};
    {
        const std::scoped_lock lock{mutex_};
        const auto found = pending_.find(key);
        if (found == pending_.end()) {
            log_claim_failure(claim_lookup_stage, Error::denied);
            return std::unexpected{Error::denied};
        }
        if (clock_.now() >= found->second.reply_deadline) {
            expired_endpoint = std::move(found->second.endpoint);
            pending_.erase(found);
            expired = true;
        } else {
            pending = std::move(found->second);
            pending_.erase(found);
        }
    }
    if (expired) {
        log_claim_failure(claim_lookup_stage, Error::expired);
        return std::unexpected{Error::expired};
    }
    const auto before_lock = lock_is_unlocked();
    if (!before_lock.has_value()) {
        log_claim_failure(lock_before_pin_stage, before_lock.error());
        return std::unexpected{before_lock.error()};
    }
    auto pin = pending.endpoint->receive_pin_guarded(request_id, pending.request_key,
                                                     pending.reply_deadline, guard);
    const auto after_lock = lock_is_unlocked();
    if (!pin.has_value()) {
        log_claim_failure(receive_pin_stage, pin.error());
        return std::unexpected{pin.error()};
    }
    if (!after_lock.has_value() || clock_.now() >= pending.reply_deadline) {
        wipe(*pin);
        return std::unexpected{after_lock.has_value() ? Error::expired : after_lock.error()};
    }
    wipe(pending.admission.admission.request_key);
    return ClaimedPin{std::move(*pin), std::move(pending.endpoint), request_id,
                      std::move(pending.request_key), pending.reply_deadline};
}

auto SeatPopupAdmissionService::lock_is_unlocked() const -> Result<void> {
    const auto state = lock_source_.state();
    if (!state.has_value()) {
        return std::unexpected{state.error()};
    }
    return *state == SeatPopupLockState::unlocked ? Result<void>{}
                                                  : Result<void>{std::unexpected{Error::cancelled}};
}

auto SeatPopupAdmissionService::reserve(const RequestId &request_id) -> Result<void> {
    const auto key = request_key(request_id);
    const auto now = clock_.now();
    std::vector<std::unique_ptr<RootPopupReplyEndpoint>> expired;
    {
        const std::scoped_lock lock{mutex_};
        expired = prune_expired_locked(now);
        if (tracked_requests_.contains(key) || reservations_.contains(key) ||
            reservations_.size() >= policy_.maximum_active ||
            pending_.size() >= policy_.maximum_active - reservations_.size() ||
            reservations_.size() >= policy_.maximum_tracked_requests ||
            tracked_requests_.size() >= policy_.maximum_tracked_requests - reservations_.size()) {
            return std::unexpected{Error::denied};
        }
        reservations_.insert(key);
    }
    return {};
}

auto SeatPopupAdmissionService::release_reservation(const RequestId &request_id) noexcept -> void {
    const std::scoped_lock lock{mutex_};
    reservations_.erase(request_key(request_id));
}

auto SeatPopupAdmissionService::prune_expired_locked(const std::chrono::nanoseconds now)
    -> std::vector<std::unique_ptr<RootPopupReplyEndpoint>> {
    std::vector<std::unique_ptr<RootPopupReplyEndpoint>> expired;
    for (auto pending = pending_.begin(); pending != pending_.end();) {
        if (pending->second.reply_deadline > now) {
            ++pending;
            continue;
        }
        expired.push_back(std::move(pending->second.endpoint));
        pending = pending_.erase(pending);
    }
    for (auto tracked = tracked_requests_.begin(); tracked != tracked_requests_.end();) {
        if (tracked->second > now) {
            ++tracked;
            continue;
        }
        tracked = tracked_requests_.erase(tracked);
    }
    return expired;
}

auto SeatPopupAdmissionService::request_key(const RequestId &request_id) noexcept
    -> std::array<std::byte, 16> {
    return request_id.value;
}

} // namespace omarchy::privilege
