#include "seat_popup_service.hpp"

#include "popup_admission.hpp"
#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace omarchy::privilege::detail {
struct SeatPopupAdmissionTestAccess final {
    [[nodiscard]] static auto claim_pin(SeatPopupAdmissionService &service,
                                        const RequestId &request) -> Result<Bytes> {
        auto claimed = service.claim_pin(request, nullptr);
        if (!claimed.has_value()) {
            return std::unexpected{claimed.error()};
        }
        Bytes pin = std::move(claimed->pin);
        return pin;
    }
};
} // namespace omarchy::privilege::detail

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto request() -> privilege::SeatPopupAdmissionRequest {
    privilege::SeatPopupAdmissionRequest result{};
    result.route_id.value = filled<16U>(std::byte{2});
    result.target_challenge_record = bytes("target-challenge");
    result.target_challenge_signature = bytes("target-signature");
    result.origin_proof_record = bytes("origin-proof");
    result.origin_proof_signature = bytes("origin-signature");
    return result;
}

[[nodiscard]] auto verified() -> privilege::VerifiedSeatPopupAdmission {
    privilege::VerifiedSeatPopupAdmission result{};
    result.request_id.value = filled<16U>(std::byte{1});
    result.route_id.value = filled<16U>(std::byte{2});
    result.target_challenge_digest.value = privilege::Bytes(32U, std::byte{3});
    result.card.request_id = result.request_id;
    result.card.target_boot_identity.value = privilege::Bytes(32U, std::byte{4});
    result.card.target_remaining_lifetime = std::chrono::seconds{120};
    result.card.requester_label = bytes("omarchy-main");
    result.card.target_label = bytes("omarchy-basement");
    result.card.seat_label = bytes("omarchy-legion-laptop");
    result.card.requesting_account = bytes("ntw");
    result.card.execution_account = bytes("root");
    result.card.selected_key_label = bytes("0406");
    result.card.key_fingerprint.value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    result.card.argv = {bytes("/usr/bin/id"), bytes("--user")};
    result.issuer_broker.pinned_key = bytes("seat-broker");
    result.issuer_boot_identity.value = privilege::Bytes(32U, std::byte{5});
    result.approval_seat.pinned_key = bytes("laptop");
    result.selected_key = result.card.key_fingerprint;
    return result;
}

class FixtureClock final : public privilege::SeatPopupClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override { return value; }

    std::chrono::nanoseconds value{std::chrono::seconds{10}};
};

class FixtureVerifier final : public privilege::SeatPopupRequestVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::SeatPopupAdmissionRequest &value)
        -> privilege::Result<privilege::VerifiedSeatPopupAdmission> override {
        ++calls;
        seen = value;
        if (alternate.has_value() &&
            std::ranges::equal(value.target_challenge_record, alternate_record)) {
            return *alternate;
        }
        if (result.has_value()) {
            if (advance_clock != nullptr) {
                advance_clock->value += advance_by;
            }
            return *result;
        }
        return std::unexpected{result.error()};
    }

    privilege::Result<privilege::VerifiedSeatPopupAdmission> result{verified()};
    std::optional<privilege::VerifiedSeatPopupAdmission> alternate;
    privilege::Bytes alternate_record;
    privilege::SeatPopupAdmissionRequest seen{};
    FixtureClock *advance_clock{};
    std::chrono::nanoseconds advance_by{};
    unsigned int calls{};
};

class FixtureLock final : public privilege::SeatPopupLockSource {
  public:
    [[nodiscard]] auto state() const -> privilege::Result<privilege::SeatPopupLockState> override {
        ++calls;
        if (lock_after_first && calls > 1U) {
            return privilege::SeatPopupLockState::locked;
        }
        return value;
    }

    privilege::SeatPopupLockState value{privilege::SeatPopupLockState::unlocked};
    bool lock_after_first{};
    mutable unsigned int calls{};
};

class FixtureKeyResolver final : public privilege::PopupAdmissionKeyResolver {
  public:
    [[nodiscard]] auto resolve_displayed_key(const privilege::ByteView label)
        -> privilege::Result<privilege::HardwareKeyFingerprint> override {
        ++calls;
        // The malformed 04.06 resolves like 0406, so a refusal of it is the label rule alone.
        if (std::ranges::equal(label, bytes("0406")) || std::ranges::equal(label, bytes("04.06"))) {
            return result;
        }
        if (std::ranges::equal(label, bytes("0407"))) {
            return second;
        }
        return std::unexpected{privilege::Error::denied};
    }

    privilege::HardwareKeyFingerprint result{
        .value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
    };
    privilege::HardwareKeyFingerprint second{
        .value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
    };
    unsigned int calls{};
};

// A verified v4 admission over the fixture's two enrolled keys, labelled in list order.
[[nodiscard]] auto verified_v4() -> privilege::VerifiedSeatPopupAdmission {
    auto result = verified();
    result.allowed_keys = {
        {.value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
        {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
    };
    const auto set = privilege::key_set_fingerprint(result.allowed_keys);
    result.card.selected_key_label = {};
    result.card.allowed_key_labels = {bytes("0406"), bytes("0407")};
    result.card.key_fingerprint = set.value_or(privilege::HardwareKeyFingerprint{});
    result.selected_key = result.card.key_fingerprint;
    return result;
}

class FixtureNonces final : public privilege::SeatPopupNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        ++calls;
        if (fail) {
            return std::unexpected{privilege::Error::unavailable};
        }
        privilege::Nonce result{};
        result.value = filled<32U>(std::byte{static_cast<unsigned char>(repeat ? 1U : calls)});
        if (zero_reply_key_bytes && calls == 1U) {
            std::fill_n(result.value.begin(), result.value.size() / 2U, std::byte{});
        }
        return result;
    }

    unsigned int calls{};
    bool fail{};
    bool repeat{};
    bool zero_reply_key_bytes{};
};

class EndpointDestructionCounter final {
  public:
    explicit EndpointDestructionCounter(std::atomic<unsigned int> &counter) noexcept
        : counter_{counter} {}
    ~EndpointDestructionCounter() { ++counter_; }
    EndpointDestructionCounter(const EndpointDestructionCounter &) = delete;
    auto operator=(const EndpointDestructionCounter &) -> EndpointDestructionCounter & = delete;
    EndpointDestructionCounter(EndpointDestructionCounter &&) = delete;
    auto operator=(EndpointDestructionCounter &&) -> EndpointDestructionCounter & = delete;

  private:
    std::atomic<unsigned int> &counter_;
};

class FixtureEndpoint final : public privilege::RootPopupReplyEndpoint {
  public:
    explicit FixtureEndpoint(privilege::RootPopupReplyIdentity identity,
                             std::atomic<unsigned int> &destructions,
                             privilege::Bytes &observed_request_key)
        : identity_{std::move(identity)}, destruction_counter_{destructions},
          observed_request_key_{observed_request_key} {}

    [[nodiscard]] auto identity() const -> const privilege::RootPopupReplyIdentity & override {
        return identity_;
    }
    [[nodiscard]] auto receive_pin(const privilege::RequestId &request_id,
                                   const privilege::ByteView request_key,
                                   const std::chrono::nanoseconds deadline)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        seen_request = request_id;
        observed_request_key_.assign(request_key.begin(), request_key.end());
        seen_deadline = deadline;
        if (advance_clock != nullptr) {
            advance_clock->value += advance_by;
        }
        return pin;
    }

    privilege::RootPopupReplyIdentity identity_;
    EndpointDestructionCounter destruction_counter_;
    privilege::Bytes pin{bytes("123456")};
    privilege::RequestId seen_request{};
    privilege::Bytes &observed_request_key_;
    std::chrono::nanoseconds seen_deadline{};
    FixtureClock *advance_clock{};
    std::chrono::nanoseconds advance_by{};
    unsigned int calls{};
};

class FixtureListener final : public privilege::RootPopupReplyListener {
  public:
    [[nodiscard]] auto open(const privilege::RequestId &request_id)
        -> privilege::Result<std::unique_ptr<privilege::RootPopupReplyEndpoint>> override {
        ++calls;
        seen_request = request_id;
        if (!result.has_value()) {
            return std::unexpected{result.error()};
        }
        endpoint = std::make_unique<FixtureEndpoint>(*result, destructions, observed_request_key);
        returned = endpoint.get();
        if (advance_clock != nullptr) {
            advance_clock->value += advance_by;
        }
        return std::move(endpoint);
    }

    privilege::Result<privilege::RootPopupReplyIdentity> result{
        privilege::RootPopupReplyIdentity{
            .abstract_socket_address =
                privilege::Bytes{
                    std::byte{},
                    std::byte{'r'},
                    std::byte{'e'},
                    std::byte{'p'},
                    std::byte{'l'},
                    std::byte{'y'},
                },
            .uid = 0U,
            .pid = 77,
            .start_identity = 88U,
        },
    };
    std::unique_ptr<FixtureEndpoint> endpoint;
    FixtureEndpoint *returned{};
    privilege::RequestId seen_request{};
    privilege::Bytes observed_request_key;
    FixtureClock *advance_clock{};
    std::chrono::nanoseconds advance_by{};
    unsigned int calls{};
    std::atomic<unsigned int> destructions;
};

class FixtureIssuer final : public privilege::PopupAdmissionIssuer {
  public:
    [[nodiscard]] auto issue(const privilege::PopupAdmission &admission)
        -> privilege::Result<privilege::SignedPopupAdmission> override {
        {
            std::unique_lock lock{mutex};
            ++calls;
            seen = admission;
            if (block_first_issue && !first_issue_entered) {
                first_issue_entered = true;
                ready.notify_one();
                ready.wait(lock, [this] { return allow_first_issue; });
            }
        }
        auto issued = admission;
        if (mutate) {
            issued.reply_server_pid += 1;
        }
        return privilege::SignedPopupAdmission{
            .admission = std::move(issued),
            .signature = bytes("signature"),
        };
    }

    privilege::PopupAdmission seen{};
    bool mutate{};
    unsigned int calls{};
    bool block_first_issue{};
    bool first_issue_entered{};
    bool allow_first_issue{};
    std::mutex mutex;
    std::condition_variable ready;

    auto wait_for_first_issue() -> void {
        std::unique_lock lock{mutex};
        ready.wait(lock, [this] { return first_issue_entered; });
    }

    auto release_first_issue() -> void {
        const std::scoped_lock lock{mutex};
        allow_first_issue = true;
        ready.notify_one();
    }
};

[[nodiscard]] auto
make_service(FixtureVerifier &verifier, FixtureLock &lock, FixtureClock &clock,
             FixtureNonces &nonces, FixtureListener &listener, FixtureIssuer &issuer,
             FixtureKeyResolver &key_resolver,
             const privilege::SeatPopupAdmissionPolicy policy = {
                 .maximum_active = 2U,
                 .maximum_tracked_requests = 4U,
                 .admission_open_lifetime = std::chrono::seconds{2},
                 .maximum_reply_lifetime = std::chrono::seconds{120},
             }) -> privilege::Result<std::unique_ptr<privilege::SeatPopupAdmissionService>> {
    return privilege::SeatPopupAdmissionService::create(policy, verifier, lock, clock, nonces,
                                                        listener, issuer, key_resolver);
}

struct ContextRecords final {
    privilege::Bytes admission_record;
    privilege::Bytes signature;
    privilege::Bytes card_record;
};

[[nodiscard]] auto context_records(const privilege::SeatPopupAdmissionReply &reply)
    -> privilege::Result<ContextRecords> {
    const auto admission_record =
        privilege::encode_popup_admission_record(reply.admission.admission);
    const auto card_record = privilege::encode_popup_admission_card(reply.card);
    if (!admission_record.has_value() || !card_record.has_value() ||
        reply.admission.signature.empty()) {
        return std::unexpected{privilege::Error::invalid_input};
    }
    return ContextRecords{
        .admission_record = *admission_record,
        .signature = reply.admission.signature,
        .card_record = *card_record,
    };
}

[[nodiscard]] auto context_request(const ContextRecords &records)
    -> privilege::PopupVerifierContextRequest {
    return {
        .admission_record = records.admission_record,
        .signature = records.signature,
        .card_record = records.card_record,
    };
}

[[nodiscard]] auto returns_one_exact_verifier_context_without_consuming_pin() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    const auto context = (*service)->verifier_context(context_request(*records));
    const auto repeated = (*service)->verifier_context(context_request(*records));
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    const auto trusted = verified();
    return check(
               context.has_value() && context->request_id.value == trusted.request_id.value &&
                   context->request_key == bytes("01010101010101010101010101010101") &&
                   context->target_challenge_digest.value ==
                       trusted.target_challenge_digest.value &&
                   context->issuer_broker.pinned_key == trusted.issuer_broker.pinned_key &&
                   context->issuer_boot_identity.value == trusted.issuer_boot_identity.value &&
                   context->approval_seat.pinned_key == trusted.approval_seat.pinned_key &&
                   context->selected_key_label == trusted.card.selected_key_label &&
                   context->selected_key_fingerprint.value == trusted.card.key_fingerprint.value &&
                   context->reply_receiver.abstract_socket_address ==
                       admitted->admission.admission.reply_socket_address &&
                   context->reply_receiver.uid == admitted->admission.admission.reply_server_uid &&
                   context->reply_receiver.pid == admitted->admission.admission.reply_server_pid &&
                   context->reply_receiver.start_identity ==
                       admitted->admission.admission.reply_server_start,
               "one exact PUA and PUC return the root-derived verifier "
               "context") &&
           check(!repeated.has_value() && repeated.error() == privilege::Error::denied,
                 "verifier context is one-use") &&
           check(pin.has_value() && *pin == bytes("123456"),
                 "context lookup leaves the root PIN reply available");
}

[[nodiscard]] auto concurrent_context_lookups_issue_exactly_once() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    const auto input = context_request(*records);
    std::atomic<unsigned int> contexts{};
    auto *const service_ptr = service->get();
    {
        const std::jthread first{[service_ptr, &input, &contexts] {
            if (service_ptr->verifier_context(input).has_value()) {
                contexts.fetch_add(1U, std::memory_order_relaxed);
            }
        }};
        const std::jthread second{[service_ptr, &input, &contexts] {
            if (service_ptr->verifier_context(input).has_value()) {
                contexts.fetch_add(1U, std::memory_order_relaxed);
            }
        }};
    }
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(contexts.load() == 1U, "concurrent context lookups issue exactly once") &&
           check(pin.has_value(), "the one context lookup leaves the root PIN reply available");
}

[[nodiscard]] auto rejects_changed_raw_context_without_consuming_valid_context() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    auto changed_admission = admitted->admission.admission;
    ++changed_admission.reply_server_pid;
    const auto changed_admission_record =
        privilege::encode_popup_admission_record(changed_admission);
    if (!changed_admission_record.has_value()) {
        return false;
    }
    auto changed_signature = records->signature;
    changed_signature.front() = std::byte{'x'};
    auto changed_card = records->card_record;
    changed_card.back() = std::byte{'x'};
    const privilege::PopupVerifierContextRequest wrong_admission{
        .admission_record = *changed_admission_record,
        .signature = records->signature,
        .card_record = records->card_record,
    };
    const privilege::PopupVerifierContextRequest wrong_signature{
        .admission_record = records->admission_record,
        .signature = changed_signature,
        .card_record = records->card_record,
    };
    const privilege::PopupVerifierContextRequest wrong_card{
        .admission_record = records->admission_record,
        .signature = records->signature,
        .card_record = changed_card,
    };
    const auto refused_admission = (*service)->verifier_context(wrong_admission);
    const auto refused_signature = (*service)->verifier_context(wrong_signature);
    const auto refused_card = (*service)->verifier_context(wrong_card);
    const auto valid = (*service)->verifier_context(context_request(*records));
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(!refused_admission.has_value() &&
                     refused_admission.error() == privilege::Error::denied &&
                     !refused_signature.has_value() &&
                     refused_signature.error() == privilege::Error::denied &&
                     !refused_card.has_value() && refused_card.error() == privilege::Error::denied,
                 "changed raw PUA, signature, or PUC cannot select root context") &&
           check(valid.has_value(), "invalid raw context does not consume the live admission") &&
           check(pin.has_value(), "valid context does not consume the root PIN reply");
}

[[nodiscard]] auto context_open_expiry_closes_pending_reply() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    clock.value += std::chrono::seconds{2};
    const auto expired = (*service)->verifier_context(context_request(*records));
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(!expired.has_value() && expired.error() == privilege::Error::expired,
                 "context refuses after the signed card opening deadline") &&
           check(!pin.has_value() && pin.error() == privilege::Error::denied,
                 "expired context closes the pending root reply endpoint") &&
           check(listener.destructions.load() == 1U,
                 "expired context releases its root reply endpoint");
}

[[nodiscard]] auto locked_seat_revokes_pending_context_and_reply() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    lock.value = privilege::SeatPopupLockState::locked;
    const auto refused = (*service)->verifier_context(context_request(*records));
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(!refused.has_value() && refused.error() == privilege::Error::cancelled,
                 "locked seat refuses a verifier context after admission") &&
           check(!pin.has_value() && pin.error() == privilege::Error::denied,
                 "locked context revokes the pending root PIN reply") &&
           check(listener.destructions.load() == 1U,
                 "locked context releases its root reply endpoint");
}

[[nodiscard]] auto uncertain_seat_revokes_pending_context_and_reply() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    const auto records = context_records(*admitted);
    if (!records.has_value()) {
        return false;
    }
    lock.value = privilege::SeatPopupLockState::uncertain;
    const auto refused = (*service)->verifier_context(context_request(*records));
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(!refused.has_value() && refused.error() == privilege::Error::cancelled,
                 "uncertain seat refuses a verifier context after admission") &&
           check(!pin.has_value() && pin.error() == privilege::Error::denied,
                 "uncertain context revokes the pending root PIN reply") &&
           check(listener.destructions.load() == 1U,
                 "uncertain context releases its root reply endpoint");
}

[[nodiscard]] auto admits_one_root_bound_endpoint_and_claims_once() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto input = request();
    const auto trusted = verified();
    const auto admitted = (*service)->admit(input);
    if (!admitted.has_value() || listener.returned == nullptr) {
        return false;
    }
    const auto pin =
        privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(**service, trusted.request_id);
    const auto repeated =
        privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(**service, trusted.request_id);
    return check(verifier.calls == 1U && verifier.seen.route_id.value == input.route_id.value &&
                     verifier.seen.target_challenge_record == input.target_challenge_record &&
                     verifier.seen.origin_proof_record == input.origin_proof_record,
                 "verifier receives exact route and challenge") &&
           check(listener.calls == 1U && listener.seen_request.value == trusted.request_id.value,
                 "root listener opens for exact request") &&
           check(admitted->card.argv == trusted.card.argv &&
                     admitted->admission.admission.reply_server_uid == 0U &&
                     admitted->admission.admission.reply_server_pid == 77 &&
                     admitted->admission.admission.target_challenge_digest.value ==
                         trusted.target_challenge_digest.value &&
                     admitted->admission_open_deadline == clock.value + std::chrono::seconds{2} &&
                     admitted->reply_deadline == clock.value + std::chrono::seconds{120} &&
                     admitted->admission.admission.admission_open_expires_at ==
                         admitted->admission_open_deadline &&
                     admitted->admission.admission.reply_expires_at == admitted->reply_deadline,
                 "reply binds root endpoint, verified card, target challenge, and "
                 "two deadlines") &&
           check(key_resolver.calls == 1U, "root enrollment resolves the displayed key") &&
           check(listener.observed_request_key == bytes("01010101010101010101010101010101"),
                 "root endpoint receives the root-generated request key") &&
           check(pin.has_value() && *pin == bytes("123456"), "root endpoint releases one pin") &&
           check(!repeated.has_value() && repeated.error() == privilege::Error::denied,
                 "second pin claim refuses");
}

[[nodiscard]] auto permits_pin_after_open_window_until_reply_deadline() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const privilege::SeatPopupAdmissionPolicy local_cap{
        .maximum_active = 1U,
        .maximum_tracked_requests = 1U,
        .admission_open_lifetime = std::chrono::seconds{2},
        .maximum_reply_lifetime = std::chrono::seconds{60},
    };
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver, local_cap);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    if (!admitted.has_value()) {
        return false;
    }
    clock.value += std::chrono::seconds{3};
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(admitted->admission_open_deadline == std::chrono::seconds{12} &&
                     admitted->reply_deadline == std::chrono::seconds{70},
                 "local reply cap stays separate from two-second card opening") &&
           check(pin.has_value() && *pin == bytes("123456"),
                 "pin after card opening window succeeds before reply deadline");
}

[[nodiscard]] auto target_lifetime_shortens_reply_deadline() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const privilege::SeatPopupAdmissionPolicy local_cap{
        .maximum_active = 1U,
        .maximum_tracked_requests = 1U,
        .admission_open_lifetime = std::chrono::seconds{2},
        .maximum_reply_lifetime = std::chrono::seconds{60},
    };
    auto short_target = verified();
    short_target.card.target_remaining_lifetime = std::chrono::seconds{30};
    verifier.result = short_target;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver, local_cap);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    return check(admitted.has_value() && admitted->reply_deadline == std::chrono::seconds{40},
                 "target remaining lifetime shortens the root reply deadline");
}

[[nodiscard]] auto setup_latency_cannot_extend_target_reply_lifetime() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    auto short_target = verified();
    short_target.card.target_remaining_lifetime = std::chrono::seconds{5};
    verifier.result = short_target;
    verifier.advance_clock = &clock;
    verifier.advance_by = std::chrono::seconds{3};
    listener.advance_clock = &clock;
    listener.advance_by = std::chrono::seconds{3};
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    return check(!admitted.has_value() && admitted.error() == privilege::Error::expired,
                 "verification and endpoint setup cannot extend target reply "
                 "lifetime") &&
           check(listener.calls == 1U && issuer.calls == 0U,
                 "expired target lifetime never produces a signed card") &&
           check(listener.destructions.load() == 1U,
                 "expired setup closes its root reply endpoint");
}

[[nodiscard]] auto lock_before_claim_closes_reply_endpoint() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value() || !(*service)->admit(request()).has_value()) {
        return false;
    }
    lock.value = privilege::SeatPopupLockState::locked;
    const auto denied = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    const auto repeated = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    return check(!denied.has_value() && denied.error() == privilege::Error::cancelled,
                 "lock before claim refuses the pin") &&
           check(!repeated.has_value() && repeated.error() == privilege::Error::denied,
                 "locked claim consumes the endpoint") &&
           check(listener.destructions.load() == 1U, "locked claim closes the root reply endpoint");
}

[[nodiscard]] auto refuses_lock_and_non_root_or_mutated_endpoint() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    lock.value = privilege::SeatPopupLockState::uncertain;
    const auto uncertain = (*service)->admit(request());
    lock.value = privilege::SeatPopupLockState::unlocked;
    lock.calls = 0U;
    lock.lock_after_first = true;
    const auto locked_after_verification = (*service)->admit(request());
    lock.lock_after_first = false;
    listener.result = privilege::RootPopupReplyIdentity{
        .abstract_socket_address = {std::byte{}, std::byte{'b'}},
        .uid = 1000U,
        .pid = 77,
        .start_identity = 88U,
    };
    const auto non_root = (*service)->admit(request());
    listener.result = privilege::RootPopupReplyIdentity{
        .abstract_socket_address =
            {
                std::byte{},
                std::byte{'r'},
                std::byte{'e'},
                std::byte{'p'},
                std::byte{'l'},
                std::byte{'y'},
            },
        .uid = 0U,
        .pid = 77,
        .start_identity = 88U,
    };
    issuer.mutate = true;
    const auto changed_issue = (*service)->admit(request());
    return check(!uncertain.has_value() && uncertain.error() == privilege::Error::cancelled &&
                     verifier.calls == 3U,
                 "unknown lock refuses before verification") &&
           check(!locked_after_verification.has_value() &&
                     locked_after_verification.error() == privilege::Error::cancelled,
                 "lock after verification refuses before listener") &&
           check(!non_root.has_value() && non_root.error() == privilege::Error::denied,
                 "non-root reply endpoint refuses") &&
           check(!changed_issue.has_value(), "issuer mutation refuses") &&
           check(!changed_issue.has_value() && changed_issue.error() == privilege::Error::denied,
                 "issuer mutation reports denial") &&
           check(listener.calls == 2U, "only safe attempts open root endpoint");
}

[[nodiscard]] auto expires_and_cancels_without_releasing_a_pin() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto input = request();
    const auto trusted = verified();
    const auto admitted = (*service)->admit(input);
    if (!admitted.has_value() || listener.returned == nullptr) {
        return false;
    }
    listener.returned->advance_clock = &clock;
    listener.returned->advance_by = std::chrono::seconds{121};
    const auto late =
        privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(**service, trusted.request_id);
    const auto cancelled = (*service)->cancel(trusted.request_id);
    const auto replay = (*service)->admit(input);
    return check(!late.has_value() && late.error() == privilege::Error::expired,
                 "deadline after endpoint receipt refuses pin") &&
           check(!cancelled.has_value() && cancelled.error() == privilege::Error::denied,
                 "consumed request cannot cancel again") &&
           check(replay.has_value(), "expired request tombstone permits a fresh admission");
}

[[nodiscard]] auto binds_selected_key_to_root_enrollment_and_reclaims_expired_state() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const privilege::SeatPopupAdmissionPolicy capacity_one{
        .maximum_active = 1U,
        .maximum_tracked_requests = 1U,
        .admission_open_lifetime = std::chrono::seconds{2},
        .maximum_reply_lifetime = std::chrono::seconds{120},
    };
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver, capacity_one);
    if (!service.has_value()) {
        return false;
    }
    auto invalid_key = verified();
    invalid_key.selected_key.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    verifier.result = invalid_key;
    const auto wrong_key = (*service)->admit(request());
    verifier.result = verified();
    const auto first = (*service)->admit(request());
    const auto blocked_replay = (*service)->admit(request());
    clock.value += std::chrono::seconds{121};
    const auto after_expiry = (*service)->admit(request());
    const unsigned int destroyed_after_expiry = listener.destructions.load();
    const auto cancelled = (*service)->cancel(verified().request_id);
    const auto blocked_cancelled_replay = (*service)->admit(request());
    clock.value += std::chrono::seconds{121};
    const auto after_tombstone_expiry = (*service)->admit(request());
    return check(!wrong_key.has_value() && wrong_key.error() == privilege::Error::denied,
                 "selected key must match root enrollment and displayed card") &&
           check(first.has_value() && !blocked_replay.has_value(),
                 "active request cannot replay before its deadline") &&
           check(after_expiry.has_value(), "expired endpoint frees active capacity") &&
           check(destroyed_after_expiry == 1U, "expired endpoint is released during pruning") &&
           check(cancelled.has_value() && !blocked_cancelled_replay.has_value(),
                 "cancelled request remains one-use through its deadline") &&
           check(after_tombstone_expiry.has_value(),
                 "expired request tombstone frees tracked capacity") &&
           check(key_resolver.calls >= 6U, "each admission checks root enrollment") &&
           check(listener.calls == 3U, "key and replay denials never open a root endpoint");
}

[[nodiscard]] auto reservation_capacity_blocks_concurrent_admission() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const privilege::SeatPopupAdmissionPolicy capacity_one{
        .maximum_active = 1U,
        .maximum_tracked_requests = 1U,
        .admission_open_lifetime = std::chrono::seconds{2},
        .maximum_reply_lifetime = std::chrono::seconds{120},
    };
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver, capacity_one);
    if (!service.has_value()) {
        return false;
    }
    auto alternate = verified();
    alternate.request_id.value = filled<16U>(std::byte{9});
    alternate.card.request_id = alternate.request_id;
    verifier.alternate = alternate;
    verifier.alternate_record = bytes("target-challenge-two");
    auto second_input = request();
    second_input.target_challenge_record = verifier.alternate_record;
    issuer.block_first_issue = true;
    privilege::Result<privilege::SeatPopupAdmissionReply> first_result{
        std::unexpected{privilege::Error::unavailable},
    };
    const auto first_input = request();
    auto *const service_ptr = service->get();
    std::thread first{[service_ptr, first_input, &first_result] {
        first_result = service_ptr->admit(first_input);
    }};
    issuer.wait_for_first_issue();
    const auto second_result = (*service)->admit(second_input);
    issuer.release_first_issue();
    first.join();
    return check(first_result.has_value(), "first reserved admission completes") &&
           check(!second_result.has_value() && second_result.error() == privilege::Error::denied,
                 "reservation consumes active and tracked capacity") &&
           check(listener.calls == 1U && issuer.calls == 1U,
                 "blocked concurrent admission opens no endpoint or signer");
}

[[nodiscard]] auto refuses_unavailable_root_request_key_before_opening_listener() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    nonces.fail = true;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    return check(!admitted.has_value() && admitted.error() == privilege::Error::unavailable,
                 "unavailable root randomness refuses admission") &&
           check(listener.calls == 0U && issuer.calls == 0U,
                 "missing root reply key never opens or signs a root endpoint");
}

[[nodiscard]] auto root_generates_request_key_independently_of_verifier() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    const auto pin = privilege::detail::SeatPopupAdmissionTestAccess::claim_pin(
        **service, verified().request_id);
    const auto expected = bytes("01010101010101010101010101010101");
    return check(admitted.has_value() && admitted->admission.admission.request_key == expected,
                 "root derives the reply key from its first fresh nonce") &&
           check(listener.observed_request_key == expected,
                 "root endpoint receives the root-generated reply key") &&
           check(pin.has_value() && *pin == bytes("123456"),
                 "generated reply key authorizes the one root endpoint claim") &&
           check(nonces.calls == 2U,
                 "root consumes separate fresh nonces for reply key and admission");
}

[[nodiscard]] auto refuses_reused_root_nonce_before_opening_listener() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    nonces.repeat = true;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    return check(!admitted.has_value() && admitted.error() == privilege::Error::unavailable,
                 "reused root entropy refuses both reply-key and admission purposes") &&
           check(nonces.calls == 2U && listener.calls == 0U && issuer.calls == 0U,
                 "reused root entropy is refused before opening or signing an endpoint");
}

[[nodiscard]] auto refuses_zero_reply_key_entropy_before_opening_listener() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    nonces.zero_reply_key_bytes = true;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    return check(!admitted.has_value() && admitted.error() == privilege::Error::unavailable,
                 "zero bytes selected for the reply key refuse admission") &&
           check(nonces.calls == 1U && listener.calls == 0U && issuer.calls == 0U,
                 "invalid reply-key entropy opens and signs no root endpoint");
}

[[nodiscard]] auto v4_admission_carries_key_set_and_labels() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    verifier.result = verified_v4();
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto admitted = (*service)->admit(request());
    const auto records =
        admitted.has_value()
            ? context_records(*admitted)
            : privilege::Result<ContextRecords>{std::unexpected{privilege::Error::denied}};
    const auto context = records.has_value()
                             ? (*service)->verifier_context(context_request(*records))
                             : privilege::Result<privilege::PopupVerifierContext>{
                                   std::unexpected{privilege::Error::denied}};
    const auto trusted = verified_v4();
    return check(admitted.has_value(), "v4 verified admission is admitted") &&
           check(issuer.seen.selected_key.value == trusted.card.key_fingerprint.value &&
                     issuer.seen.selected_key.value.size() == 50U,
                 "signed PUA carries the 50-byte key-set fingerprint") &&
           check(records.has_value() && records->card_record.size() > 4U &&
                     records->card_record[3] == std::byte{2},
                 "v4 card record is PUC 2") &&
           check(context.has_value() && context->selected_key_label.empty() &&
                     context->allowed_key_labels == trusted.card.allowed_key_labels &&
                     context->selected_key_fingerprint.value == trusted.card.key_fingerprint.value,
                 "v4 verifier context carries the label list and set fingerprint");
}

[[nodiscard]] auto v4_policy_label_with_bad_charset_refuses_admission() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    auto bad_label = verified_v4();
    bad_label.card.allowed_key_labels.front() = bytes("04.06");
    verifier.result = bad_label;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto refused = (*service)->admit(request());
    return check(!refused.has_value() && refused.error() == privilege::Error::denied,
                 "a 04.06 policy label refuses the admission") &&
           check(listener.calls == 0U && issuer.calls == 0U,
                 "a bad label refuses before the card opens");
}

[[nodiscard]] auto v4_admission_refuses_card_that_does_not_match_the_verified_list() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    FixtureKeyResolver key_resolver;
    const auto service =
        make_service(verifier, lock, clock, nonces, listener, issuer, key_resolver);
    if (!service.has_value()) {
        return false;
    }
    const auto refuses = [&](const privilege::VerifiedSeatPopupAdmission &value) {
        verifier.result = value;
        const auto result = (*service)->admit(request());
        return !result.has_value() && result.error() == privilege::Error::denied;
    };
    auto reordered_labels = verified_v4();
    std::swap(reordered_labels.card.allowed_key_labels.front(),
              reordered_labels.card.allowed_key_labels.back());
    auto other_list = verified_v4();
    other_list.allowed_keys.pop_back();
    auto single_key_field = verified_v4();
    single_key_field.card.key_fingerprint = single_key_field.allowed_keys.front();
    single_key_field.selected_key = single_key_field.card.key_fingerprint;
    auto pua_key = verified_v4();
    pua_key.selected_key = pua_key.allowed_keys.front();
    auto v2_with_list = verified();
    v2_with_list.allowed_keys = verified_v4().allowed_keys;
    return check(refuses(reordered_labels), "labels out of list order refuse") &&
           check(refuses(other_list),
                 "a card whose labels differ from the verified list refuses") &&
           check(refuses(single_key_field), "a v4 card naming one key refuses") &&
           check(refuses(pua_key), "a PUA key other than the set fingerprint refuses") &&
           check(refuses(v2_with_list), "a v2 card beside a verified list refuses") &&
           check(listener.calls == 0U, "no mismatched v4 card opens a reply endpoint");
}

} // namespace

auto main() -> int {
    const bool verifier_context = returns_one_exact_verifier_context_without_consuming_pin();
    const bool concurrent_context = concurrent_context_lookups_issue_exactly_once();
    const bool changed_context = rejects_changed_raw_context_without_consuming_valid_context();
    const bool context_expiry = context_open_expiry_closes_pending_reply();
    const bool locked_context = locked_seat_revokes_pending_context_and_reply();
    const bool uncertain_context = uncertain_seat_revokes_pending_context_and_reply();
    const bool admitted = admits_one_root_bound_endpoint_and_claims_once();
    const bool open_and_reply_deadlines = permits_pin_after_open_window_until_reply_deadline();
    const bool target_shortens_reply = target_lifetime_shortens_reply_deadline();
    const bool setup_latency = setup_latency_cannot_extend_target_reply_lifetime();
    const bool lock_closes_reply = lock_before_claim_closes_reply_endpoint();
    const bool refused = refuses_lock_and_non_root_or_mutated_endpoint();
    const bool expired = expires_and_cancels_without_releasing_a_pin();
    const bool bindings_and_reclamation =
        binds_selected_key_to_root_enrollment_and_reclaims_expired_state();
    const bool reservation_capacity = reservation_capacity_blocks_concurrent_admission();
    const bool request_key = refuses_unavailable_root_request_key_before_opening_listener();
    const bool root_request_key = root_generates_request_key_independently_of_verifier();
    const bool reused_root_nonce = refuses_reused_root_nonce_before_opening_listener();
    const bool zero_reply_key_entropy = refuses_zero_reply_key_entropy_before_opening_listener();
    const bool v4_admission = v4_admission_carries_key_set_and_labels();
    const bool v4_bad_label = v4_policy_label_with_bad_charset_refuses_admission();
    const bool v4_mismatch = v4_admission_refuses_card_that_does_not_match_the_verified_list();
    return verifier_context && concurrent_context && changed_context && context_expiry &&
                   locked_context && uncertain_context && admitted && open_and_reply_deadlines &&
                   target_shortens_reply && setup_latency && lock_closes_reply && refused &&
                   expired && bindings_and_reclamation && reservation_capacity && request_key &&
                   root_request_key && reused_root_nonce && zero_reply_key_entropy &&
                   v4_admission && v4_bad_label && v4_mismatch
               ? 0
               : 1;
}
