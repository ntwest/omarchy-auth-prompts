#include "seat_popup_service.hpp"

#include "popup_admission.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <utility>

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
    result.request_key = bytes("0123456789abcdef0123456789abcdef");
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
    result.selected_key.value = bytes("selected-key-fingerprint");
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
        if (result.has_value()) {
            return *result;
        }
        return std::unexpected{result.error()};
    }

    privilege::Result<privilege::VerifiedSeatPopupAdmission> result{verified()};
    privilege::SeatPopupAdmissionRequest seen{};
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

class FixtureNonces final : public privilege::SeatPopupNonceSource {
  public:
    [[nodiscard]] auto next() -> privilege::Result<privilege::Nonce> override {
        ++calls;
        privilege::Nonce result{};
        result.value = filled<32U>(std::byte{static_cast<unsigned char>(calls)});
        return result;
    }

    unsigned int calls{};
};

class FixtureEndpoint final : public privilege::RootPopupReplyEndpoint {
  public:
    explicit FixtureEndpoint(privilege::RootPopupReplyIdentity identity)
        : identity_{std::move(identity)} {}

    [[nodiscard]] auto identity() const -> const privilege::RootPopupReplyIdentity & override {
        return identity_;
    }
    [[nodiscard]] auto receive_pin(const privilege::RequestId &request_id,
                                   const privilege::Nonce &nonce,
                                   const std::chrono::nanoseconds deadline)
        -> privilege::Result<privilege::Bytes> override {
        ++calls;
        seen_request = request_id;
        seen_nonce = nonce;
        seen_deadline = deadline;
        if (advance_clock != nullptr) {
            advance_clock->value += advance_by;
        }
        return pin;
    }

    privilege::RootPopupReplyIdentity identity_;
    privilege::Bytes pin{bytes("123456")};
    privilege::RequestId seen_request{};
    privilege::Nonce seen_nonce{};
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
        endpoint = std::make_unique<FixtureEndpoint>(*result);
        returned = endpoint.get();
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
    unsigned int calls{};
};

class FixtureIssuer final : public privilege::PopupAdmissionIssuer {
  public:
    [[nodiscard]] auto issue(const privilege::PopupAdmission &admission)
        -> privilege::Result<privilege::SignedPopupAdmission> override {
        ++calls;
        seen = admission;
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
};

[[nodiscard]] auto make_service(FixtureVerifier &verifier, FixtureLock &lock, FixtureClock &clock,
                                FixtureNonces &nonces, FixtureListener &listener,
                                FixtureIssuer &issuer)
    -> privilege::Result<std::unique_ptr<privilege::SeatPopupAdmissionService>> {
    return privilege::SeatPopupAdmissionService::create(
        {.maximum_active = 2U, .maximum_tracked_requests = 4U, .lifetime = std::chrono::seconds{2}},
        verifier, lock, clock, nonces, listener, issuer);
}

[[nodiscard]] auto admits_one_root_bound_endpoint_and_claims_once() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    const auto service = make_service(verifier, lock, clock, nonces, listener, issuer);
    if (!service.has_value()) {
        return false;
    }
    const auto input = request();
    const auto trusted = verified();
    const auto admitted = (*service)->admit(input);
    if (!admitted.has_value() || listener.returned == nullptr) {
        return false;
    }
    const auto pin = (*service)->claim_pin(trusted.request_id);
    const auto repeated = (*service)->claim_pin(trusted.request_id);
    return check(verifier.calls == 1U && verifier.seen.route_id.value == input.route_id.value &&
                     verifier.seen.target_challenge_record == input.target_challenge_record &&
                     verifier.seen.origin_proof_record == input.origin_proof_record,
                 "verifier receives exact route and challenge") &&
           check(listener.calls == 1U && listener.seen_request.value == trusted.request_id.value,
                 "root listener opens for exact request") &&
           check(admitted->card.argv == trusted.card.argv &&
                     admitted->admission.admission.reply_server_uid == 0U &&
                     admitted->admission.admission.reply_server_pid == 77,
                 "reply binds root endpoint and verified card") &&
           check(pin.has_value() && *pin == bytes("123456"), "root endpoint releases one pin") &&
           check(listener.returned->calls == 1U &&
                     listener.returned->seen_nonce.value ==
                         admitted->admission.admission.one_use_nonce.value,
                 "claim binds exact signed nonce") &&
           check(!repeated.has_value() && repeated.error() == privilege::Error::denied,
                 "second pin claim refuses");
}

[[nodiscard]] auto refuses_lock_and_non_root_or_mutated_endpoint() -> bool {
    FixtureVerifier verifier;
    FixtureLock lock;
    FixtureClock clock;
    FixtureNonces nonces;
    FixtureListener listener;
    FixtureIssuer issuer;
    const auto service = make_service(verifier, lock, clock, nonces, listener, issuer);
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
    const auto service = make_service(verifier, lock, clock, nonces, listener, issuer);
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
    listener.returned->advance_by = std::chrono::seconds{3};
    const auto late = (*service)->claim_pin(trusted.request_id);
    const auto cancelled = (*service)->cancel(trusted.request_id);
    const auto replay = (*service)->admit(input);
    return check(!late.has_value() && late.error() == privilege::Error::expired,
                 "deadline after endpoint receipt refuses pin") &&
           check(!cancelled.has_value() && cancelled.error() == privilege::Error::denied,
                 "consumed request cannot cancel again") &&
           check(!replay.has_value() && replay.error() == privilege::Error::denied,
                 "tracked request never reopens after expiry");
}

} // namespace

auto main() -> int {
    const bool admitted = admits_one_root_bound_endpoint_and_claims_once();
    const bool refused = refuses_lock_and_non_root_or_mutated_endpoint();
    const bool expired = expires_and_cancels_without_releasing_a_pin();
    return admitted && refused && expired ? 0 : 1;
}
