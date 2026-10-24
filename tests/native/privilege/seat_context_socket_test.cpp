#include "seat_context_socket.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto request_id() -> privilege::RequestId {
    privilege::RequestId result{};
    result.value.fill(std::byte{1});
    return result;
}

[[nodiscard]] auto expectation() -> privilege::PopupVerifierContext {
    return {
        .request_id = request_id(),
        .request_key = bytes("request-key"),
        .target_challenge_digest = {.value = privilege::Bytes(32U, std::byte{2})},
        .issuer_broker = {.pinned_key = bytes("broker-key")},
        .issuer_boot_identity = {.value = privilege::Bytes(32U, std::byte{3})},
        .approval_seat = {.pinned_key = bytes("seat-key")},
        .selected_key_label = bytes("0406"),
        .selected_key_fingerprint =
            {
                .value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            },
        .reply_receiver =
            {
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
                .pid = 42,
                .start_identity = 99U,
            },
    };
}

class Lookup final : public privilege::detail::VerifierContextLookup {
  public:
    [[nodiscard]] auto verifier_context(const privilege::PopupVerifierContextRequest &request)
        -> privilege::Result<privilege::PopupVerifierContext> override {
        ++calls;
        seen_admission =
            privilege::Bytes(request.admission_record.begin(), request.admission_record.end());
        seen_signature = privilege::Bytes(request.signature.begin(), request.signature.end());
        seen_card = privilege::Bytes(request.card_record.begin(), request.card_record.end());
        return value;
    }

    privilege::PopupVerifierContext value{expectation()};
    unsigned int calls{};
    privilege::Bytes seen_admission;
    privilege::Bytes seen_signature;
    privilege::Bytes seen_card;
};

[[nodiscard]] auto request_round_trip_is_canonical() -> bool {
    const privilege::Bytes admission = bytes("PUA\x01record");
    const privilege::Bytes signature = bytes("signature");
    const privilege::Bytes card = bytes("PUC\x01record");
    const auto encoded = privilege::encode_verifier_context_request(
        {.admission_record = admission, .signature = signature, .card_record = card});
    if (!encoded.has_value()) {
        return check(false, "request encodes");
    }
    const auto decoded = privilege::decode_verifier_context_request(*encoded);
    return check(decoded.has_value(), "request decodes") &&
           check(decoded->admission_record == admission, "request preserves PUA") &&
           check(decoded->signature == signature, "request preserves signature") &&
           check(decoded->card_record == card, "request preserves PUC") &&
           check(privilege::encode_verifier_context_request(
                     {.admission_record = {}, .signature = signature, .card_record = card})
                         .error() == privilege::Error::invalid_input,
                 "empty PUA is refused");
}

[[nodiscard]] auto response_round_trip_contains_full_expectation() -> bool {
    const privilege::PopupVerifierContext expected = expectation();
    const auto encoded = privilege::encode_verifier_context_response(expected);
    if (!encoded.has_value()) {
        return check(false, "response encodes");
    }
    const auto decoded = privilege::decode_verifier_context_response(*encoded);
    return check(decoded.has_value(), "response decodes") &&
           check(decoded->request_id.value == expected.request_id.value, "response request ID") &&
           check(decoded->request_key == expected.request_key, "response request key") &&
           check(decoded->target_challenge_digest.value == expected.target_challenge_digest.value,
                 "response challenge digest") &&
           check(decoded->issuer_broker.pinned_key == expected.issuer_broker.pinned_key,
                 "response broker") &&
           check(decoded->issuer_boot_identity.value == expected.issuer_boot_identity.value,
                 "response boot") &&
           check(decoded->approval_seat.pinned_key == expected.approval_seat.pinned_key,
                 "response seat") &&
           check(decoded->selected_key_label == expected.selected_key_label,
                 "response key label") &&
           check(decoded->selected_key_fingerprint.value == expected.selected_key_fingerprint.value,
                 "response key fingerprint") &&
           check(decoded->reply_receiver.abstract_socket_address ==
                     expected.reply_receiver.abstract_socket_address,
                 "response reply address") &&
           check(decoded->reply_receiver.uid == expected.reply_receiver.uid &&
                     decoded->reply_receiver.pid == expected.reply_receiver.pid &&
                     decoded->reply_receiver.start_identity ==
                         expected.reply_receiver.start_identity,
                 "response reply identity");
}

[[nodiscard]] auto malformed_and_oversized_packets_are_refused() -> bool {
    const privilege::Bytes malformed{
        std::byte{'P'}, std::byte{'V'}, std::byte{'C'}, std::byte{'Q'}, std::byte{1}, std::byte{0},
    };
    const privilege::Bytes oversized(privilege::Limits::maximum_frame_bytes + 1U, std::byte{1});
    return check(!privilege::decode_verifier_context_request(malformed).has_value(),
                 "truncated request is refused") &&
           check(!privilege::decode_verifier_context_request(oversized).has_value(),
                 "oversized request is refused") &&
           check(!privilege::decode_verifier_context_response(malformed).has_value(),
                 "wrong response magic is refused");
}

[[nodiscard]] auto live_kernel_peer_and_one_lookup_are_required() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return check(false, "socket pair opens");
    }
    const privilege::Bytes admission = bytes("PUA\x01record");
    const privilege::Bytes signature = bytes("signature");
    const privilege::Bytes card = bytes("PUC\x01record");
    const auto packet = privilege::encode_verifier_context_request(
        {.admission_record = admission, .signature = signature, .card_record = card});
    if (!packet.has_value()) {
        (void)::close(pair[0]);
        (void)::close(pair[1]);
        return check(false, "context request encodes");
    }
    const auto uid = ::getuid();
    const auto expected_uid = static_cast<privilege::UserId>(uid);
    Lookup lookup;
    const privilege::RootPopupReplyIdentity server_identity{
        .abstract_socket_address = lookup.value.reply_receiver.abstract_socket_address,
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = 1U,
    };
    lookup.value.reply_receiver = server_identity;
    std::optional<privilege::Result<void>> handled;
    std::thread server{
        [server_descriptor = pair[1], expected_uid, server_identity, &lookup, &handled] {
            handled = privilege::detail::serve_verifier_context_connection_for_test(
                server_descriptor, expected_uid, server_identity, lookup);
        }};
    // The SOCK_SEQPACKET endpoints are already connected. This lets the root side accept first
    // and wait for a later first packet rather than rejecting an EAGAIN receive.
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const auto sent = ::send(pair[0], packet->data(), packet->size(), 0);
    server.join();
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> response{};
    const auto count = ::recv(pair[0], response.data(), response.size(), MSG_DONTWAIT);
    const bool closed_first = ::close(pair[0]) == 0;
    const bool closed_second = ::close(pair[1]) == 0;
    return check(std::cmp_equal(sent, packet->size()), "context request sends") &&
           check(handled.has_value() && handled->has_value(), "actual kernel peer is accepted") &&
           check(lookup.calls == 1U, "one service lookup") &&
           check(lookup.seen_admission == admission && lookup.seen_signature == signature &&
                     lookup.seen_card == card,
                 "lookup receives exact envelope") &&
           check(count > 0 && privilege::decode_verifier_context_response(
                                  std::span<const std::byte>{response.data(),
                                                             static_cast<std::size_t>(count)})
                                  .has_value(),
                 "canonical response returns") &&
           check(closed_first && closed_second, "test sockets close");
}

[[nodiscard]] auto wrong_kernel_peer_is_refused_before_lookup() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return check(false, "wrong-peer socket pair opens");
    }
    const auto uid = ::getuid();
    if (uid == std::numeric_limits<privilege::UserId>::max()) {
        (void)::close(pair[0]);
        (void)::close(pair[1]);
        return check(false, "test UID has a usable mismatch");
    }
    Lookup lookup;
    const privilege::RootPopupReplyIdentity server_identity{
        .abstract_socket_address = lookup.value.reply_receiver.abstract_socket_address,
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = 1U,
    };
    const auto handled = privilege::detail::serve_verifier_context_connection_for_test(
        pair[1], static_cast<privilege::UserId>(uid + 1U), server_identity, lookup);
    const bool closed_first = ::close(pair[0]) == 0;
    const bool closed_second = ::close(pair[1]) == 0;
    return check(!handled.has_value() && handled.error() == privilege::Error::denied,
                 "wrong kernel UID is refused") &&
           check(lookup.calls == 0U, "wrong peer cannot reach service") &&
           check(closed_first && closed_second, "wrong-peer sockets close");
}

} // namespace

auto main() -> int {
    return request_round_trip_is_canonical() && response_round_trip_contains_full_expectation() &&
                   malformed_and_oversized_packets_are_refused() &&
                   live_kernel_peer_and_one_lookup_are_required() &&
                   wrong_kernel_peer_is_refused_before_lookup()
               ? 0
               : 1;
}
