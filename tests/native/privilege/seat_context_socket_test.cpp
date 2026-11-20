#include "protocol_v4_vectors.hpp"
#include "seat_context_socket.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <expected>
#include <filesystem>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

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
        .allowed_key_labels = {},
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

// The v4 context for the same request: no selected label, the listed labels in challenge order,
// and the protocol-v4.json key-set fingerprint as its key.
[[nodiscard]] auto v4_expectation() -> privilege::PopupVerifierContext {
    auto result = expectation();
    result.selected_key_label = {};
    result.allowed_key_labels = {bytes("0406"), bytes("0407")};
    result.selected_key_fingerprint.value =
        bytes("SHA256:8IgzCJDZBBDrOI47fxzdSRuueyfmy8iLZxGg+FSuGos");
    return result;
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
    const auto encoded = privilege::encode_verifier_context_request({
        .admission_record = admission,
        .signature = signature,
        .card_record = card,
    });
    if (!encoded.has_value()) {
        return check(false, "request encodes");
    }
    const auto decoded = privilege::decode_verifier_context_request(*encoded);
    return check(decoded.has_value(), "request decodes") &&
           check(decoded->admission_record == admission, "request preserves PUA") &&
           check(decoded->signature == signature, "request preserves signature") &&
           check(decoded->card_record == card, "request preserves PUC") &&
           check(privilege::encode_verifier_context_request({
                                                                .admission_record = {},
                                                                .signature = signature,
                                                                .card_record = card,
                                                            })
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
    auto touch = expected;
    touch.selected_key_label = bytes("0406-touch");
    auto unrecognized = expected;
    unrecognized.selected_key_label = bytes("0409 ");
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
                 "response reply identity") &&
           check(privilege::encode_verifier_context_response(touch).has_value(),
                 "touch response key label encodes") &&
           check(!privilege::encode_verifier_context_response(unrecognized).has_value(),
                 "response key label with a space is refused");
}

[[nodiscard]] auto pvcr1_unchanged() -> bool {
    constexpr std::string_view v1_golden{
        "5056435201010101010101010101010101010101010000000b726571756573742d6b65790202020202020202"
        "0202020202020202020202020202020202020202020202020000000a62726f6b65722d6b6579030303030303"
        "030303030303030303030303030303030303030303030303030300000008736561742d6b6579000000043034"
        "30365348413235363a4141414141414141414141414141414141414141414141414141414141414141414141"
        "414141414141414100000006007265706c7900000000000000000000002a0000000000000063"};
    const auto encoded = privilege::encode_verifier_context_response(expectation());
    const auto decoded = encoded.has_value()
                             ? privilege::decode_verifier_context_response(*encoded)
                             : privilege::Result<privilege::PopupVerifierContext>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(encoded.has_value() && privilege::test_vectors::hex(*encoded) == v1_golden,
                 "PVCR 0x01 bytes are unchanged") &&
           check(decoded.has_value() && decoded->allowed_key_labels.empty() &&
                     decoded->selected_key_label == bytes("0406"),
                 "PVCR 0x01 decodes with no label list");
}

[[nodiscard]] auto pvcr1_0408_round_trip() -> bool {
    auto expected = expectation();
    expected.selected_key_label = bytes("0408");
    const auto encoded = privilege::encode_verifier_context_response(expected);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_verifier_context_response(*encoded)
                             : privilege::Result<privilege::PopupVerifierContext>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(encoded.has_value(), "PVCR 0x01 accepts enrolled label 0408") &&
           check(decoded.has_value() && decoded->allowed_key_labels.empty() &&
                     decoded->selected_key_label == bytes("0408") &&
                     decoded->selected_key_fingerprint.value ==
                         expected.selected_key_fingerprint.value,
                 "PVCR 0x01 round-trips enrolled label 0408");
}

[[nodiscard]] auto pvcr2_round_trip_empty_label_and_list() -> bool {
    const auto vectors = privilege::test_vectors::load_record_vectors("verifier_context_v2");
    const auto expected = v4_expectation();
    const auto encoded = privilege::encode_verifier_context_response(expected);
    if (!vectors.has_value() || !encoded.has_value()) {
        return check(false, "verifier_context_v2 vectors load and the v4 context encodes");
    }
    const auto decoded = privilege::decode_verifier_context_response(*encoded);
    auto label_beside_list = v4_expectation();
    label_beside_list.selected_key_label = bytes("0406");
    auto duplicate = v4_expectation();
    duplicate.allowed_key_labels.back() = bytes("0406");
    // A selected-label length of 1 with no label byte would otherwise read the count as the
    // label and then parse the rest as a valid list.
    constexpr std::size_t selected_length_offset{
        5U + 16U + 4U + 11U + 32U + 4U + 10U + 32U + 4U + 8U + 3U,
    };
    auto selected_length_one = *encoded;
    selected_length_one.at(selected_length_offset) = std::byte{1};
    return check(*encoded == vectors->golden, "PVCR 0x02 matches verifier_context_v2 golden") &&
           check(!privilege::decode_verifier_context_response(selected_length_one).has_value(),
                 "a nonzero selected-label length refuses") &&
           check(decoded.has_value() && decoded->selected_key_label.empty() &&
                     decoded->allowed_key_labels == expected.allowed_key_labels &&
                     decoded->selected_key_fingerprint.value ==
                         expected.selected_key_fingerprint.value &&
                     decoded->request_key == expected.request_key &&
                     decoded->reply_receiver.pid == expected.reply_receiver.pid,
                 "PVCR 0x02 round-trips an empty label and the list") &&
           check(!privilege::encode_verifier_context_response(label_beside_list).has_value(),
                 "a selected label beside a list refuses") &&
           check(!privilege::encode_verifier_context_response(duplicate).has_value(),
                 "a duplicate label refuses");
}

[[nodiscard]] auto pvcr2_negative_vectors_refuse() -> bool {
    const auto vectors = privilege::test_vectors::load_record_vectors("verifier_context_v2");
    if (!vectors.has_value() || vectors->negatives.size() != 8U) {
        return check(false, "verifier_context_v2 has eight negative vectors");
    }
    if (!check(privilege::decode_verifier_context_response(vectors->golden).has_value(),
               "golden PVCR 0x02 decodes")) {
        return false;
    }
    bool refused{true};
    for (const auto &negative : vectors->negatives) {
        refused = check(!privilege::decode_verifier_context_response(negative.frame).has_value(),
                        "PVCR 0x02 negative vector refuses: " + negative.name) &&
                  refused;
    }
    return refused;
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
    const auto packet = privilege::encode_verifier_context_request({
        .admission_record = admission,
        .signature = signature,
        .card_record = card,
    });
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
    // The SOCK_SEQPACKET endpoints are already connected. This lets the root side
    // accept first and wait for a later first packet rather than rejecting an
    // EAGAIN receive.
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

[[nodiscard]] auto saturated_flood_preserves_ready_verifier() -> bool {
    const std::filesystem::path directory =
        std::filesystem::path{"/tmp"} /
        ("omarchy-seat-context-starvation-" + std::to_string(::getpid()));
    std::error_code created;
    const bool directory_created = std::filesystem::create_directory(directory, created);
    const uid_t uid = ::getuid();
    if (!directory_created || created || uid == 0U ||
        uid > std::numeric_limits<privilege::UserId>::max()) {
        return check(false, "context starvation directory opens");
    }
    const std::filesystem::path path = directory / "context.sock";
    Lookup lookup;
    const privilege::RootPopupReplyIdentity identity{
        .abstract_socket_address = lookup.value.reply_receiver.abstract_socket_address,
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = 99U,
    };
    lookup.value.reply_receiver = identity;
    auto listener = privilege::SeatContextSocket::create_for_testing(
        path, static_cast<privilege::UserId>(uid), identity, lookup);
    if (!listener.has_value()) {
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "context starvation listener creates");
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string &native = path.native();
    if (native.size() >= sizeof(address.sun_path)) {
        (*listener).reset();
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "context starvation address fits");
    }
    // INVARIANT: native has been checked to fit the zero-initialized sun_path.
    std::memcpy(address.sun_path, native.data(), native.size());
    // INVARIANT: sockaddr_un begins with sa_family_t and is fully initialized.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    std::array<int, 16U> incomplete_clients{};
    incomplete_clients.fill(-1);
    const int ready = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    bool incomplete_connected = true;
    for (std::size_t index{}; index < 8U; ++index) {
        int &client = incomplete_clients[index];
        client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        incomplete_connected = incomplete_connected && client >= 0 &&
                               ::connect(client, socket_address, sizeof(address)) == 0;
    }
    const privilege::Bytes admission = bytes("PUA\x01record");
    const privilege::Bytes signature = bytes("signature");
    const privilege::Bytes card = bytes("PUC\x01record");
    const auto request = privilege::encode_verifier_context_request({
        .admission_record = admission,
        .signature = signature,
        .card_record = card,
    });
    const auto first_progress = (*listener)->progress();
    for (std::size_t index{8U}; index < incomplete_clients.size(); ++index) {
        int &client = incomplete_clients[index];
        client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        incomplete_connected = incomplete_connected && client >= 0 &&
                               ::connect(client, socket_address, sizeof(address)) == 0;
    }
    const auto second_progress = (*listener)->progress();
    const bool ready_connected =
        ready >= 0 && ::connect(ready, socket_address, sizeof(address)) == 0;
    const bool ready_sent = request.has_value() && ready_connected &&
                            ::send(ready, request->data(), request->size(), MSG_NOSIGNAL) ==
                                static_cast<ssize_t>(request->size());
    const auto full_progress = (*listener)->progress();
    if (incomplete_clients[0] >= 0) {
        static_cast<void>(::close(incomplete_clients[0]));
        incomplete_clients[0] = -1;
    }
    const auto vacancy_progress = (*listener)->progress();
    const auto ready_progress = (*listener)->progress();
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> response{};
    const ssize_t response_size = ::recv(ready, response.data(), response.size(), MSG_DONTWAIT);
    for (const int client : incomplete_clients) {
        if (client >= 0) {
            static_cast<void>(::close(client));
        }
    }
    if (ready >= 0) {
        static_cast<void>(::close(ready));
    }
    (*listener).reset();
    const bool removed = !std::filesystem::exists(path) && ::rmdir(directory.c_str()) == 0;
    return check(incomplete_connected, "incomplete verifier flood connects") &&
           check(first_progress.has_value() && second_progress.has_value(),
                 "verifier flood fills the pending-client limit") &&
           check(ready_connected && ready_sent, "ready verifier connects and sends") &&
           check(full_progress.has_value(), "full verifier listener retains queued ready peer") &&
           check(vacancy_progress.has_value() && ready_progress.has_value() && response_size > 0,
                 "ready verifier progresses after one vacancy within two listener ticks") &&
           check(privilege::decode_verifier_context_response(
                     std::span<const std::byte>{response.data(),
                                                static_cast<std::size_t>(response_size)})
                     .has_value(),
                 "ready verifier receives canonical response") &&
           check(lookup.calls == 1U, "only ready verifier reaches lookup") &&
           check(removed, "context starvation listener path cleans up");
}

[[nodiscard]] auto forked_process_cannot_progress_listener() -> bool {
    const std::filesystem::path directory =
        std::filesystem::path{"/tmp"} / ("omarchy-seat-context-fork-" + std::to_string(::getpid()));
    std::error_code created;
    const uid_t uid = ::getuid();
    if (!std::filesystem::create_directory(directory, created) || created || uid == 0U ||
        uid > std::numeric_limits<privilege::UserId>::max()) {
        return check(false, "fork test setup");
    }
    Lookup lookup;
    const privilege::RootPopupReplyIdentity identity{
        .abstract_socket_address = lookup.value.reply_receiver.abstract_socket_address,
        .uid = 0U,
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = 99U,
    };
    lookup.value.reply_receiver = identity;
    auto listener = privilege::SeatContextSocket::create_for_testing(
        directory / "context.sock", static_cast<privilege::UserId>(uid), identity, lookup);
    if (!listener.has_value()) {
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "fork listener creates");
    }
    const auto child = ::fork();
    if (child == 0) {
        _exit((*listener)->progress().has_value() ? 1 : 0);
    }
    int status{};
    const bool reaped = child > 0 && ::waitpid(child, &status, 0) == child;
    (*listener).reset();
    static_cast<void>(::rmdir(directory.c_str()));
    return check(reaped && status == 0, "forked process is denied before it accepts");
}

} // namespace

auto main() -> int {
    return request_round_trip_is_canonical() && response_round_trip_contains_full_expectation() &&
                   malformed_and_oversized_packets_are_refused() &&
                   live_kernel_peer_and_one_lookup_are_required() &&
                   wrong_kernel_peer_is_refused_before_lookup() &&
                   saturated_flood_preserves_ready_verifier() &&
                   forked_process_cannot_progress_listener() && pvcr1_unchanged() &&
                   pvcr1_0408_round_trip() && pvcr2_round_trip_empty_label_and_list() &&
                   pvcr2_negative_vectors_refuse()
               ? 0
               : 1;
}
