#include "root_popup_reply_endpoint.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <iostream>
#include <optional>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
auto append_hex(privilege::Bytes &output, const std::array<std::byte, Size> &value) -> void {
    constexpr std::string_view digits{"0123456789abcdef"};
    for (const std::byte item : value) {
        const auto byte = std::to_integer<unsigned char>(item);
        output.push_back(static_cast<std::byte>(static_cast<unsigned char>(digits[byte >> 4U])));
        output.push_back(static_cast<std::byte>(static_cast<unsigned char>(digits[byte & 0x0fU])));
    }
}

[[nodiscard]] auto request_id() -> privilege::RequestId {
    privilege::RequestId result{};
    result.value.fill(std::byte{1});
    return result;
}

[[nodiscard]] auto request_key() -> privilege::Bytes {
    privilege::Bytes result(32U, std::byte{'2'});
    return result;
}

[[nodiscard]] auto frame(const char action, const privilege::RequestId &request,
                         const privilege::ByteView value, const std::string_view pin = {})
    -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(97U + pin.size());
    result.push_back(static_cast<std::byte>(static_cast<unsigned char>(action)));
    append_hex(result, request.value);
    result.insert(result.end(), value.begin(), value.end());
    for (const char character : pin) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto decoder_accepts_exact_bound_reply() -> bool {
    const auto request = request_id();
    const auto value = request_key();
    const auto decoded = privilege::decode_root_popup_reply_frame(
        frame('A', request, value, "2468"), request, value);
    if (!decoded.has_value() || !decoded->has_value()) {
        return check(false, "approve is accepted");
    }
    const std::optional<privilege::Bytes> &approved = *decoded;
    const privilege::Bytes &received = *approved;
    const privilege::Bytes expected{
        std::byte{'2'},
        std::byte{'4'},
        std::byte{'6'},
        std::byte{'8'},
    };
    return check(received == expected, "approve preserves PIN bytes");
}

[[nodiscard]] auto decoder_accepts_exact_bound_cancel() -> bool {
    const auto request = request_id();
    const auto value = request_key();
    const auto decoded =
        privilege::decode_root_popup_reply_frame(frame('C', request, value), request, value);
    return check(decoded.has_value() && !decoded->has_value(), "cancel is accepted");
}

[[nodiscard]] auto decoder_refuses_mismatches_and_malformed_pin() -> bool {
    const auto request = request_id();
    const auto value = request_key();
    auto wrong_request = request;
    wrong_request.value.front() = std::byte{3};
    auto wrong_key = value;
    wrong_key.back() = std::byte{4};
    return check(!privilege::decode_root_popup_reply_frame(frame('A', wrong_request, value, "1"),
                                                           request, value)
                      .has_value(),
                 "request mismatch is refused") &&
           check(!privilege::decode_root_popup_reply_frame(frame('A', request, wrong_key, "1"),
                                                           request, value)
                      .has_value(),
                 "request-key mismatch is refused") &&
           check(
               !privilege::decode_root_popup_reply_frame(frame('A', request, value), request, value)
                    .has_value(),
               "empty approve is refused") &&
           check(!privilege::decode_root_popup_reply_frame(frame('C', request, value, "1"), request,
                                                           value)
                      .has_value(),
                 "cancel payload is refused") &&
           check(!privilege::decode_root_popup_reply_frame(frame('A', request, value, "1\n"),
                                                           request, value)
                      .has_value(),
                 "line break PIN is refused");
}

[[nodiscard]] auto listener_refuses_unprivileged_or_root_popup_uid() -> bool {
    const auto unprivileged = privilege::RootPopupReplySocketListener::create(1'000U);
    const auto root_peer = privilege::RootPopupReplySocketListener::create(0U);
    return check(!unprivileged.has_value(), "unprivileged process cannot create root listener") &&
           check(!root_peer.has_value(), "root is never an eligible popup peer");
}

[[nodiscard]] auto connected_peer_without_a_frame_expires() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return check(false, "test socket pair opens");
    }
    const auto deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
                              std::chrono::steady_clock::now().time_since_epoch()) +
                          std::chrono::milliseconds{1};
    const auto result = privilege::detail::wait_for_popup_reply(pair[0], deadline);
    const bool closed = ::close(pair[0]) == 0 && ::close(pair[1]) == 0;
    return check(!result.has_value() && result.error() == privilege::Error::expired,
                 "connected peer without a frame expires") &&
           check(closed, "test sockets close");
}

} // namespace

auto main() -> int {
    return decoder_accepts_exact_bound_reply() && decoder_accepts_exact_bound_cancel() &&
                   decoder_refuses_mismatches_and_malformed_pin() &&
                   listener_refuses_unprivileged_or_root_popup_uid() &&
                   connected_peer_without_a_frame_expires()
               ? 0
               : 1;
}
