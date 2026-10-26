#include "root_popup_reply_endpoint.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <functional>
#include <iostream>
#include <optional>
#include <string_view>
#include <sys/socket.h>
#include <sys/types.h>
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
    const bool closed_first = ::close(pair[0]) == 0;
    const bool closed_second = ::close(pair[1]) == 0;
    return check(!result.has_value() && result.error() == privilege::Error::expired,
                 "connected peer without a frame expires") &&
           check(closed_first && closed_second, "test sockets close");
}

[[nodiscard]] auto accepted_reply_receipt_is_exact() -> bool {
    std::array<int, 2U> pair{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0) {
        return check(false, "receipt test socket pair opens");
    }
    std::array<std::byte, 4U> receipt{};
    const ssize_t received = privilege::detail::send_popup_reply_receipt(pair[0])
                                 ? ::recv(pair[1], receipt.data(), receipt.size(), 0)
                                 : -1;
    const bool closed_first = ::close(pair[0]) == 0;
    const bool closed_second = ::close(pair[1]) == 0;
    constexpr std::array expected{
        std::byte{'P'},
        std::byte{'R'},
        std::byte{'A'},
        std::byte{'1'},
    };
    return check(std::cmp_equal(received, receipt.size()) && receipt == expected,
                 "accepted reply receives the exact receipt") &&
           check(closed_first && closed_second, "receipt test sockets close");
}

[[nodiscard]] auto ancillary_rights_are_refused() -> bool {
    std::array<int, 2U> pair{-1, -1};
    std::array<int, 2U> pipe{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair.data()) != 0 ||
        ::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        if (pair[0] >= 0) {
            (void)::close(pair[0]);
            (void)::close(pair[1]);
        }
        if (pipe[0] >= 0) {
            (void)::close(pipe[0]);
            (void)::close(pipe[1]);
        }
        return check(false, "ancillary-rights test descriptors open");
    }
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    std::array<std::byte, 1U> payload{std::byte{'A'}};
    iovec outgoing_payload{.iov_base = payload.data(), .iov_len = payload.size()};
    msghdr outgoing{};
    outgoing.msg_iov = &outgoing_payload;
    outgoing.msg_iovlen = 1U;
    outgoing.msg_control = control.data();
    outgoing.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&outgoing);
    if (header == nullptr) {
        (void)::close(pair[0]);
        (void)::close(pair[1]);
        (void)::close(pipe[0]);
        (void)::close(pipe[1]);
        return check(false, "ancillary control header exists");
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    // INVARIANT: CMSG_DATA points at the aligned SCM_RIGHTS payload of exactly
    // one int.
    std::memcpy(CMSG_DATA(header), pipe.data(), sizeof(pipe[0]));
    const bool sent = ::sendmsg(pair[0], &outgoing, 0) == static_cast<ssize_t>(payload.size());
    std::array<std::byte, 1U> received{};
    iovec incoming_payload{.iov_base = received.data(), .iov_len = received.size()};
    msghdr incoming{};
    incoming.msg_iov = &incoming_payload;
    incoming.msg_iovlen = 1U;
    const ssize_t count = sent ? ::recvmsg(pair[1], &incoming, 0) : -1;
    const bool closed_pair_first = ::close(pair[0]) == 0;
    const bool closed_pair_second = ::close(pair[1]) == 0;
    const bool closed_pipe_first = ::close(pipe[0]) == 0;
    const bool closed_pipe_second = ::close(pipe[1]) == 0;
    return check(std::cmp_equal(count, received.size()) &&
                     std::bit_and<int>{}(incoming.msg_flags, MSG_CTRUNC) != 0,
                 "SCM_RIGHTS with no receive control buffer sets MSG_CTRUNC") &&
           check(!privilege::detail::accepts_popup_reply_flags(incoming.msg_flags),
                 "MSG_CTRUNC packet is refused") &&
           check(closed_pair_first && closed_pair_second && closed_pipe_first && closed_pipe_second,
                 "ancillary-rights test descriptors close");
}

class CancellingReplyGuard final : public privilege::SeatPopupReplyGuard {
  public:
    [[nodiscard]] auto check() const -> privilege::Result<void> override {
        return ++calls < 2U ? privilege::Result<void>{}
                            : privilege::Result<void>{std::unexpected{privilege::Error::cancelled}};
    }
    mutable unsigned int calls{};
};

[[nodiscard]] auto cancellation_interrupts_missing_pin() -> bool {
    std::array<int, 2U> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const CancellingReplyGuard guard;
    const auto started = std::chrono::steady_clock::now();
    const auto deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
        (started + std::chrono::seconds{30}).time_since_epoch());
    const auto result = privilege::detail::wait_for_popup_reply(pipe[0], deadline, &guard);
    const bool closed_first = ::close(pipe[0]) == 0;
    const bool closed_second = ::close(pipe[1]) == 0;
    return check(!result.has_value() && result.error() == privilege::Error::cancelled &&
                     std::chrono::steady_clock::now() - started < std::chrono::seconds{1} &&
                     closed_first && closed_second,
                 "cancellation interrupts an admitted endpoint without waiting "
                 "for its PIN");
}

} // namespace

auto main() -> int {
    return decoder_accepts_exact_bound_reply() && decoder_accepts_exact_bound_cancel() &&
                   decoder_refuses_mismatches_and_malformed_pin() &&
                   listener_refuses_unprivileged_or_root_popup_uid() &&
                   connected_peer_without_a_frame_expires() && ancillary_rights_are_refused() &&
                   accepted_reply_receipt_is_exact() && cancellation_interrupts_missing_pin()
               ? 0
               : 1;
}
