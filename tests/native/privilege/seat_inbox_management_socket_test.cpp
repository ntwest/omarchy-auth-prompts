#include "seat_inbox_management_socket.hpp"
#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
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
#include <system_error>
#include <thread>
#include <unistd.h>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t start) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(start + index);
    }
    return result;
}

[[nodiscard]] auto request() -> privilege::SeatInboxManagementRequest {
    return {
        .operation = privilege::SeatInboxManagementOperation::status,
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = {.value = {std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'7'}}},
    };
}

class Endpoint final : public privilege::detail::SeatInboxManagementEndpoint {
  public:
    [[nodiscard]] auto handle(const privilege::SeatInboxManagementRequest &value)
        -> privilege::SeatInboxManagementWireResponse override {
        ++handled;
        return privilege::SeatInboxManagementSuccess{
            .operation = value.operation,
            .state = privilege::SeatInboxManagementState::closed,
        };
    }

    unsigned int handled{};
};

class Pair final {
  public:
    Pair() {
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, descriptors_.data()) != 0) {
            descriptors_.fill(-1);
        }
    }
    Pair(const Pair &) = delete;
    auto operator=(const Pair &) -> Pair & = delete;
    ~Pair() {
        for (const int descriptor : descriptors_) {
            if (descriptor >= 0) {
                static_cast<void>(::close(descriptor));
            }
        }
    }
    [[nodiscard]] auto first() const noexcept -> int { return descriptors_[0]; }
    [[nodiscard]] auto second() const noexcept -> int { return descriptors_[1]; }
    [[nodiscard]] auto valid() const noexcept -> bool {
        return descriptors_[0] >= 0 && descriptors_[1] >= 0;
    }

  private:
    std::array<int, 2U> descriptors_{-1, -1};
};

[[nodiscard]] auto current_uid() -> std::optional<privilege::UserId> {
    const uid_t uid = ::getuid();
    return uid == 0U || uid > std::numeric_limits<privilege::UserId>::max()
               ? std::nullopt
               : std::optional{static_cast<privilege::UserId>(uid)};
}

[[nodiscard]] auto encoded_request() -> std::optional<privilege::Bytes> {
    const auto encoded = privilege::encode_seat_inbox_management_request(request());
    return encoded.has_value() ? std::optional{*encoded} : std::nullopt;
}

[[nodiscard]] auto one_valid_request_reaches_endpoint() -> bool {
    const Pair pair;
    const auto uid = current_uid();
    const auto packet = encoded_request();
    if (!pair.valid() || !uid.has_value() || !packet.has_value()) {
        return check(false, "socket test setup opens");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&pair, &uid, &endpoint, &served] {
        served = privilege::detail::serve_seat_inbox_management_connection_for_test(pair.second(),
                                                                                    *uid, endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = ::send(pair.first(), packet->data(), packet->size(), MSG_NOSIGNAL) ==
                      static_cast<ssize_t>(packet->size());
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> reply{};
    const ssize_t count = ::recv(pair.first(), reply.data(), reply.size(), 0);
    server.join();
    const auto decoded =
        count > 0 ? privilege::decode_seat_inbox_management_response(
                        std::span<const std::byte>{reply.data(), static_cast<std::size_t>(count)},
                        privilege::SeatInboxManagementPacketMetadata(),
                        privilege::SeatInboxManagementOperation::status)
                  : privilege::Result<privilege::SeatInboxManagementWireResponse>{
                        std::unexpected{privilege::Error::unavailable}};
    const auto *const response = decoded.has_value()
                                     ? std::get_if<privilege::SeatInboxManagementSuccess>(&*decoded)
                                     : nullptr;
    return check(sent, "management packet sends") &&
           check(served.has_value() && served->has_value(), "expected UID is served") &&
           check(endpoint.handled == 1U, "endpoint sees one enrolled selector") &&
           check(response != nullptr &&
                     response->state == privilege::SeatInboxManagementState::closed,
                 "canonical status response returns");
}

[[nodiscard]] auto ancillary_and_wrong_uid_refuse_before_handle() -> bool {
    const Pair wrong_pair;
    const Pair ancillary_pair;
    const auto uid = current_uid();
    const auto packet = encoded_request();
    std::array<int, 2U> pipe{-1, -1};
    if (!wrong_pair.valid() || !ancillary_pair.valid() || !uid.has_value() || !packet.has_value() ||
        *uid == std::numeric_limits<privilege::UserId>::max() ||
        ::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return check(false, "refusal test setup opens");
    }
    Endpoint wrong_endpoint;
    const auto wrong = privilege::detail::serve_seat_inbox_management_connection_for_test(
        wrong_pair.second(), *uid + 1U, wrong_endpoint);
    Endpoint ancillary_endpoint;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&ancillary_pair, &uid, &ancillary_endpoint, &served] {
        served = privilege::detail::serve_seat_inbox_management_connection_for_test(
            ancillary_pair.second(), *uid, ancillary_endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    privilege::Bytes mutable_packet = *packet;
    iovec payload{.iov_base = mutable_packet.data(), .iov_len = mutable_packet.size()};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    cmsghdr *const header = CMSG_FIRSTHDR(&message);
    if (header == nullptr) {
        server.join();
        static_cast<void>(::close(pipe[0]));
        static_cast<void>(::close(pipe[1]));
        return check(false, "ancillary header exists");
    }
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    // INVARIANT: CMSG_SPACE allocated a suitably aligned SCM_RIGHTS int payload.
    std::memcpy(CMSG_DATA(header), pipe.data(), sizeof(pipe[0]));
    const bool sent = ::sendmsg(ancillary_pair.first(), &message, MSG_NOSIGNAL) ==
                      static_cast<ssize_t>(mutable_packet.size());
    server.join();
    static_cast<void>(::close(pipe[0]));
    static_cast<void>(::close(pipe[1]));
    return check(!wrong.has_value() && wrong.error() == privilege::Error::denied,
                 "wrong UID refuses") &&
           check(wrong_endpoint.handled == 0U, "wrong UID never reaches endpoint") &&
           check(sent, "ancillary packet sends") &&
           check(served.has_value() && !served->has_value(), "ancillary packet refuses") &&
           check(ancillary_endpoint.handled == 0U, "ancillary packet never reaches endpoint");
}

[[nodiscard]] auto temporary_listener_serves_enrolled_selector() -> bool {
    const std::filesystem::path directory =
        std::filesystem::path{"/tmp"} / ("omarchy-inbox-management-" + std::to_string(::getpid()));
    std::error_code created;
    const bool made = std::filesystem::create_directory(directory, created);
    const auto uid = current_uid();
    if (!made || created || !uid.has_value()) {
        return check(false, "temporary management directory opens");
    }
    const std::filesystem::path path = directory / "management.sock";
    Endpoint endpoint;
    auto listener = privilege::SeatInboxManagementSocket::create_for_testing(path, *uid, endpoint);
    if (!listener.has_value()) {
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary management listener opens");
    }
    const auto packet = encoded_request();
    const int client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string native = path.string();
    if (!packet.has_value() || client < 0 || native.size() >= sizeof(address.sun_path)) {
        if (client >= 0) {
            static_cast<void>(::close(client));
        }
        (*listener).reset();
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary management client opens");
    }
    // INVARIANT: native size fits the zero-initialized sun_path capacity.
    std::memcpy(address.sun_path, native.data(), native.size());
    // INVARIANT: sockaddr_un is fully initialized and begins with sa_family_t.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    const bool connected = ::connect(client, socket_address, sizeof(address)) == 0;
    const bool sent = connected && ::send(client, packet->data(), packet->size(), MSG_NOSIGNAL) ==
                                       static_cast<ssize_t>(packet->size());
    const auto first = (*listener)->progress();
    const auto second = (*listener)->progress();
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> reply{};
    const ssize_t count = sent ? ::recv(client, reply.data(), reply.size(), 0) : -1;
    static_cast<void>(::close(client));
    (*listener).reset();
    const bool removed = !std::filesystem::exists(path) && ::rmdir(directory.c_str()) == 0;
    return check(connected, "temporary management client connects") &&
           check(sent, "temporary management packet sends") &&
           check(first.has_value() && second.has_value(),
                 "temporary management listener progresses") &&
           check(count > 0, "temporary management listener replies") &&
           check(endpoint.handled == 1U, "temporary management listener reaches endpoint") &&
           check(removed, "temporary management listener path cleans up");
}

} // namespace

auto main() -> int {
    return one_valid_request_reaches_endpoint() && ancillary_and_wrong_uid_refuse_before_handle() &&
                   temporary_listener_serves_enrolled_selector()
               ? 0
               : 1;
}
