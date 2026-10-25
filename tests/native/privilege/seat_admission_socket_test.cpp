#include "seat_admission_socket.hpp"
#include "seat_admission_wire.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <cstddef>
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

[[nodiscard]] auto request_id() -> privilege::RequestId {
    privilege::RequestId value{};
    value.value.fill(std::byte{1});
    return value;
}

[[nodiscard]] auto cancel_request() -> privilege::SeatAdmissionWireRequestMessage {
    return privilege::SeatAdmissionCancelWireRequest{.request_id = request_id()};
}

class Endpoint final : public privilege::detail::SeatAdmissionControlEndpoint {
  public:
    [[nodiscard]] auto handle(const privilege::SeatAdmissionWireRequestMessage &request)
        -> privilege::SeatAdmissionWireResponse override {
        ++handled;
        seen_cancel = std::get_if<privilege::SeatAdmissionCancelWireRequest>(&request) != nullptr;
        return privilege::SeatAdmissionCancelWireSuccess{.request_id = request_id()};
    }

    auto tick() -> void override { ++ticks; }

    unsigned int handled{};
    unsigned int ticks{};
    bool seen_cancel{};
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
    [[nodiscard]] auto valid() const noexcept -> bool {
        return descriptors_[0] >= 0 && descriptors_[1] >= 0;
    }
    [[nodiscard]] auto first() const noexcept -> int { return descriptors_[0]; }
    [[nodiscard]] auto second() const noexcept -> int { return descriptors_[1]; }

  private:
    std::array<int, 2U> descriptors_{-1, -1};
};

[[nodiscard]] auto current_uid() -> std::optional<privilege::UserId> {
    const uid_t uid = ::getuid();
    if (uid == 0U || uid > std::numeric_limits<privilege::UserId>::max()) {
        return std::nullopt;
    }
    return static_cast<privilege::UserId>(uid);
}

[[nodiscard]] auto send_cancel(const int descriptor) -> bool {
    auto encoded = privilege::encode_seat_admission_wire_request(cancel_request());
    return encoded.has_value() && ::send(descriptor, encoded->data(), encoded->size(),
                                         MSG_NOSIGNAL) == static_cast<ssize_t>(encoded->size());
}

[[nodiscard]] auto read_cancel_success(const int descriptor) -> bool {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> response{};
    const ssize_t count = ::recv(descriptor, response.data(), response.size(), 0);
    if (count <= 0) {
        return false;
    }
    const privilege::SeatAdmissionPacketMetadata metadata{};
    const auto decoded = privilege::decode_seat_admission_wire_response(
        std::span<const std::byte>{response.data(), static_cast<std::size_t>(count)}, metadata,
        privilege::SeatAdmissionOperation::cancel);
    const auto *const success =
        decoded.has_value() ? std::get_if<privilege::SeatAdmissionCancelWireSuccess>(&*decoded)
                            : nullptr;
    return success != nullptr && success->request_id.value == request_id().value;
}

[[nodiscard]] auto connected_pair_uses_kernel_identity_and_one_response() -> bool {
    const Pair pair;
    const auto uid = current_uid();
    if (!pair.valid() || !uid.has_value()) {
        return check(false, "connected test socket opens");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> result;
    std::thread server{[&pair, uid, &endpoint, &result] {
        result = privilege::detail::serve_seat_admission_connection_for_test(pair.second(), *uid,
                                                                             endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = send_cancel(pair.first());
    server.join();
    return check(sent, "cancel sends") &&
           check(result.has_value() && result->has_value(), "served") &&
           check(read_cancel_success(pair.first()), "typed cancel response returns") &&
           check(endpoint.handled == 1U && endpoint.seen_cancel,
                 "controller handles exact cancel") &&
           check(endpoint.ticks == 2U, "controller ticks at packet boundary");
}

[[nodiscard]] auto wrong_peer_uid_is_refused_before_handle() -> bool {
    const Pair pair;
    const auto uid = current_uid();
    if (!pair.valid() || !uid.has_value() ||
        *uid == std::numeric_limits<privilege::UserId>::max()) {
        return check(false, "wrong-peer test setup");
    }
    Endpoint endpoint;
    const auto result = privilege::detail::serve_seat_admission_connection_for_test(
        pair.second(), *uid + 1U, endpoint);
    return check(!result.has_value() && result.error() == privilege::Error::denied,
                 "wrong peer UID is refused") &&
           check(endpoint.handled == 0U, "wrong peer cannot handle") &&
           check(endpoint.ticks == 1U, "wrong peer has only boundary tick");
}

[[nodiscard]] auto ancillary_descriptor_is_refused_before_handle() -> bool {
    Pair pair;
    const auto uid = current_uid();
    std::array<int, 2U> pipe{-1, -1};
    if (!pair.valid() || !uid.has_value() || ::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return check(false, "ancillary test setup");
    }
    auto encoded = privilege::encode_seat_admission_wire_request(cancel_request());
    if (!encoded.has_value()) {
        static_cast<void>(::close(pipe[0]));
        static_cast<void>(::close(pipe[1]));
        return check(false, "ancillary request encodes");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> result;
    std::thread server{[&pair, uid, &endpoint, &result] {
        result = privilege::detail::serve_seat_admission_connection_for_test(pair.second(), *uid,
                                                                             endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = encoded->data(), .iov_len = encoded->size()};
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
    // INVARIANT: CMSG_SPACE(sizeof(int)) reserves a correctly aligned SCM_RIGHTS payload.
    std::memcpy(CMSG_DATA(header), pipe.data(), sizeof(pipe[0]));
    const bool sent =
        ::sendmsg(pair.first(), &message, MSG_NOSIGNAL) == static_cast<ssize_t>(encoded->size());
    server.join();
    static_cast<void>(::close(pipe[0]));
    static_cast<void>(::close(pipe[1]));
    return check(sent, "ancillary packet sends") &&
           check(result.has_value() && !result->has_value() &&
                     result->error() == privilege::Error::denied,
                 "SCM_RIGHTS is refused") &&
           check(endpoint.handled == 0U, "ancillary packet cannot handle");
}

[[nodiscard]] auto packet_is_refused_before_handle(const privilege::Bytes &packet,
                                                   const std::string_view label) -> bool {
    const Pair pair;
    const auto uid = current_uid();
    if (!pair.valid() || !uid.has_value()) {
        return check(false, "packet-refusal test setup");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> result;
    std::thread server{[&pair, uid, &endpoint, &result] {
        result = privilege::detail::serve_seat_admission_connection_for_test(pair.second(), *uid,
                                                                             endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = ::send(pair.first(), packet.data(), packet.size(), MSG_NOSIGNAL) ==
                      static_cast<ssize_t>(packet.size());
    server.join();
    return check(sent, label) &&
           check(result.has_value() && !result->has_value() &&
                     (result->error() == privilege::Error::denied ||
                      result->error() == privilege::Error::invalid_input),
                 "packet is refused") &&
           check(endpoint.handled == 0U, "refused packet cannot handle");
}

[[nodiscard]] auto oversized_and_truncated_packets_are_refused_before_handle() -> bool {
    const privilege::Bytes oversized(privilege::Limits::maximum_frame_bytes + 2U, std::byte{1});
    const privilege::Bytes truncated{
        std::byte{'S'},
        std::byte{'A'},
        std::byte{'Q'},
        std::byte{1},
    };
    return packet_is_refused_before_handle(oversized, "oversized packet sends") &&
           packet_is_refused_before_handle(truncated, "truncated packet sends");
}

[[nodiscard]] auto temporary_listener_path_serves_one_client() -> bool {
    const std::filesystem::path directory =
        std::filesystem::path{"/tmp"} / ("omarchy-seat-admission-" + std::to_string(::getpid()));
    std::error_code created;
    const bool directory_created = std::filesystem::create_directory(directory, created);
    const auto uid = current_uid();
    if (!directory_created || created || !uid.has_value()) {
        return check(false, "temporary listener directory opens");
    }
    const std::filesystem::path path = directory / "admission.sock";
    Endpoint endpoint;
    auto listener = privilege::SeatAdmissionSocket::create_for_testing(path, *uid, endpoint);
    if (!listener.has_value()) {
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary listener creates");
    }
    const int client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string &native = path.native();
    if (client < 0 || native.size() >= sizeof(address.sun_path)) {
        (*listener).reset();
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary client opens");
    }
    // INVARIANT: native has been checked to fit the zero-initialized sun_path.
    std::memcpy(address.sun_path, native.data(), native.size());
    // INVARIANT: sockaddr_un begins with sa_family_t and is fully initialized.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    const bool connected = ::connect(client, socket_address, sizeof(address)) == 0;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&listener, &served] { served = (*listener)->serve_once(); }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = connected && send_cancel(client);
    server.join();
    const bool replied = sent && read_cancel_success(client);
    static_cast<void>(::close(client));

    const int refused_client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    const bool refused_connected =
        refused_client >= 0 && ::connect(refused_client, socket_address, sizeof(address)) == 0;
    std::optional<privilege::Result<void>> refused_served;
    std::thread refused_server{
        [&listener, &refused_served] { refused_served = (*listener)->serve_once(); }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const privilege::Bytes truncated{
        std::byte{'S'},
        std::byte{'A'},
        std::byte{'Q'},
        std::byte{1},
    };
    const bool refused_sent =
        refused_connected && ::send(refused_client, truncated.data(), truncated.size(),
                                    MSG_NOSIGNAL) == static_cast<ssize_t>(truncated.size());
    refused_server.join();
    if (refused_client >= 0) {
        static_cast<void>(::close(refused_client));
    }
    (*listener).reset();
    const bool removed = !std::filesystem::exists(path) && ::rmdir(directory.c_str()) == 0;
    return check(connected, "temporary client connects") && check(sent, "temporary cancel sends") &&
           check(served.has_value() && served->has_value(), "temporary listener serves") &&
           check(replied, "temporary listener returns response") &&
           check(refused_connected, "refused client connects") &&
           check(refused_sent, "refused packet sends") &&
           check(refused_served.has_value() && refused_served->has_value(),
                 "refused client does not stop listener") &&
           check(endpoint.handled == 1U, "temporary listener reaches endpoint") &&
           check(removed, "temporary listener path cleans up");
}

} // namespace

auto main() -> int {
    return connected_pair_uses_kernel_identity_and_one_response() &&
                   wrong_peer_uid_is_refused_before_handle() &&
                   ancillary_descriptor_is_refused_before_handle() &&
                   oversized_and_truncated_packets_are_refused_before_handle() &&
                   temporary_listener_path_serves_one_client()
               ? 0
               : 1;
}
