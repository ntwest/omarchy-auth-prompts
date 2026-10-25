#include "seat_signing_socket.hpp"
#include "seat_signing_wire.hpp"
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

[[nodiscard]] auto check(const bool value, const std::string_view name) -> bool {
    if (!value) {
        std::cerr << "failed: " << name << '\n';
    }
    return value;
}

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto boot_request() -> privilege::SeatSigningWireRequest {
    return privilege::SeatSigningBootProofWireRequest{
        .target_challenge_record = bytes("target-challenge"),
        .target_challenge_signature = bytes("target-signature"),
    };
}

class Endpoint final : public privilege::detail::SeatSigningControlEndpoint {
  public:
    [[nodiscard]] auto handle(const privilege::SeatSigningWireRequest &request)
        -> privilege::SeatSigningWireResponse override {
        ++handled;
        boot_seen = std::get_if<privilege::SeatSigningBootProofWireRequest>(&request) != nullptr;
        return privilege::SeatSigningWireRefusal{
            .operation = privilege::SeatSigningOperation::boot_proof,
            .error = privilege::Error::denied,
        };
    }

    auto tick() -> void override { ++ticks; }

    unsigned int handled{};
    unsigned int ticks{};
    bool boot_seen{};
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

[[nodiscard]] auto encoded_boot_request() -> std::optional<privilege::Bytes> {
    const auto encoded = privilege::encode_seat_signing_wire_request(boot_request());
    return encoded.has_value() ? std::optional{*encoded} : std::nullopt;
}

[[nodiscard]] auto send_boot(const int descriptor) -> bool {
    const auto encoded = encoded_boot_request();
    return encoded.has_value() && ::send(descriptor, encoded->data(), encoded->size(),
                                         MSG_NOSIGNAL) == static_cast<ssize_t>(encoded->size());
}

[[nodiscard]] auto read_refusal(const int descriptor) -> bool {
    std::array<std::byte, privilege::Limits::maximum_frame_bytes + 1U> response{};
    const ssize_t count = ::recv(descriptor, response.data(), response.size(), 0);
    if (count <= 0) {
        return false;
    }
    const privilege::SeatSigningPacketMetadata metadata{};
    const auto decoded = privilege::decode_seat_signing_wire_response(
        std::span<const std::byte>{response.data(), static_cast<std::size_t>(count)}, metadata,
        privilege::SeatSigningOperation::boot_proof);
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::SeatSigningWireRefusal>(&*decoded) : nullptr;
    return refusal != nullptr && refusal->error == privilege::Error::denied;
}

[[nodiscard]] auto connected_peer_is_checked_before_and_after_packet() -> bool {
    const Pair pair;
    const auto uid = current_uid();
    if (!pair.valid() || !uid.has_value()) {
        return check(false, "connected pair opens");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&pair, &uid, &endpoint, &served] {
        served = privilege::detail::serve_seat_signing_connection_for_test(pair.second(), *uid,
                                                                           endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = send_boot(pair.first());
    server.join();
    return check(sent, "boot request sends") &&
           check(served.has_value() && served->has_value(), "checked peer is served") &&
           check(read_refusal(pair.first()), "operation-bound refusal returns") &&
           check(endpoint.handled == 1U && endpoint.boot_seen, "endpoint handles boot request") &&
           check(endpoint.ticks == 2U, "endpoint ticks around one request");
}

[[nodiscard]] auto ancillary_descriptor_is_refused_before_handle() -> bool {
    const Pair pair;
    const auto uid = current_uid();
    std::array<int, 2U> pipe{-1, -1};
    const auto encoded = encoded_boot_request();
    if (!pair.valid() || !uid.has_value() || !encoded.has_value() ||
        ::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return check(false, "ancillary setup opens");
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&pair, &uid, &endpoint, &served] {
        served = privilege::detail::serve_seat_signing_connection_for_test(pair.second(), *uid,
                                                                           endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    privilege::Bytes payload_bytes = *encoded;
    std::array<std::byte, CMSG_SPACE(sizeof(int))> control{};
    iovec payload{.iov_base = payload_bytes.data(), .iov_len = payload_bytes.size()};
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
    const bool sent = ::sendmsg(pair.first(), &message, MSG_NOSIGNAL) ==
                      static_cast<ssize_t>(payload_bytes.size());
    server.join();
    static_cast<void>(::close(pipe[0]));
    static_cast<void>(::close(pipe[1]));
    return check(sent, "ancillary packet sends") &&
           check(served.has_value() && !served->has_value(), "ancillary packet refuses") &&
           check(endpoint.handled == 0U, "ancillary packet never reaches endpoint");
}

[[nodiscard]] auto packet_is_refused_before_handle(const privilege::Bytes &packet) -> bool {
    const Pair pair;
    const auto uid = current_uid();
    if (!pair.valid() || !uid.has_value()) {
        return false;
    }
    Endpoint endpoint;
    std::optional<privilege::Result<void>> served;
    std::thread server{[&pair, &uid, &endpoint, &served] {
        served = privilege::detail::serve_seat_signing_connection_for_test(pair.second(), *uid,
                                                                           endpoint);
    }};
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    const bool sent = ::send(pair.first(), packet.data(), packet.size(), MSG_NOSIGNAL) ==
                      static_cast<ssize_t>(packet.size());
    server.join();
    return sent && served.has_value() && !served->has_value() && endpoint.handled == 0U;
}

[[nodiscard]] auto wrong_peer_and_bad_packets_are_refused_before_handle() -> bool {
    const Pair wrong_pair;
    const auto uid = current_uid();
    if (!wrong_pair.valid() || !uid.has_value() ||
        *uid == std::numeric_limits<privilege::UserId>::max()) {
        return check(false, "refusal test setup opens");
    }
    Endpoint wrong_endpoint;
    const auto wrong_peer = privilege::detail::serve_seat_signing_connection_for_test(
        wrong_pair.second(), *uid + 1U, wrong_endpoint);
    const privilege::Bytes truncated{
        std::byte{'S'},
        std::byte{'S'},
        std::byte{'Q'},
        std::byte{1},
    };
    const privilege::Bytes oversized(privilege::Limits::maximum_frame_bytes + 2U, std::byte{1});
    const auto encoded = encoded_boot_request();
    if (!encoded.has_value()) {
        return check(false, "trailing frame encodes");
    }
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    return check(!wrong_peer.has_value() && wrong_peer.error() == privilege::Error::denied,
                 "wrong peer UID refuses") &&
           check(wrong_endpoint.handled == 0U, "wrong peer never reaches endpoint") &&
           check(packet_is_refused_before_handle(truncated), "truncated frame refuses") &&
           check(packet_is_refused_before_handle(oversized), "oversized frame refuses") &&
           check(packet_is_refused_before_handle(trailing), "trailing frame refuses");
}

[[nodiscard]] auto temporary_listener_serves_valid_packet() -> bool {
    const std::filesystem::path directory =
        std::filesystem::path{"/tmp"} / ("omarchy-seat-signing-" + std::to_string(::getpid()));
    std::error_code created;
    const bool made = std::filesystem::create_directory(directory, created);
    const auto uid = current_uid();
    if (!made || created || !uid.has_value()) {
        return check(false, "temporary directory opens");
    }
    const std::filesystem::path path = directory / "signing.sock";
    Endpoint endpoint;
    auto listener = privilege::SeatSigningSocket::create_for_testing(path, *uid, endpoint);
    if (!listener.has_value()) {
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary listener opens");
    }
    const int client = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string native = path.string();
    if (client < 0 || native.size() >= sizeof(address.sun_path)) {
        (*listener).reset();
        static_cast<void>(::rmdir(directory.c_str()));
        return check(false, "temporary client opens");
    }
    // INVARIANT: native size fits the zero-initialized sun_path capacity.
    std::memcpy(address.sun_path, native.data(), native.size());
    // INVARIANT: sockaddr_un is fully initialized and begins with sa_family_t.
    const auto *const socket_address = reinterpret_cast<const sockaddr *>(&address);
    const bool connected = ::connect(client, socket_address, sizeof(address)) == 0;
    const bool sent = connected && send_boot(client);
    const auto first = (*listener)->progress();
    const auto second = (*listener)->progress();
    const bool replied = sent && read_refusal(client);
    static_cast<void>(::close(client));
    (*listener).reset();
    const bool removed = !std::filesystem::exists(path) && ::rmdir(directory.c_str()) == 0;
    return check(connected, "temporary client connects") &&
           check(sent, "temporary request sends") &&
           check(first.has_value() && second.has_value(), "temporary listener progresses") &&
           check(replied, "temporary listener replies") &&
           check(endpoint.handled == 1U, "temporary listener reaches endpoint") &&
           check(removed, "temporary listener path cleans up");
}

} // namespace

auto main() -> int {
    return connected_peer_is_checked_before_and_after_packet() &&
                   ancillary_descriptor_is_refused_before_handle() &&
                   wrong_peer_and_bad_packets_are_refused_before_handle() &&
                   temporary_listener_serves_valid_packet()
               ? 0
               : 1;
}
