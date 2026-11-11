#include "recovery_admission.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <sys/socket.h>
#include <sys/types.h>
#include <systemd/sd-daemon.h>
#include <unistd.h>
#include <utility>

namespace {

constexpr char recovery_socket_path[]{"/run/omarchy-privilege-recovery/recovery.sock"};

[[nodiscard]] auto send_frame(const int socket, const omarchy::privilege::ByteView frame) -> bool {
    return ::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto second_request_is_absent(const int socket) -> bool {
    std::byte byte{};
    const auto count = ::recv(socket, &byte, sizeof(byte), MSG_DONTWAIT | MSG_PEEK);
    return count == 0 || (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

auto serve_connection(const int socket) -> void {
    const auto refuse = [&socket] {
        (void)send_frame(socket, omarchy::privilege::recovery_refusal_frame());
    };
    if (!omarchy::privilege::KernelPeer::enable_capture(socket).has_value()) {
        refuse();
        return;
    }
    if (!omarchy::privilege::wait_for_recovery_request(socket)) {
        omarchy::privilege::reject_timed_out_recovery_connection(socket);
        return;
    }
    std::array<std::byte, 5> request{};
    auto received = omarchy::privilege::KernelPeer::receive(socket, request);
    if (!received.has_value() || received->second != request.size() ||
        received->first.transferred_descriptor_count() != 0U ||
        !omarchy::privilege::is_recovery_request(request) || !second_request_is_absent(socket)) {
        refuse();
        return;
    }
    // One request is the complete protocol.  It must not be possible to enqueue a later request
    // while stock polkit is displaying a prompt.
    if (::shutdown(socket, SHUT_RD) != 0) {
        refuse();
        return;
    }
    auto peer = std::move(received->first);
    const auto reply = omarchy::privilege::serve_recovery_connection(peer);
    if (!reply.has_value()) {
        // A released helper whose dedicated cgroup cannot be reconciled has an unknown outcome.
        // Closing the channel avoids presenting a normal refusal while that durable evidence blocks
        // another helper release.
        (void)::shutdown(socket, SHUT_RDWR);
        return;
    }
    (void)send_frame(socket, *reply);
}

[[nodiscard]] auto activated_listener() -> int {
    const int count = sd_listen_fds(1);
    if (count != 1) {
        return -1;
    }
    const int listener = SD_LISTEN_FDS_START;
    return sd_is_socket_unix(listener, SOCK_SEQPACKET, 1, recovery_socket_path, 0U) > 0 ? listener
                                                                                        : -1;
}

} // namespace

auto main() -> int {
    if (::geteuid() != 0) {
        return 1;
    }
    const int listener = activated_listener();
    if (listener < 0) {
        return 1;
    }
    for (;;) {
        const int connection = ::accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
        if (connection < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 1;
        }
        serve_connection(connection);
        (void)::close(connection);
    }
}
