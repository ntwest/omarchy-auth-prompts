#include "recovery_admission.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>

namespace {

constexpr char recovery_socket_path[]{"/run/omarchy-privilege-recovery/recovery.sock"};

[[nodiscard]] auto connect_recovery_socket() -> int {
    const int socket = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (socket < 0) {
        return -1;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (std::strlen(recovery_socket_path) >= sizeof(address.sun_path)) {
        (void)::close(socket);
        return -1;
    }
    // INVARIANT: sockaddr_un begins with sa_family_t and address has full storage.
    std::memcpy(address.sun_path, recovery_socket_path, std::strlen(recovery_socket_path) + 1U);
    // INVARIANT: sockaddr_un storage is layout-compatible with sockaddr at its leading fields.
    if (::connect(socket, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        (void)::close(socket);
        return -1;
    }
    return socket;
}

[[nodiscard]] auto send_request(const int socket) -> bool {
    const auto frame = omarchy::privilege::recovery_request_frame();
    return ::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL) ==
           static_cast<ssize_t>(frame.size());
}

[[nodiscard]] auto receive_success(const int socket) -> bool {
    std::array<std::byte, 6> reply{};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
    iovec vector{.iov_base = reply.data(), .iov_len = reply.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    if ((static_cast<unsigned int>(message.msg_flags) &
         (static_cast<unsigned int>(MSG_CTRUNC) | static_cast<unsigned int>(MSG_TRUNC))) != 0U ||
        CMSG_FIRSTHDR(&message) != nullptr) {
        return false;
    }
    const bool success =
        std::cmp_equal(count, omarchy::privilege::recovery_success_frame().size()) &&
        std::equal(omarchy::privilege::recovery_success_frame().begin(),
                   omarchy::privilege::recovery_success_frame().end(), reply.begin());
    const bool refusal =
        std::cmp_equal(count, omarchy::privilege::recovery_refusal_frame().size()) &&
        std::equal(omarchy::privilege::recovery_refusal_frame().begin(),
                   omarchy::privilege::recovery_refusal_frame().end(), reply.begin());
    if (!success && !refusal) {
        return false;
    }
    std::byte extra{};
    const auto extra_count = ::recv(socket, &extra, sizeof(extra), MSG_DONTWAIT | MSG_PEEK);
    const bool complete =
        extra_count == 0 || (extra_count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    return success && complete;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr) {
        return 1;
    }
    const int socket = connect_recovery_socket();
    if (socket < 0) {
        return 1;
    }
    const bool complete =
        send_request(socket) && ::shutdown(socket, SHUT_WR) == 0 && receive_success(socket);
    (void)::close(socket);
    return complete ? 0 : 1;
}
