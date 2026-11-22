#include "recovery_admission.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <bits/types/struct_timeval.h>
#include <cerrno>
#include <cstddef>
#include <cstdio>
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
    const timeval connect_timeout{.tv_sec = 5, .tv_usec = 0};
    if (::setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &connect_timeout, sizeof(connect_timeout)) !=
        0) {
        (void)::close(socket);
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

enum class RecoveryReply { success, refused, timeout, missing, invalid };

[[nodiscard]] auto receive_reply(const int socket) -> RecoveryReply {
    std::array<std::byte, 6> reply{};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
    iovec vector{.iov_base = reply.data(), .iov_len = reply.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    if (count < 0) {
        return errno == EAGAIN || errno == EWOULDBLOCK ? RecoveryReply::timeout
                                                       : RecoveryReply::missing;
    }
    if (count == 0) {
        return RecoveryReply::missing;
    }
    if ((static_cast<unsigned int>(message.msg_flags) &
         (static_cast<unsigned int>(MSG_CTRUNC) | static_cast<unsigned int>(MSG_TRUNC))) != 0U ||
        CMSG_FIRSTHDR(&message) != nullptr) {
        return RecoveryReply::invalid;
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
        return RecoveryReply::invalid;
    }
    std::byte extra{};
    const auto extra_count = ::recv(socket, &extra, sizeof(extra), MSG_DONTWAIT | MSG_PEEK);
    const bool complete =
        extra_count == 0 || (extra_count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (!complete) {
        return RecoveryReply::invalid;
    }
    return success ? RecoveryReply::success : RecoveryReply::refused;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr) {
        (void)std::fputs("privilege-recover: expected no arguments\n", stderr);
        return 1;
    }
    const int socket = connect_recovery_socket();
    if (socket < 0) {
        (void)std::fputs("privilege-recover: recovery socket unavailable\n", stderr);
        return 1;
    }
    ucred peer{};
    socklen_t peer_size = sizeof(peer);
    const timeval reply_timeout{.tv_sec = 240, .tv_usec = 0};
    if (::getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 ||
        peer_size != sizeof(peer) || peer.uid != 0U ||
        ::setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &reply_timeout, sizeof(reply_timeout)) != 0) {
        (void)::close(socket);
        (void)std::fputs("privilege-recover: could not verify or configure recovery socket\n",
                         stderr);
        return 1;
    }
    if (!send_request(socket) || ::shutdown(socket, SHUT_WR) != 0) {
        (void)::close(socket);
        (void)std::fputs("privilege-recover: request delivery failed, outcome unknown\n", stderr);
        return 1;
    }
    const auto reply = receive_reply(socket);
    (void)::close(socket);
    switch (reply) {
    case RecoveryReply::success:
        return 0;
    case RecoveryReply::refused:
        (void)std::fputs("privilege-recover: recovery refused, see recovery service journal\n",
                         stderr);
        return 1;
    case RecoveryReply::timeout:
        (void)std::fputs("privilege-recover: reply timed out, outcome unknown\n", stderr);
        return 1;
    case RecoveryReply::missing:
    case RecoveryReply::invalid:
        (void)std::fputs("privilege-recover: no valid reply, outcome unknown\n", stderr);
        return 1;
    }
    return 1;
}
