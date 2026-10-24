#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <sys/socket.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto kernel_sender_identity_and_separate_rights() -> bool {
    std::array<int, 2> sockets{};
    std::array<int, 2> pipe{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return false;
    }
    if (!privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        return false;
    }
    char message{'X'};
    iovec vector{.iov_base = &message, .iov_len = 1U};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int))> control{};
    msghdr sent{};
    sent.msg_iov = &vector;
    sent.msg_iovlen = 1U;
    sent.msg_control = control.data();
    sent.msg_controllen = control.size();
    auto *const ancillary = CMSG_FIRSTHDR(&sent);
    ancillary->cmsg_level = SOL_SOCKET;
    ancillary->cmsg_type = SCM_RIGHTS;
    ancillary->cmsg_len = CMSG_LEN(sizeof(int));
    // INVARIANT: ancillary cmsg_len and the destination both hold one int descriptor.
    std::memcpy(CMSG_DATA(ancillary), &pipe[1], sizeof(int));
    if (::sendmsg(sockets[0], &sent, 0) != 1) {
        return false;
    }
    std::array<std::byte, 16> received_bytes{};
    auto received = privilege::KernelPeer::receive(sockets[1], received_bytes);
    if (!received.has_value() || received->second != 1U ||
        received_bytes.front() != std::byte{'X'} || received->first.process().pid != ::getpid() ||
        received->first.process().uid != ::getuid() || received->first.cgroup_identity() == 0U ||
        received->first.pidfd() < 0 || received->first.transferred_descriptor_count() != 1U) {
        return false;
    }
    auto transferred = received->first.take_transferred_descriptors();
    if (transferred.size() != 1U || received->first.transferred_descriptor_count() != 0U) {
        return false;
    }
    const char payload{'Y'};
    char read_back{};
    const bool verified = ::write(transferred.front().get(), &payload, 1U) == 1 &&
                          ::read(pipe[0], &read_back, 1U) == 1 && read_back == payload;
    (void)::close(pipe[0]);
    (void)::close(pipe[1]);
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    return verified;
}

[[nodiscard]] auto explicit_scope_deadline_never_renews_a_route_lease() -> bool {
    privilege::Route route{};
    route.remaining_lifetime = std::chrono::seconds{30};
    const auto lease_deadline = std::chrono::seconds{100};
    const auto setup_finished = std::chrono::seconds{105};
    return privilege::scope_launch_deadline(route, lease_deadline, setup_finished) ==
               lease_deadline &&
           privilege::scope_launch_deadline(route, std::nullopt, setup_finished) ==
               setup_finished + route.remaining_lifetime;
}

} // namespace

auto main() -> int {
    if (!kernel_sender_identity_and_separate_rights() ||
        !explicit_scope_deadline_never_renews_a_route_lease()) {
        std::cerr << "kernel sender identity or rights ownership failed\n";
        return 1;
    }
    return 0;
}
