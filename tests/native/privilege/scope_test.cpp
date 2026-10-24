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
#include <stdlib.h> // NOLINT(modernize-deprecated-headers): POSIX PTY declarations have no C++ header.
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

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

auto close_descriptor(const int descriptor) -> void {
    if (descriptor >= 0) {
        (void)::close(descriptor);
    }
}

[[nodiscard]] auto pseudo_terminal() -> int {
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) {
        close_descriptor(master);
        return -1;
    }
    const char *const slave_path = ::ptsname(master);
    if (slave_path == nullptr) {
        close_descriptor(master);
        return -1;
    }
    const int terminal = ::open(slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    close_descriptor(master);
    return terminal;
}

[[nodiscard]] auto relay_stdio_accepts_opposite_pipe_ends() -> bool {
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    if (::pipe2(input.data(), O_CLOEXEC) != 0 || ::pipe2(output.data(), O_CLOEXEC) != 0) {
        close_descriptor(input[0]);
        close_descriptor(input[1]);
        close_descriptor(output[0]);
        close_descriptor(output[1]);
        return false;
    }
    std::vector<privilege::ReceivedFd> descriptors;
    descriptors.emplace_back(input[0]);
    descriptors.emplace_back(output[1]);
    input[0] = -1;
    output[1] = -1;
    const std::vector<privilege::ReceivedFd> missing;
    const bool accepted = privilege::validate_relay_stdio(descriptors).has_value() &&
                          !privilege::validate_relay_stdio(missing).has_value();
    close_descriptor(input[1]);
    close_descriptor(output[0]);
    return accepted;
}

[[nodiscard]] auto relay_stdio_rejects_path_only_fifo() -> bool {
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    if (::pipe2(input.data(), O_CLOEXEC) != 0 || ::pipe2(output.data(), O_CLOEXEC) != 0) {
        close_descriptor(input[0]);
        close_descriptor(input[1]);
        close_descriptor(output[0]);
        close_descriptor(output[1]);
        return false;
    }
    const std::string input_path = "/proc/self/fd/" + std::to_string(input[0]);
    const int path_only = ::open(input_path.c_str(), O_PATH | O_CLOEXEC);
    if (path_only < 0) {
        close_descriptor(input[0]);
        close_descriptor(input[1]);
        close_descriptor(output[0]);
        close_descriptor(output[1]);
        return false;
    }
    std::vector<privilege::ReceivedFd> descriptors;
    descriptors.emplace_back(path_only);
    descriptors.emplace_back(output[1]);
    output[1] = -1;
    const bool rejected = !privilege::validate_relay_stdio(descriptors).has_value();
    close_descriptor(input[0]);
    close_descriptor(input[1]);
    close_descriptor(output[0]);
    return rejected;
}

[[nodiscard]] auto relay_stdio_rejects_wrong_type_direction_and_alias() -> bool {
    std::array<int, 2> pipe{-1, -1};
    std::array<int, 2> regular_output{-1, -1};
    std::array<int, 2> terminal_output{-1, -1};
    std::array<int, 2> disconnected_output{-1, -1};
    std::array<int, 2> datagram_output{-1, -1};
    std::array<int, 2> streams{-1, -1};
    std::array<int, 2> datagrams{-1, -1};
    int regular = ::open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    int terminal = pseudo_terminal();
    int unconnected = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0 || ::pipe2(regular_output.data(), O_CLOEXEC) != 0 ||
        ::pipe2(terminal_output.data(), O_CLOEXEC) != 0 ||
        ::pipe2(disconnected_output.data(), O_CLOEXEC) != 0 ||
        ::pipe2(datagram_output.data(), O_CLOEXEC) != 0 ||
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, streams.data()) != 0 ||
        ::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, datagrams.data()) != 0 || regular < 0 ||
        terminal < 0 || unconnected < 0) {
        close_descriptor(pipe[0]);
        close_descriptor(pipe[1]);
        close_descriptor(regular_output[0]);
        close_descriptor(regular_output[1]);
        close_descriptor(terminal_output[0]);
        close_descriptor(terminal_output[1]);
        close_descriptor(disconnected_output[0]);
        close_descriptor(disconnected_output[1]);
        close_descriptor(datagram_output[0]);
        close_descriptor(datagram_output[1]);
        close_descriptor(streams[0]);
        close_descriptor(streams[1]);
        close_descriptor(datagrams[0]);
        close_descriptor(datagrams[1]);
        close_descriptor(regular);
        close_descriptor(terminal);
        close_descriptor(unconnected);
        return false;
    }
    std::vector<privilege::ReceivedFd> wrong_direction;
    wrong_direction.emplace_back(pipe[1]);
    wrong_direction.emplace_back(pipe[0]);
    pipe[0] = -1;
    pipe[1] = -1;
    std::vector<privilege::ReceivedFd> regular_file;
    regular_file.emplace_back(regular);
    regular_file.emplace_back(regular_output[1]);
    regular = -1;
    regular_output[1] = -1;
    std::vector<privilege::ReceivedFd> terminal_pair;
    terminal_pair.emplace_back(terminal);
    terminal_pair.emplace_back(terminal_output[1]);
    terminal = -1;
    terminal_output[1] = -1;
    std::vector<privilege::ReceivedFd> alias;
    alias.emplace_back(streams[0]);
    alias.emplace_back(::dup(streams[0]));
    streams[0] = -1;
    std::vector<privilege::ReceivedFd> disconnected;
    disconnected.emplace_back(unconnected);
    disconnected.emplace_back(disconnected_output[1]);
    unconnected = -1;
    disconnected_output[1] = -1;
    std::vector<privilege::ReceivedFd> datagram;
    datagram.emplace_back(datagrams[0]);
    datagram.emplace_back(datagram_output[1]);
    datagrams[0] = -1;
    datagram_output[1] = -1;
    const bool rejected = !privilege::validate_relay_stdio(wrong_direction).has_value() &&
                          !privilege::validate_relay_stdio(regular_file).has_value() &&
                          !privilege::validate_relay_stdio(terminal_pair).has_value() &&
                          !privilege::validate_relay_stdio(alias).has_value() &&
                          !privilege::validate_relay_stdio(disconnected).has_value() &&
                          !privilege::validate_relay_stdio(datagram).has_value();
    close_descriptor(pipe[0]);
    close_descriptor(pipe[1]);
    close_descriptor(regular_output[0]);
    close_descriptor(regular_output[1]);
    close_descriptor(terminal_output[0]);
    close_descriptor(terminal_output[1]);
    close_descriptor(disconnected_output[0]);
    close_descriptor(disconnected_output[1]);
    close_descriptor(datagram_output[0]);
    close_descriptor(datagram_output[1]);
    close_descriptor(streams[0]);
    close_descriptor(streams[1]);
    close_descriptor(datagrams[0]);
    close_descriptor(datagrams[1]);
    close_descriptor(regular);
    close_descriptor(terminal);
    close_descriptor(unconnected);
    return rejected;
}

} // namespace

auto main() -> int {
    if (!kernel_sender_identity_and_separate_rights() ||
        !explicit_scope_deadline_never_renews_a_route_lease() ||
        !relay_stdio_accepts_opposite_pipe_ends() || !relay_stdio_rejects_path_only_fifo() ||
        !relay_stdio_rejects_wrong_type_direction_and_alias()) {
        std::cerr << "kernel sender identity or rights ownership failed\n";
        return 1;
    }
    return 0;
}
