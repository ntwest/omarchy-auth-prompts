#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <memory>
#include <optional>
#include <stdlib.h> // NOLINT(modernize-deprecated-headers): POSIX PTY declarations have no C++ header.
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

template <typename... Values>
concept launches_interactive_scope = requires(Values &&...values) {
    {
        privilege::launch_interactive_scope(std::forward<Values>(values)...)
    } -> std::same_as<privilege::Result<privilege::PendingInteractiveScopeLaunch>>;
};

template <typename Value>
concept releases_interactive_scope =
    requires(privilege::PendingInteractiveScopeLaunch &pending, Value &&value) {
        { pending.release(std::forward<Value>(value)) } -> std::same_as<privilege::Result<void>>;
    };

static_assert(!std::is_default_constructible_v<privilege::RootInteractiveLaunchContext>);
static_assert(!std::is_default_constructible_v<privilege::RootInteractivePolicyWitness>);
static_assert(
    !std::is_constructible_v<privilege::RootInteractivePolicyWitness,
                             std::shared_ptr<const privilege::InteractivePolicySnapshotSource>>);
static_assert(!std::is_default_constructible_v<privilege::RootValidatedInteractiveLaunch>);
static_assert(!std::is_default_constructible_v<privilege::RootInteractiveLaunchAcknowledgement>);
static_assert(!std::is_default_constructible_v<privilege::PendingInteractiveScopeLaunch>);
static_assert(!std::is_copy_constructible_v<privilege::RootValidatedInteractiveLaunch>);
static_assert(std::is_move_constructible_v<privilege::RootValidatedInteractiveLaunch>);
static_assert(!std::is_copy_constructible_v<privilege::RootInteractiveLaunchAcknowledgement>);
static_assert(std::is_move_constructible_v<privilege::RootInteractiveLaunchAcknowledgement>);
static_assert(!std::is_copy_constructible_v<privilege::PendingInteractiveScopeLaunch>);
static_assert(std::is_move_constructible_v<privilege::PendingInteractiveScopeLaunch>);
static_assert(!std::is_move_assignable_v<privilege::PendingInteractiveScopeLaunch>);
static_assert(requires(privilege::RootValidatedInteractiveLaunch launch,
                       privilege::RootInteractiveLaunchAcknowledgement acknowledgement) {
    {
        privilege::launch_interactive_scope(std::move(launch))
    } -> std::same_as<privilege::Result<privilege::PendingInteractiveScopeLaunch>>;
    {
        std::declval<privilege::PendingInteractiveScopeLaunch &>().release(
            std::move(acknowledgement))
    } -> std::same_as<privilege::Result<void>>;
});
static_assert(!launches_interactive_scope<>);
static_assert(!launches_interactive_scope<privilege::Argv>);
static_assert(!launches_interactive_scope<std::vector<privilege::ReceivedFd>>);
static_assert(!launches_interactive_scope<privilege::UserId>);
static_assert(!launches_interactive_scope<std::string>);
static_assert(!launches_interactive_scope<std::optional<std::chrono::nanoseconds>>);
static_assert(releases_interactive_scope<privilege::RootInteractiveLaunchAcknowledgement>);
static_assert(!releases_interactive_scope<privilege::Nonce>);

[[nodiscard]] auto bytes(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(value.size());
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto interactive_policy_witness_refuses_without_server_installation() -> bool {
    return !privilege::RootInteractivePolicyWitness::current().has_value();
}

[[nodiscard]] auto current_interactive_broker_instance_is_root_only() -> bool {
    const auto current = privilege::current_interactive_broker_instance();
    if (::geteuid() != 0) {
        return !current.has_value() && current.error() == privilege::Error::denied;
    }
    const auto repeated = privilege::current_interactive_broker_instance();
    return current.has_value() && repeated.has_value() && !current->empty() &&
           *current == *repeated;
}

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
    // INVARIANT: ancillary cmsg_len and the destination both hold one int
    // descriptor.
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

[[nodiscard]] auto pseudo_terminal_pair() -> std::array<int, 2> {
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) {
        close_descriptor(master);
        return {-1, -1};
    }
    const char *const slave_path = ::ptsname(master);
    if (slave_path == nullptr) {
        close_descriptor(master);
        return {-1, -1};
    }
    const int terminal = ::open(slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (terminal < 0) {
        close_descriptor(master);
        return {-1, -1};
    }
    return {master, terminal};
}

[[nodiscard]] auto pseudo_terminal() -> int {
    auto terminal = pseudo_terminal_pair();
    close_descriptor(terminal[0]);
    return terminal[1];
}

[[nodiscard]] auto interactive_stdio_accepts_a_pty_slave_or_ordered_pipes() -> bool {
    auto terminal_pair = pseudo_terminal_pair();
    const int terminal = terminal_pair[1];
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    std::array<int, 2> error{-1, -1};
    if (terminal < 0 || ::pipe2(input.data(), O_CLOEXEC) != 0 ||
        ::pipe2(output.data(), O_CLOEXEC) != 0 || ::pipe2(error.data(), O_CLOEXEC) != 0) {
        close_descriptor(terminal);
        close_descriptor(terminal_pair[0]);
        close_descriptor(input[0]);
        close_descriptor(input[1]);
        close_descriptor(output[0]);
        close_descriptor(output[1]);
        close_descriptor(error[0]);
        close_descriptor(error[1]);
        return false;
    }
    std::vector<privilege::ReceivedFd> pty;
    pty.emplace_back(terminal);
    std::vector<privilege::ReceivedFd> pty_master;
    pty_master.emplace_back(terminal_pair[0]);
    terminal_pair[0] = -1;
    std::vector<privilege::ReceivedFd> pipes;
    pipes.emplace_back(input[0]);
    pipes.emplace_back(output[1]);
    pipes.emplace_back(error[1]);
    input[0] = -1;
    output[1] = -1;
    error[1] = -1;
    const bool accepted_pty =
        privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pty, pty)
            .has_value();
    const bool rejected_pty_master =
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pty, pty_master)
             .has_value();
    const bool accepted_pipes =
        privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes, pipes)
            .has_value();
    const bool accepted = accepted_pty && rejected_pty_master && accepted_pipes;
    close_descriptor(input[0]);
    close_descriptor(input[1]);
    close_descriptor(output[0]);
    close_descriptor(output[1]);
    close_descriptor(error[0]);
    close_descriptor(error[1]);
    close_descriptor(terminal_pair[0]);
    return accepted;
}

[[nodiscard]] auto interactive_stdio_rejects_wrong_shape_and_unsafe_descriptors() -> bool {
    std::array<int, 2> input{-1, -1};
    std::array<int, 2> output{-1, -1};
    std::array<int, 2> error{-1, -1};
    std::array<int, 2> stream{-1, -1};
    std::array<int, 2> datagram{-1, -1};
    int regular = ::open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    int disconnected = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (::pipe2(input.data(), O_CLOEXEC) != 0 || ::pipe2(output.data(), O_CLOEXEC) != 0 ||
        ::pipe2(error.data(), O_CLOEXEC) != 0 ||
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stream.data()) != 0 ||
        ::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, datagram.data()) != 0 || regular < 0 ||
        disconnected < 0) {
        close_descriptor(input[0]);
        close_descriptor(input[1]);
        close_descriptor(output[0]);
        close_descriptor(output[1]);
        close_descriptor(error[0]);
        close_descriptor(error[1]);
        close_descriptor(stream[0]);
        close_descriptor(stream[1]);
        close_descriptor(datagram[0]);
        close_descriptor(datagram[1]);
        close_descriptor(regular);
        close_descriptor(disconnected);
        return false;
    }
    std::vector<privilege::ReceivedFd> missing;
    missing.emplace_back(input[0]);
    missing.emplace_back(output[1]);
    input[0] = -1;
    output[1] = -1;
    std::vector<privilege::ReceivedFd> wrong_direction;
    wrong_direction.emplace_back(input[1]);
    wrong_direction.emplace_back(output[0]);
    wrong_direction.emplace_back(error[0]);
    input[1] = -1;
    output[0] = -1;
    error[0] = -1;
    std::vector<privilege::ReceivedFd> aliases;
    aliases.emplace_back(stream[0]);
    aliases.emplace_back(::dup(stream[0]));
    aliases.emplace_back(::dup(stream[0]));
    stream[0] = -1;
    std::vector<privilege::ReceivedFd> regular_file;
    regular_file.emplace_back(regular);
    regular_file.emplace_back(output[1]);
    regular_file.emplace_back(error[1]);
    regular = -1;
    output[1] = -1;
    error[1] = -1;
    std::vector<privilege::ReceivedFd> disconnected_socket;
    disconnected_socket.emplace_back(disconnected);
    disconnected_socket.emplace_back(::dup(stream[1]));
    disconnected_socket.emplace_back(::dup(stream[1]));
    disconnected = -1;
    std::vector<privilege::ReceivedFd> datagram_socket;
    datagram_socket.emplace_back(datagram[0]);
    datagram_socket.emplace_back(::dup(stream[1]));
    datagram_socket.emplace_back(::dup(stream[1]));
    datagram[0] = -1;
    const bool rejected =
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes, missing)
             .has_value() &&
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes,
                                               wrong_direction)
             .has_value() &&
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes, aliases)
             .has_value() &&
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes,
                                               regular_file)
             .has_value() &&
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes,
                                               disconnected_socket)
             .has_value() &&
        !privilege::validate_interactive_stdio(privilege::InteractiveStdioTopology::pipes,
                                               datagram_socket)
             .has_value();
    close_descriptor(input[0]);
    close_descriptor(input[1]);
    close_descriptor(output[0]);
    close_descriptor(output[1]);
    close_descriptor(error[0]);
    close_descriptor(error[1]);
    close_descriptor(stream[0]);
    close_descriptor(stream[1]);
    close_descriptor(datagram[0]);
    close_descriptor(datagram[1]);
    close_descriptor(regular);
    close_descriptor(disconnected);
    return rejected;
}

[[nodiscard]] auto interactive_launch_values_are_bounded_and_allowlisted() -> bool {
    const privilege::Argv valid_argv{bytes("/bin/sh")};
    const privilege::Argv relative_argv{bytes("bin/sh")};
    const privilege::Argv nul_argv{privilege::Bytes{std::byte{'/'}, std::byte{'x'}, std::byte{}}};
    const std::vector<std::string> valid_environment{
        "HOME=/home/ntw",
        "USER=ntw",
        "LOGNAME=ntw",
        "SHELL=/bin/sh",
        "TERM=xterm-256color",
        "COLORTERM=truecolor",
        "LANG=en_US.UTF-8",
        "LC_TIME=C",
        "TZ=UTC",
        "PATH=/home/ntw/.local/bin:/usr/bin:/bin",
    };
    const std::vector<std::string> duplicate_environment{"LANG=C", "LANG=en_US.UTF-8"};
    const std::vector<std::string> forbidden_environment{"SSH_AUTH_SOCK=/tmp/agent"};
    const std::vector<std::string> malformed_environment{"1INVALID=value"};
    return privilege::validate_interactive_argv(valid_argv).has_value() &&
           !privilege::validate_interactive_argv(relative_argv).has_value() &&
           !privilege::validate_interactive_argv(nul_argv).has_value() &&
           privilege::validate_interactive_environment(valid_environment).has_value() &&
           !privilege::validate_interactive_environment(duplicate_environment).has_value() &&
           !privilege::validate_interactive_environment(forbidden_environment).has_value() &&
           !privilege::validate_interactive_environment(malformed_environment).has_value();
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
    const bool kernel = kernel_sender_identity_and_separate_rights();
    const bool deadline = explicit_scope_deadline_never_renews_a_route_lease();
    const bool policy_witness = interactive_policy_witness_refuses_without_server_installation();
    const bool broker_instance = current_interactive_broker_instance_is_root_only();
    const bool interactive_stdio = interactive_stdio_accepts_a_pty_slave_or_ordered_pipes();
    const bool interactive_refusal = interactive_stdio_rejects_wrong_shape_and_unsafe_descriptors();
    const bool interactive_values = interactive_launch_values_are_bounded_and_allowlisted();
    const bool relay_stdio = relay_stdio_accepts_opposite_pipe_ends();
    const bool relay_path = relay_stdio_rejects_path_only_fifo();
    const bool relay_refusal = relay_stdio_rejects_wrong_type_direction_and_alias();
    if (!kernel || !deadline || !policy_witness || !broker_instance || !interactive_stdio ||
        !interactive_refusal || !interactive_values || !relay_stdio || !relay_path ||
        !relay_refusal) {
        std::cerr << "scope validation failed: kernel=" << kernel << " deadline=" << deadline
                  << " policy_witness=" << policy_witness << " broker_instance=" << broker_instance
                  << " interactive_stdio=" << interactive_stdio
                  << " interactive_refusal=" << interactive_refusal
                  << " interactive_values=" << interactive_values << " relay_stdio=" << relay_stdio
                  << " relay_path=" << relay_path << " relay_refusal=" << relay_refusal << '\n';
        return 1;
    }
    return 0;
}
