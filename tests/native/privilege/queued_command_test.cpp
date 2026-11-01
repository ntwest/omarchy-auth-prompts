#include "queued_command.hpp"

#include <array>
#include <fcntl.h>
#include <iostream>
#include <stdlib.h> // NOLINT(modernize-deprecated-headers): POSIX PTY declarations have no C++ header.
#include <string_view>
#include <sys/socket.h>
#include <type_traits>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

static_assert(!std::is_default_constructible_v<privilege::RootSelectedDirectQueuedRole>);
static_assert(!std::is_copy_constructible_v<privilege::RootSelectedDirectQueuedRole>);
static_assert(!std::is_default_constructible_v<privilege::DirectQueuedRoleWitness>);
static_assert(!std::is_copy_constructible_v<privilege::DirectQueuedRoleWitness>);
static_assert(!std::is_default_constructible_v<privilege::DirectQueuedPrecommitWatch>);
static_assert(!std::is_copy_constructible_v<privilege::DirectQueuedPrecommitWatch>);
static_assert(std::is_nothrow_move_constructible_v<privilege::DirectQueuedPrecommitWatch>);
static_assert(std::is_nothrow_move_assignable_v<privilege::DirectQueuedPrecommitWatch>);

namespace {
[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto retained_output_writers_are_distinct_and_writable() -> bool {
    std::array<int, 2> first{-1, -1};
    std::array<int, 2> second{-1, -1};
    if (::pipe2(first.data(), O_CLOEXEC) != 0) {
        return false;
    }
    if (::pipe2(second.data(), O_CLOEXEC) != 0) {
        (void)::close(first[0]);
        (void)::close(first[1]);
        return false;
    }
    privilege::OutputWriterPair writers{
        privilege::ReceivedFd{first[1]},
        privilege::ReceivedFd{second[1]},
    };
    first[1] = -1;
    second[1] = -1;
    const auto retained = privilege::OutputWriterPair::capture(std::move(writers));
    const bool valid = retained.has_value() && retained->verify_live().has_value();
    (void)::close(first[0]);
    (void)::close(second[0]);
    return check(valid, "queue retains two distinct writable output writers");
}

[[nodiscard]] auto merged_pipe_output_writers_are_retained() -> bool {
    std::array<int, 2> pipe{-1, -1};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const int duplicate = ::fcntl(pipe[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicate < 0) {
        (void)::close(pipe[0]);
        (void)::close(pipe[1]);
        return false;
    }
    privilege::OutputWriterPair writers{
        privilege::ReceivedFd{pipe[1]},
        privilege::ReceivedFd{duplicate},
    };
    pipe[1] = -1;
    const auto retained = privilege::OutputWriterPair::capture(std::move(writers));
    const bool valid = retained.has_value() && retained->verify_live().has_value();
    (void)::close(pipe[0]);
    return check(valid, "queue retains separate descriptors for one merged output pipe");
}

[[nodiscard]] auto fresh_pty_output_writers_are_retained() -> bool {
    const int master = ::posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0) {
        (void)::close(master);
        return false;
    }
    const char *const slave_path = ::ptsname(master);
    if (slave_path == nullptr) {
        (void)::close(master);
        return false;
    }
    const int slave = ::open(slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    const int duplicate = slave < 0 ? -1 : ::fcntl(slave, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (slave < 0 || duplicate < 0) {
        (void)::close(master);
        (void)::close(slave);
        (void)::close(duplicate);
        return false;
    }
    privilege::OutputWriterPair writers{
        privilege::ReceivedFd{slave},
        privilege::ReceivedFd{duplicate},
    };
    const auto retained = privilege::OutputWriterPair::capture(std::move(writers));
    const bool valid = retained.has_value() && retained->verify_live().has_value();
    (void)::close(master);
    return check(valid, "queue retains two descriptor roles for a fresh PTY");
}

[[nodiscard]] auto connected_stream_output_writers_are_retained() -> bool {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    const int duplicate = ::fcntl(sockets[0], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicate < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return false;
    }
    privilege::OutputWriterPair writers{
        privilege::ReceivedFd{sockets[0]},
        privilege::ReceivedFd{duplicate},
    };
    sockets[0] = -1;
    const auto retained = privilege::OutputWriterPair::capture(std::move(writers));
    const bool valid = retained.has_value() && retained->verify_live().has_value();
    (void)::close(sockets[1]);
    return check(valid, "queue retains a connected stream output sink");
}

[[nodiscard]] auto seqpacket_control_socket_is_refused() -> bool {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    const int duplicate = ::fcntl(sockets[0], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicate < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return false;
    }
    privilege::OutputWriterPair writers{
        privilege::ReceivedFd{sockets[0]},
        privilege::ReceivedFd{duplicate},
    };
    sockets[0] = -1;
    const auto retained = privilege::OutputWriterPair::capture(std::move(writers));
    (void)::close(sockets[1]);
    return check(!retained, "queue refuses a SOCK_SEQPACKET control sink");
}
} // namespace

int main() {
    return retained_output_writers_are_distinct_and_writable() &&
                   merged_pipe_output_writers_are_retained() &&
                   fresh_pty_output_writers_are_retained() &&
                   seqpacket_control_socket_is_refused() &&
                   connected_stream_output_writers_are_retained()
               ? 0
               : 1;
}
