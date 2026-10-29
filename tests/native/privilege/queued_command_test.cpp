#include "queued_command.hpp"

#include <array>
#include <fcntl.h>
#include <iostream>
#include <string_view>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {
[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto retained_output_writers_are_distinct_and_writable() -> bool {
    std::array<int, 2> first{};
    std::array<int, 2> second{};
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
    const bool valid = retained.has_value() && retained->stdout_descriptor() >= 0 &&
                       retained->stderr_descriptor() >= 0 &&
                       retained->stdout_descriptor() != retained->stderr_descriptor();
    (void)::close(first[0]);
    (void)::close(second[0]);
    return check(valid, "queue retains two distinct writable output writers");
}

[[nodiscard]] auto duplicate_output_writer_is_refused() -> bool {
    std::array<int, 2> pipe{};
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
    (void)::close(pipe[0]);
    return check(!retained, "queue refuses duplicated output writer");
}
} // namespace

int main() {
    return retained_output_writers_are_distinct_and_writable() &&
                   duplicate_output_writer_is_refused()
               ? 0
               : 1;
}
