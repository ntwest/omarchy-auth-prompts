#include "activation_transaction.hpp"

#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <sys/types.h>
#include <unistd.h>

namespace {

[[nodiscard]] auto environment_is_empty() -> bool {
    const int environment = ::open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    if (environment < 0) {
        return false;
    }
    char value{};
    ssize_t read_count{};
    do {
        read_count = ::read(environment, &value, 1U);
    } while (read_count < 0 && errno == EINTR);
    (void)::close(environment);
    return read_count == 0;
}

[[nodiscard]] auto use_null_standard_input() -> bool {
    const int null_input = ::open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (null_input < 0) {
        return false;
    }
    if (null_input == STDIN_FILENO) {
        return true;
    }
    const bool duplicated = ::dup2(null_input, STDIN_FILENO) == STDIN_FILENO;
    (void)::close(null_input);
    return duplicated;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr || ::getuid() != 0 || ::geteuid() != 0 ||
        !environment_is_empty() || !use_null_standard_input()) {
        return 1;
    }
    const auto begun = omarchy::privilege::begin_pending_activation_transaction();
    if (!begun.has_value()) {
        return 1;
    }
    std::cout << "activation=pending\n";
    return std::cout.good() ? 0 : 1;
}
