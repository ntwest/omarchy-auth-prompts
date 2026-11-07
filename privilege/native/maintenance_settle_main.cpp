#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_settlement_client.hpp"
#include "lifecycle_settlement_wire.hpp"

#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <sys/types.h>
#include <unistd.h>

namespace {

[[nodiscard]] auto environment_is_empty() -> bool {
    const int descriptor = ::open("/proc/self/environ", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    char value{};
    ssize_t count{};
    do {
        count = ::read(descriptor, &value, 1U);
    } while (count < 0 && errno == EINTR);
    (void)::close(descriptor);
    return count == 0;
}

[[nodiscard]] auto use_null_standard_input() -> bool {
    const int descriptor = ::open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    if (descriptor == STDIN_FILENO) {
        return true;
    }
    const bool duplicated = ::dup2(descriptor, STDIN_FILENO) == STDIN_FILENO;
    (void)::close(descriptor);
    return duplicated;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 1 || argv == nullptr || ::getuid() != 0U || ::geteuid() != 0U ||
        !environment_is_empty() || !use_null_standard_input()) {
        return 1;
    }
    const auto status = omarchy::privilege::request_lifecycle_settlement(
        omarchy::privilege::LifecycleSettlementOperation::settle);
    if (!status.has_value()) {
        const auto completed = omarchy::privilege::recover_completed_maintenance_runtime();
        if (!completed.has_value()) {
            return 1;
        }
        std::cout << "settlement=maintenance-complete active_committed_jobs=0\n";
        return std::cout.good() ? 0 : 1;
    }
    std::cout << "settlement=complete active_committed_jobs=" << status->active_committed_jobs
              << '\n';
    return std::cout.good() ? 0 : 1;
}
