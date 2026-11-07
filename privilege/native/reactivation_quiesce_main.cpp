#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_settlement_client.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "upgrade_guard.hpp"

#include <cerrno>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <string_view>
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

[[nodiscard]] auto release_masks() -> int {
    const auto cold = omarchy::privilege::prove_reactivation_release_runtime();
    const auto verified =
        !cold.has_value()
            ? omarchy::privilege::Result<void>{std::unexpected{cold.error()}}
            : (cold->has_value()
                   ? omarchy::privilege::verify_historical_runtime_mask_transition(**cold)
                   : omarchy::privilege::Result<void>{});
    const auto released = verified.has_value()
                              ? omarchy::privilege::release_owned_runtime_masks(*cold)
                              : omarchy::privilege::Result<void>{std::unexpected{verified.error()}};
    if (!released.has_value()) {
        return 1;
    }
    std::cout << "replacement=masks-released\n";
    return std::cout.good() ? 0 : 1;
}

[[nodiscard]] auto prepare_restart() -> int {
    const auto prepared = omarchy::privilege::request_lifecycle_settlement(
        omarchy::privilege::LifecycleSettlementOperation::prepare_restart);
    if (!prepared.has_value()) {
        return 1;
    }
    std::cout << "replacement=" << (prepared->active_committed_jobs == 0U ? "ready" : "blocked")
              << " active_committed_jobs=" << prepared->active_committed_jobs << '\n';
    return std::cout.good() ? 0 : 1;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argv == nullptr || ::getuid() != 0U || ::geteuid() != 0U || !environment_is_empty() ||
        !use_null_standard_input()) {
        return 1;
    }
    if (argc == 2 && std::string_view{argv[1]} == "--release-owned-masks") {
        return release_masks();
    }
    if (argc == 2 && std::string_view{argv[1]} == "--prepare-restart") {
        return prepare_restart();
    }
    if (argc != 1) {
        return 1;
    }
    const auto status = omarchy::privilege::request_lifecycle_settlement(
        omarchy::privilege::LifecycleSettlementOperation::quiesce);
    if (!status.has_value()) {
        const auto cold = omarchy::privilege::prove_reactivation_cold_runtime();
        const auto verified =
            !cold.has_value()
                ? omarchy::privilege::Result<void>{std::unexpected{cold.error()}}
                : (cold->has_value()
                       ? omarchy::privilege::verify_historical_runtime_mask_transition(**cold)
                       : omarchy::privilege::Result<void>{});
        if (!verified.has_value()) {
            return 1;
        }
        std::cout << "replacement=ready active_committed_jobs=0\n";
        return std::cout.good() ? 0 : 1;
    }
    if (status->active_committed_jobs != 0U) {
        std::cout << "replacement=blocked active_committed_jobs=" << status->active_committed_jobs
                  << '\n';
        return std::cout.good() ? 0 : 1;
    }
    const auto retired = omarchy::privilege::retire_idle_lifecycle_broker(*status);
    if (!retired.has_value()) {
        return 1;
    }
    std::cout << "replacement=ready active_committed_jobs=0\n";
    return std::cout.good() ? 0 : 1;
}
