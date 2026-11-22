#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_settlement_client.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "types.hpp"
#include "upgrade_guard.hpp"

#include <cerrno>
#include <charconv>
#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <optional>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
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

[[nodiscard]] auto namespace_matches_pid_one(const char *const caller, const char *const init)
    -> bool {
    struct stat local{};
    struct stat host{};
    return ::stat(caller, &local) == 0 && ::stat(init, &host) == 0 && local.st_dev == host.st_dev &&
           local.st_ino == host.st_ino;
}

[[nodiscard]] auto parse_recovery_id(const std::string_view text)
    -> std::optional<omarchy::privilege::RequestId> {
    omarchy::privilege::RequestId id{};
    if (text.size() != id.value.size() * 2U ||
        text.find_first_not_of("0123456789abcdef") != std::string_view::npos) {
        return std::nullopt;
    }
    for (std::size_t index{}; index < id.value.size(); ++index) {
        const auto digits = text.substr(index * 2U, 2U);
        unsigned int value{};
        const auto parsed =
            std::from_chars(digits.data(), digits.data() + digits.size(), value, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size()) {
            return std::nullopt;
        }
        id.value[index] = static_cast<std::byte>(value);
    }
    return id;
}

[[nodiscard]] auto recover_interrupted(const std::string_view text) -> int {
    if (!namespace_matches_pid_one("/proc/self/ns/mnt", "/proc/1/ns/mnt") ||
        !namespace_matches_pid_one("/proc/self/ns/cgroup", "/proc/1/ns/cgroup")) {
        std::cerr << "OMARCHY_INTERRUPTED_RECOVERY stage=namespace\n";
        return 1;
    }
    const auto id = parse_recovery_id(text);
    if (!id.has_value()) {
        std::cerr << "OMARCHY_INTERRUPTED_RECOVERY stage=request-id\n";
        return 1;
    }
    const auto recovered = omarchy::privilege::recover_interrupted_authentication(*id);
    if (!recovered.has_value()) {
        return 1;
    }
    std::cout << "interrupted-authentication=reconciled mode=maintenance\n";
    return std::cout.good() ? 0 : 1;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argv == nullptr || ::getuid() != 0U || ::geteuid() != 0U || !environment_is_empty() ||
        !use_null_standard_input()) {
        return 1;
    }
    if (argc == 3 && std::string_view{argv[1]} == "--recover-interrupted") {
        return recover_interrupted(argv[2]);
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
