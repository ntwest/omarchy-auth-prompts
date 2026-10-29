// Disposable-guest recovery-helper containment proof. This target uses the separately compiled
// test-access recovery harness; it is never installed or linked by the recovery service.
#define OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS 1
#include "../native/recovery_admission.hpp"

#include <algorithm>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <ios>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace {

constexpr std::string_view guest_marker_path{"/etc/omarchy-privilege-lab-guest"};
constexpr std::string_view guest_marker{"omarchy-privilege-lab-v1"};
constexpr std::string_view helper_path{"/usr/libexec/omarchy-privilege/install-root.py"};
constexpr std::string_view helper_cgroup_canary{
    "/run/omarchy-privilege-lab/recovery-helper-cgroup"};
constexpr std::string_view descendant_cgroup_canary{
    "/run/omarchy-privilege-lab/recovery-descendant-cgroup"};
constexpr std::string_view descendant_ready_path{
    "/run/omarchy-privilege-lab/recovery-descendant-ready"};
constexpr std::string_view recovery_prefix{"omarchy-privilege-recovery-"};

[[nodiscard]] auto require_disposable_guest() -> bool {
    std::ifstream input{std::string{guest_marker_path}};
    std::string value;
    return ::geteuid() == 0 && std::getline(input, value) && value == guest_marker;
}

[[nodiscard]] auto write_test_helper() -> bool {
    const std::filesystem::path parent = std::filesystem::path{helper_path}.parent_path();
    std::error_code error;
    std::filesystem::create_directories(parent, error);
    if (error) {
        return false;
    }
    const std::filesystem::file_status parent_status =
        std::filesystem::symlink_status(parent, error);
    if (error || std::filesystem::is_symlink(parent_status) ||
        !std::filesystem::is_directory(parent_status)) {
        return false;
    }
    std::ofstream helper{std::string{helper_path}, std::ios::binary | std::ios::trunc};
    helper << "#!/bin/sh\n"
              "cat /proc/self/cgroup > /run/omarchy-privilege-lab/recovery-helper-cgroup\n"
              "setsid sh -c 'cat /proc/self/cgroup > "
              "/run/omarchy-privilege-lab/recovery-descendant-cgroup; : > "
              "/run/omarchy-privilege-lab/recovery-descendant-ready; while :; do sleep 1; done' "
              "&\n"
              "for attempt in $(seq 1 100); do\n"
              "  test -f /run/omarchy-privilege-lab/recovery-descendant-ready && exit 0\n"
              "  sleep 0.01\n"
              "done\n"
              "exit 1\n";
    helper.close();
    return helper.good() && ::chmod(std::string{helper_path}.c_str(), 0700) == 0;
}

[[nodiscard]] auto read_cgroup_canary(const std::string_view path) -> std::optional<std::string> {
    std::ifstream input{std::string{path}, std::ios::binary};
    std::string contents{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
    return input.is_open() && !contents.empty() ? std::optional<std::string>{std::move(contents)}
                                                : std::nullopt;
}

[[nodiscard]] auto has_recovery_cgroup() -> bool {
    const std::filesystem::path root{"/sys/fs/cgroup"};
    const std::filesystem::directory_iterator entries{root};
    return std::ranges::any_of(entries, [](const std::filesystem::directory_entry &entry) {
        return entry.is_directory() &&
               entry.path().filename().string().starts_with(recovery_prefix);
    });
}

[[nodiscard]] auto canaries_prove_same_recovery_cgroup() -> bool {
    const auto helper = read_cgroup_canary(helper_cgroup_canary);
    const auto descendant = read_cgroup_canary(descendant_cgroup_canary);
    return helper.has_value() && descendant.has_value() && *helper == *descendant &&
           helper->contains("0::/omarchy-privilege-recovery-");
}

[[nodiscard]] auto emit_containment_marker() -> bool {
    if (::fcntl(3, F_GETFD) == -1) {
        return true;
    }
    std::ofstream marker{"/proc/self/fd/3"};
    marker << "OMARCHY_PRIVILEGE_LAB recovery_helper_cgroup_contained passed\n";
    return marker.good();
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    if (argc != 2 || std::string_view{argv[1]} != "run" || !require_disposable_guest()) {
        return EXIT_FAILURE;
    }
    (void)::unlink(std::string{helper_cgroup_canary}.c_str());
    (void)::unlink(std::string{descendant_cgroup_canary}.c_str());
    (void)::unlink(std::string{descendant_ready_path}.c_str());
    if (!write_test_helper() || has_recovery_cgroup()) {
        std::cerr << "recovery fixture could not create a clean fixed helper path\n";
        return EXIT_FAILURE;
    }
    const auto recovered =
        omarchy::privilege::RecoveryAdmissionTestAccess::fixed_helper_containment();
    const bool contained = canaries_prove_same_recovery_cgroup();
    const bool cleaned = !has_recovery_cgroup();
    (void)::unlink(std::string{helper_path}.c_str());
    if (!recovered.has_value() || !contained || !cleaned) {
        std::cerr << "recovery containment result did not satisfy its fixed-helper contract\n";
        return EXIT_FAILURE;
    }
    return emit_containment_marker() ? EXIT_SUCCESS : EXIT_FAILURE;
}
