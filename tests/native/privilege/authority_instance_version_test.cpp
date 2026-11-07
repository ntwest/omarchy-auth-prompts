#include "authority_instance.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto recognizes_only_supported_stock_polkit_versions() -> bool {
    const auto legacy = privilege::supported_stock_polkit_package("127-3");
    const auto current = privilege::supported_stock_polkit_package("128-1");
    return legacy.has_value() && legacy->release == privilege::StockPolkitVersion::version_127_3 &&
           legacy->version == "127-3" &&
           legacy->authority_executable == "/usr/lib/polkit-1/polkitd" &&
           legacy->package_description == "/var/lib/pacman/local/polkit-127-3/desc" &&
           current.has_value() &&
           current->release == privilege::StockPolkitVersion::version_128_1 &&
           current->version == "128-1" &&
           current->authority_executable == "/usr/lib/polkit-1/polkitd" &&
           current->package_description == "/var/lib/pacman/local/polkit-128-1/desc";
}

[[nodiscard]] auto rejects_nearby_or_untrusted_package_versions() -> bool {
    constexpr std::string_view rejected_versions[]{
        "", "127.3", "128.1", "128-2", "1291", "/var/lib/pacman/local/polkit-128-1/desc", "128-1\n",
    };
    return std::ranges::all_of(rejected_versions, [](const std::string_view version) {
        return !privilege::supported_stock_polkit_package(version).has_value();
    });
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
class TemporaryModeDirectory final {
  public:
    TemporaryModeDirectory() {
        const std::filesystem::path temporary = std::filesystem::temp_directory_path();
        for (unsigned int attempt{}; attempt < 128U; ++attempt) {
            const std::filesystem::path candidate =
                temporary / ("omarchy-privilege-mode-" + std::to_string(::getpid()) + "-" +
                             std::to_string(attempt));
            std::error_code error;
            if (!std::filesystem::create_directory(candidate, error)) {
                continue;
            }
            std::filesystem::permissions(candidate, std::filesystem::perms::owner_all,
                                         std::filesystem::perm_options::replace, error);
            if (!error) {
                root_ = candidate;
                return;
            }
            std::filesystem::remove(candidate, error);
        }
    }

    TemporaryModeDirectory(const TemporaryModeDirectory &) = delete;
    auto operator=(const TemporaryModeDirectory &) -> TemporaryModeDirectory & = delete;
    TemporaryModeDirectory(TemporaryModeDirectory &&) = delete;
    auto operator=(TemporaryModeDirectory &&) -> TemporaryModeDirectory & = delete;

    ~TemporaryModeDirectory() {
        std::error_code error;
        std::filesystem::remove_all(root_, error);
    }

    [[nodiscard]] auto path() const -> const std::filesystem::path & { return root_; }

    [[nodiscard]] auto create_regular(const std::string_view name,
                                      const std::string_view contents) const -> bool {
        if (root_.empty()) {
            return false;
        }
        const std::filesystem::path destination = root_ / name;
        const int descriptor =
            ::open(destination.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U);
        if (descriptor < 0) {
            return false;
        }
        std::size_t offset{};
        while (offset < contents.size()) {
            const auto count =
                ::write(descriptor, contents.data() + offset, contents.size() - offset);
            if (count < 0 && errno == EINTR) {
                continue;
            }
            if (count <= 0) {
                (void)::close(descriptor);
                return false;
            }
            offset += static_cast<std::size_t>(count);
        }
        return ::fchmod(descriptor, 0600U) == 0 && ::fsync(descriptor) == 0 &&
               ::close(descriptor) == 0;
    }

  private:
    std::filesystem::path root_;
};

[[nodiscard]] auto reads_exactly(const std::filesystem::path &path, const std::string_view expected)
    -> bool {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    std::array<char, 64U> contents{};
    const auto count = ::read(descriptor, contents.data(), contents.size());
    const bool matches = count >= 0 && static_cast<std::size_t>(count) == expected.size() &&
                         std::string_view{contents.data(), expected.size()} == expected;
    return ::close(descriptor) == 0 && matches;
}

[[nodiscard]] auto upgrade_closure_mode_transition_is_durable_and_bounded() -> bool {
    constexpr std::array<std::string_view, 3U> accepted{
        "enabled\n",
        "disabled\n",
        "maintenance\n",
    };
    const bool transitions = std::ranges::all_of(accepted, [](const std::string_view initial) {
        const TemporaryModeDirectory temporary;
        const std::filesystem::path mode = temporary.path() / "mode";
        return temporary.create_regular("mode", initial) &&
               privilege::AuthorityInstanceTestAccess::
                   persist_maintenance_for_upgrade_closure_for_test(mode)
                       .has_value() &&
               reads_exactly(mode, "maintenance\n");
    });

    const TemporaryModeDirectory malformed;
    const std::filesystem::path malformed_mode = malformed.path() / "mode";
    const TemporaryModeDirectory unsafe;
    const std::filesystem::path unsafe_mode = unsafe.path() / "mode";
    const TemporaryModeDirectory linked;
    const std::filesystem::path link_mode = linked.path() / "mode";
    const std::filesystem::path link_target = linked.path() / "target";
    const TemporaryModeDirectory handoff_failure;
    const std::filesystem::path handoff_failure_mode = handoff_failure.path() / "mode";
    return transitions && malformed.create_regular("mode", "unknown\n") &&
           !privilege::AuthorityInstanceTestAccess::
                persist_maintenance_for_upgrade_closure_for_test(malformed_mode)
                    .has_value() &&
           unsafe.create_regular("mode", "disabled\n") &&
           ::chmod(unsafe_mode.c_str(), 0660U) == 0 &&
           !privilege::AuthorityInstanceTestAccess::
                persist_maintenance_for_upgrade_closure_for_test(unsafe_mode)
                    .has_value() &&
           linked.create_regular("target", "enabled\n") &&
           ::symlink(link_target.c_str(), link_mode.c_str()) == 0 &&
           !privilege::AuthorityInstanceTestAccess::
                persist_maintenance_for_upgrade_closure_for_test(link_mode)
                    .has_value() &&
           handoff_failure.create_regular("mode", "disabled\n") &&
           !privilege::AuthorityInstanceTestAccess::
                persist_maintenance_after_admission_handoff_failure_for_test(handoff_failure_mode)
                    .has_value() &&
           reads_exactly(handoff_failure_mode, "disabled\n");
}

[[nodiscard]] auto rejects_malformed_or_ambiguous_maintenance_uid_status() -> bool {
    constexpr std::string_view valid_status{"Name:\tpolkitd\nUid:\t981\t981\t981\t981\n"};
    constexpr std::string_view invalid_statuses[]{
        "Uid:981\t981\t981\t981\n",
        "Uid:\t981\t981\t981\n",
        "Uid:\t981\t981\t981\t981\t981\n",
        "Uid:\t981\t982\t981\t981\n",
        "Uid:\t981\t981\t981\t18446744073709551616\n",
        "Uid:\t4294967296\t4294967296\t4294967296\t4294967296\n",
        "Uid:\t981\t981\t981\t981\nUid:\t981\t981\t981\t981\n",
        "Name:\tpolkitd\n",
    };
    return privilege::AuthorityInstanceTestAccess::maintenance_process_uid_for_test(valid_status) ==
               981U &&
           std::ranges::all_of(invalid_statuses, [](const std::string_view status) {
               return !privilege::AuthorityInstanceTestAccess::maintenance_process_uid_for_test(
                           status)
                           .has_value();
           });
}
#endif

} // namespace

auto main() -> int {
    return recognizes_only_supported_stock_polkit_versions() &&
                   rejects_nearby_or_untrusted_package_versions()
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
                   && rejects_malformed_or_ambiguous_maintenance_uid_status() &&
                   upgrade_closure_mode_transition_is_durable_and_bounded()
#endif
               ? 0
               : 1;
}
