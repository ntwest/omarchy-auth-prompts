#include "authority_instance.hpp"
#include "profile_preparer.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

constexpr std::array<std::string_view, 8U> expected_source_directories{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

[[nodiscard]] auto requires_real_and_effective_root_for_administration() -> bool {
    return privilege::is_profile_preparer_administrator(privilege::UserId{0U},
                                                        privilege::UserId{0U}) &&
           !privilege::is_profile_preparer_administrator(privilege::UserId{1000U},
                                                         privilege::UserId{0U}) &&
           !privilege::is_profile_preparer_administrator(privilege::UserId{0U},
                                                         privilege::UserId{1000U}) &&
           !privilege::is_profile_preparer_administrator(privilege::UserId{1000U},
                                                         privilege::UserId{1000U});
}

[[nodiscard]] auto parses_measure_sources_with_fixed_sources() -> bool {
    constexpr std::array<std::string_view, 1U> arguments{"measure-sources"};
    const auto parsed = privilege::parse_profile_preparer_command(arguments);
    if (!parsed.has_value() ||
        parsed->operation != privilege::ProfilePreparerOperation::measure_sources ||
        parsed->sources.compiled_action_directory != "/usr/share/polkit-1/actions" ||
        parsed->sources.compiled_rules_directory != "/usr/share/polkit-1/rules.d" ||
        parsed->sources.source_build_path != "/usr/lib/polkit-1/polkitd") {
        return false;
    }
    for (std::size_t index{}; index < expected_source_directories.size(); ++index) {
        if (parsed->sources.source_directories[index] != expected_source_directories[index]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto parses_staged_measurement_with_only_fixed_paths() -> bool {
    const std::string candidate(64U, 'a');
    const std::string snapshot(64U, 'b');
    const std::array<std::string_view, 4U> arguments{
        "measure-staged-sources",
        candidate,
        "main",
        snapshot,
    };
    const auto parsed = privilege::parse_profile_preparer_command(arguments);
    if (!parsed.has_value() ||
        parsed->operation != privilege::ProfilePreparerOperation::measure_staged_sources ||
        parsed->candidate_sha256 != candidate || parsed->snapshot_id != snapshot) {
        return false;
    }
    const std::filesystem::path root{"/var/lib/omarchy-privilege-staging/policy-previews/main"};
    for (std::size_t index{}; index < parsed->sources.source_directories.size(); ++index) {
        if (parsed->sources.source_directories[index] !=
            root / snapshot / "tree" / std::to_string(index)) {
            return false;
        }
    }
    constexpr std::array<std::string_view, 4U> bad_machine{
        "measure-staged-sources",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "desktop",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    constexpr std::array<std::string_view, 4U> bad_snapshot{
        "measure-staged-sources",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "main",
        "not-a-canonical-snapshot-id",
    };
    return !privilege::parse_profile_preparer_command(bad_machine).has_value() &&
           !privilege::parse_profile_preparer_command(bad_snapshot).has_value();
}

[[nodiscard]] auto parses_admin_commands_with_absolute_paths() -> bool {
    constexpr std::array<std::string_view, 4U> inspect{
        "inspect",
        "/var/lib/omarchy-privilege/policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 4U> activate{
        "activate",
        "/var/lib/omarchy-privilege/policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 4U> inspect_image{
        "inspect-image",
        "/var/lib/omarchy-privilege/policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 4U> prepare{
        "prepare",
        "/var/lib/omarchy-privilege/policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 4U> prepare_reactivation{
        "prepare-reactivation",
        "/var/lib/omarchy-privilege/policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 1U> status{"status"};
    constexpr std::array<std::string_view, 1U> maintenance{"maintenance"};
    const auto parsed_inspect = privilege::parse_profile_preparer_command(inspect);
    const auto parsed_activate = privilege::parse_profile_preparer_command(activate);
    const auto parsed_inspect_image = privilege::parse_profile_preparer_command(inspect_image);
    const auto parsed_prepare = privilege::parse_profile_preparer_command(prepare);
    const auto parsed_prepare_reactivation =
        privilege::parse_profile_preparer_command(prepare_reactivation);
    const auto parsed_status = privilege::parse_profile_preparer_command(status);
    const auto parsed_maintenance = privilege::parse_profile_preparer_command(maintenance);
    return parsed_inspect.has_value() &&
           parsed_inspect->operation == privilege::ProfilePreparerOperation::inspect &&
           parsed_inspect->sources.image_path == inspect[1] &&
           parsed_inspect->sources.enrollment_path == inspect[2] &&
           parsed_inspect->sources.review_evidence_path == inspect[3] &&
           parsed_activate.has_value() &&
           parsed_activate->operation == privilege::ProfilePreparerOperation::activate &&
           parsed_inspect_image.has_value() &&
           parsed_inspect_image->operation == privilege::ProfilePreparerOperation::inspect_image &&
           parsed_prepare.has_value() &&
           parsed_prepare->operation == privilege::ProfilePreparerOperation::prepare &&
           parsed_prepare_reactivation.has_value() &&
           parsed_prepare_reactivation->operation ==
               privilege::ProfilePreparerOperation::prepare_reactivation &&
           parsed_status.has_value() &&
           parsed_status->operation == privilege::ProfilePreparerOperation::status &&
           parsed_maintenance.has_value() &&
           parsed_maintenance->operation == privilege::ProfilePreparerOperation::maintenance;
}

static_assert(
    !std::is_convertible_v<privilege::PreparedAuthorityInstance, privilege::AuthorityInstance>);
static_assert(!std::is_default_constructible_v<privilege::PreparedAuthorityInstance>);

[[nodiscard]] auto refuses_missing_extra_relative_and_unsafe_paths() -> bool {
    constexpr std::array<std::string_view, 0U> empty{};
    constexpr std::array<std::string_view, 2U> missing{"inspect", "/image"};
    constexpr std::array<std::string_view, 2U> extra{"status", "extra"};
    constexpr std::array<std::string_view, 4U> relative{
        "inspect",
        "image",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    constexpr std::array<std::string_view, 4U> unsafe{
        "activate",
        "/var/lib/omarchy-privilege/../policy.squashfs",
        "/etc/omarchy-privilege/policy.enrollment",
        "/etc/omarchy-privilege/policy.review",
    };
    return !privilege::parse_profile_preparer_command(empty).has_value() &&
           !privilege::parse_profile_preparer_command(missing).has_value() &&
           !privilege::parse_profile_preparer_command(extra).has_value() &&
           !privilege::parse_profile_preparer_command(relative).has_value() &&
           !privilege::parse_profile_preparer_command(unsafe).has_value();
}

[[nodiscard]] auto unprivileged_binary_refuses_before_an_operation(const char *const binary)
    -> bool {
    if (::geteuid() == 0) {
        return true;
    }
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        ::execl(binary, binary, "measure-sources", nullptr);
        _exit(127);
    }
    int status{};
    return ::waitpid(child, &status, 0) == child && status != 0;
}

} // namespace

auto main(const int argc, char *const *const argv) -> int {
    return argc == 2 && parses_measure_sources_with_fixed_sources() &&
                   parses_staged_measurement_with_only_fixed_paths() &&
                   parses_admin_commands_with_absolute_paths() &&
                   refuses_missing_extra_relative_and_unsafe_paths() &&
                   requires_real_and_effective_root_for_administration() &&
                   unprivileged_binary_refuses_before_an_operation(argv[1])
               ? 0
               : 1;
}
