#include "profile_preparer.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::string_view, policy_source_directory_count> policy_source_directories{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

constexpr std::string_view compiled_action_directory{"/usr/share/polkit-1/actions"};
constexpr std::string_view compiled_rules_directory{"/usr/share/polkit-1/rules.d"};
constexpr std::string_view source_build_path{"/usr/lib/polkit-1/polkitd"};
constexpr std::string_view default_image_path{"/var/lib/omarchy-privilege/policy.squashfs"};
constexpr std::string_view default_enrollment_path{"/etc/omarchy-privilege/policy.enrollment"};
constexpr std::string_view default_review_evidence_path{"/etc/omarchy-privilege/policy.review"};
constexpr std::string_view staged_preview_root{
    "/var/lib/omarchy-privilege-staging/policy-previews"};

[[nodiscard]] auto canonical_sha256(const std::string_view value) -> bool {
    return value.size() == 64U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto safe_administrator_path(const std::string_view value) -> bool {
    if (value.empty() || value.contains('\0')) {
        return false;
    }
    const std::filesystem::path path{std::string{value}};
    return path.is_absolute() && path != path.root_path() && path == path.lexically_normal();
}

[[nodiscard]] auto fixed_sources(const std::filesystem::path &image,
                                 const std::filesystem::path &enrollment,
                                 const std::filesystem::path &review) -> ProfileSources {
    return {
        .source_directories =
            {
                std::filesystem::path{policy_source_directories[0U]},
                std::filesystem::path{policy_source_directories[1U]},
                std::filesystem::path{policy_source_directories[2U]},
                std::filesystem::path{policy_source_directories[3U]},
                std::filesystem::path{policy_source_directories[4U]},
                std::filesystem::path{policy_source_directories[5U]},
                std::filesystem::path{policy_source_directories[6U]},
                std::filesystem::path{policy_source_directories[7U]},
            },
        .compiled_action_directory = std::filesystem::path{compiled_action_directory},
        .compiled_rules_directory = std::filesystem::path{compiled_rules_directory},
        .source_build_path = std::filesystem::path{source_build_path},
        .image_path = image,
        .enrollment_path = enrollment,
        .review_evidence_path = review,
    };
}

[[nodiscard]] auto default_sources() -> ProfileSources {
    return fixed_sources(std::filesystem::path{default_image_path},
                         std::filesystem::path{default_enrollment_path},
                         std::filesystem::path{default_review_evidence_path});
}

[[nodiscard]] auto staged_sources(const std::string_view machine,
                                  const std::string_view snapshot_id) -> ProfileSources {
    const std::filesystem::path tree = std::filesystem::path{staged_preview_root} /
                                       std::string{machine} / std::string{snapshot_id} / "tree";
    ProfileSources sources{};
    for (std::size_t index{}; index < sources.source_directories.size(); ++index) {
        sources.source_directories[index] = tree / std::to_string(index);
    }
    return sources;
}

} // namespace

auto is_profile_preparer_administrator(const UserId real_uid, const UserId effective_uid) -> bool {
    constexpr UserId root_uid{0U};
    return real_uid == root_uid && effective_uid == root_uid;
}

auto parse_profile_preparer_command(const std::span<const std::string_view> arguments)
    -> Result<ProfilePreparerCommand> {
    if (arguments.size() == 1U) {
        if (arguments[0] == "measure-sources") {
            return ProfilePreparerCommand{
                .operation = ProfilePreparerOperation::measure_sources,
                .sources = default_sources(),
                .candidate_sha256 = {},
                .snapshot_id = {},
            };
        }
        if (arguments[0] == "status") {
            return ProfilePreparerCommand{
                .operation = ProfilePreparerOperation::status,
                .sources = default_sources(),
                .candidate_sha256 = {},
                .snapshot_id = {},
            };
        }
        if (arguments[0] == "maintenance") {
            return ProfilePreparerCommand{
                .operation = ProfilePreparerOperation::maintenance,
                .sources = default_sources(),
                .candidate_sha256 = {},
                .snapshot_id = {},
            };
        }
        return std::unexpected{Error::invalid_input};
    }
    if (arguments.size() == 4U && arguments[0] == "measure-staged-sources" &&
        canonical_sha256(arguments[1]) && (arguments[2] == "main" || arguments[2] == "laptop") &&
        canonical_sha256(arguments[3])) {
        return ProfilePreparerCommand{
            .operation = ProfilePreparerOperation::measure_staged_sources,
            .sources = staged_sources(arguments[2], arguments[3]),
            .candidate_sha256 = std::string{arguments[1]},
            .snapshot_id = std::string{arguments[3]},
        };
    }
    if (arguments.size() != 4U ||
        (arguments[0] != "inspect" && arguments[0] != "inspect-image" &&
         arguments[0] != "activate" && arguments[0] != "prepare" &&
         arguments[0] != "prepare-reactivation") ||
        !safe_administrator_path(arguments[1]) || !safe_administrator_path(arguments[2]) ||
        !safe_administrator_path(arguments[3])) {
        return std::unexpected{Error::invalid_input};
    }
    return ProfilePreparerCommand{
        .operation = arguments[0] == "inspect"         ? ProfilePreparerOperation::inspect
                     : arguments[0] == "inspect-image" ? ProfilePreparerOperation::inspect_image
                     : arguments[0] == "activate"      ? ProfilePreparerOperation::activate
                     : arguments[0] == "prepare" ? ProfilePreparerOperation::prepare
                                                 : ProfilePreparerOperation::prepare_reactivation,
        .sources = fixed_sources(std::filesystem::path{std::string{arguments[1]}},
                                 std::filesystem::path{std::string{arguments[2]}},
                                 std::filesystem::path{std::string{arguments[3]}}),
        .candidate_sha256 = {},
        .snapshot_id = {},
    };
}

} // namespace omarchy::privilege
