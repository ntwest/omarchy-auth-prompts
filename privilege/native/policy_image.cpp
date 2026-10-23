#include "policy_image.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::array<std::string_view, policy_source_directory_count> expected_sources{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

auto contains_nul(const std::string &value) -> bool { return value.contains('\0'); }

auto valid_path(const std::filesystem::path &path) -> bool {
    return path.is_absolute() && !path.empty();
}

auto valid_digest(const Bytes &digest) -> bool { return digest.size() == 32U; }

auto valid_sources(const ProfileSources &sources) -> bool {
    for (std::size_t index = 0U; index < expected_sources.size(); ++index) {
        if (sources.source_directories[index] != expected_sources[index]) {
            return false;
        }
    }
    return sources.compiled_action_directory == expected_sources[6] &&
           sources.compiled_rules_directory == expected_sources[7];
}

auto valid_mapping(const ExecutableActionMapping &mapping) -> bool {
    return valid_path(mapping.executable_path) && !mapping.action_id.empty() &&
           !mapping.argv1.empty() && mapping.reviewed && !contains_nul(mapping.action_id) &&
           !contains_nul(mapping.argv1);
}

auto duplicate_mapping(const std::vector<ExecutableActionMapping> &mappings) -> bool {
    return std::ranges::adjacent_find(mappings, [](const ExecutableActionMapping &left,
                                                   const ExecutableActionMapping &right) {
               return left.executable_path == right.executable_path && left.argv1 == right.argv1;
           }) != mappings.end();
}

auto profile_id(const ProfileSources &sources) -> ProfileId {
    Bytes value = sources.image_digest;
    value.insert(value.end(), sources.verity_digest.begin(), sources.verity_digest.end());
    return ProfileId{.value = std::move(value)};
}

} // namespace

auto capture_profile(const ProfileSources &sources) -> Result<ProfileManifest> {
    if (!valid_sources(sources) || !valid_path(sources.source_build_path) ||
        !valid_path(sources.image_path) || !valid_digest(sources.image_digest) ||
        !valid_digest(sources.verity_digest) || sources.reviewed_non_retention_evidence.empty() ||
        sources.mappings.empty() || !std::ranges::all_of(sources.mappings, valid_mapping)) {
        return std::unexpected{Error::invalid_input};
    }

    auto mappings = sources.mappings;
    std::ranges::sort(
        mappings, [](const ExecutableActionMapping &left, const ExecutableActionMapping &right) {
            if (left.executable_path != right.executable_path) {
                return left.executable_path.native() < right.executable_path.native();
            }
            return left.argv1 < right.argv1;
        });
    if (duplicate_mapping(mappings)) {
        return std::unexpected{Error::unsupported_operation};
    }

    return ProfileManifest{
        .id = profile_id(sources),
        .source_directories = sources.source_directories,
        .compiled_action_directory = sources.compiled_action_directory,
        .compiled_rules_directory = sources.compiled_rules_directory,
        .source_build_path = sources.source_build_path,
        .image_path = sources.image_path,
        .image_digest = sources.image_digest,
        .verity_digest = sources.verity_digest,
        .reviewed_non_retention_evidence = sources.reviewed_non_retention_evidence,
        .mappings = std::move(mappings),
    };
}

} // namespace omarchy::privilege
