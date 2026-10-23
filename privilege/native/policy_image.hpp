#pragma once

#include "types.hpp"

#include <array>
#include <filesystem>
#include <string>
#include <vector>

namespace omarchy::privilege {

inline constexpr std::size_t policy_source_directory_count{8U};

struct ExecutableActionMapping final {
    std::filesystem::path executable_path;
    std::string action_id;
    std::string argv1;
    bool reviewed{};

    auto operator==(const ExecutableActionMapping &) const -> bool = default;
};

struct ProfileSources final {
    std::array<std::filesystem::path, policy_source_directory_count> source_directories;
    std::filesystem::path compiled_action_directory;
    std::filesystem::path compiled_rules_directory;
    std::filesystem::path source_build_path;
    std::filesystem::path image_path;
    std::filesystem::path enrollment_path;
    std::filesystem::path review_evidence_path;
};

struct ProfileManifest final {
    ProfileId id;
    std::array<std::filesystem::path, policy_source_directory_count> source_directories;
    std::filesystem::path compiled_action_directory;
    std::filesystem::path compiled_rules_directory;
    std::filesystem::path source_build_path;
    std::filesystem::path image_path;
    std::filesystem::path enrollment_path;
    std::filesystem::path review_evidence_path;
    Bytes source_tree_digest;
    Bytes image_digest;
    Bytes verity_digest;
    Bytes reviewed_non_retention_evidence;
    std::vector<ExecutableActionMapping> mappings;
    PolicyGeneration capture_epoch{};
    BootIdentity capture_boot_identity;
};

struct ImageMeasurement final {
    Bytes digest;
    Bytes verity_digest;
    std::uint64_t device{};
    std::uint64_t inode{};
};

[[nodiscard]] auto capture_profile(const ProfileSources &sources) -> Result<ProfileManifest>;
[[nodiscard]] auto measure_profile_sources(const ProfileSources &sources) -> Result<Bytes>;
[[nodiscard]] auto measure_profile_image(const std::filesystem::path &image)
    -> Result<ImageMeasurement>;
[[nodiscard]] auto current_boot_identity() -> Result<BootIdentity>;
[[nodiscard]] auto current_profile_epoch() -> Result<PolicyGeneration>;

} // namespace omarchy::privilege
