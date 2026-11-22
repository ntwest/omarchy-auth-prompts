#pragma once

#include "types.hpp"

#include <array>
#include <filesystem>
#include <string>
#include <vector>

namespace omarchy::privilege {

class BrokerStatusServer;
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
class PolicyImageTestAccess;
#endif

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

// A frozen-artifact inspection result. Unlike ProfileManifest, this cannot be prepared,
// activated, or used by active runtime eligibility.
struct OfflineProfileInspection final {
    ProfileId profile;
    Bytes source_tree_digest;
    Bytes image_digest;
    Bytes verity_digest;
    Bytes review_evidence_digest;
};

// An immutable admission record derived only from a freshly captured active profile. It retains
// the reviewed generic-exec mappings together with the authority tuple they were verified for.
class VerifiedRuntimeEligibility final {
  public:
    [[nodiscard]] static auto capture_active(const AuthorityInstance &authority)
        -> Result<VerifiedRuntimeEligibility>;

    [[nodiscard]] auto allows(const Invocation &invocation) const noexcept -> bool;
    [[nodiscard]] auto matches(const AuthorityInstance &authority) const noexcept -> bool;

  private:
    friend class BrokerStatusServer;
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
    friend class PolicyImageTestAccess;
    [[nodiscard]] static auto
    runtime_eligibility_is_allowed_for_test(const Bytes &metadata, const Bytes &enrollment,
                                            const Bytes &review, const ImageMeasurement &image,
                                            const AuthorityInstance &authority,
                                            const Invocation &invocation) -> Result<bool>;
#endif

    VerifiedRuntimeEligibility(ProfileId profile, BootIdentity boot, PolicyGeneration generation,
                               std::vector<ExecutableActionMapping> mappings) noexcept;
    [[nodiscard]] static auto bind_captured_profile(const ProfileManifest &manifest,
                                                    const AuthorityInstance &authority)
        -> Result<VerifiedRuntimeEligibility>;

    ProfileId profile_;
    BootIdentity boot_;
    PolicyGeneration generation_{};
    std::vector<ExecutableActionMapping> mappings_;
};

[[nodiscard]] auto capture_profile(const ProfileSources &sources) -> Result<ProfileManifest>;
[[nodiscard]] auto measure_profile_sources(const ProfileSources &sources) -> Result<Bytes>;
// Measures only root-owned, no-follow source trees. This is for a fixed staged preview and does
// not admit the directories as an active profile.
[[nodiscard]] auto measure_root_owned_profile_sources(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories)
    -> Result<Bytes>;
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
// Uninstalled fixture seam for exercising the same source-tree hash on temporary test trees.
[[nodiscard]] auto measure_profile_source_directories_for_test(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories)
    -> Result<Bytes>;
[[nodiscard]] auto verify_live_profile_source_directories_for_test(
    const std::array<std::filesystem::path, policy_source_directory_count> &source_directories,
    const Bytes &expected_digest) -> Result<void>;
#endif
[[nodiscard]] auto measure_profile_image(const std::filesystem::path &image)
    -> Result<ImageMeasurement>;
// Rechecks the live stock-polkit directories against this authority's reviewed profile.
enum class ProfileSourceVerification { exact, closure };
[[nodiscard]] auto verify_live_profile_sources(
    const AuthorityInstance &authority,
    ProfileSourceVerification verification = ProfileSourceVerification::exact) -> Result<void>;
// Checks a frozen image, enrollment, and review without measuring live policy source trees.
[[nodiscard]] auto inspect_profile_image(const ProfileSources &sources)
    -> Result<OfflineProfileInspection>;
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
// Uninstalled fixture seam for the non-authorizing enrollment/review/image inspection.
[[nodiscard]] auto inspect_profile_image_documents_for_test(const Bytes &enrollment,
                                                            const Bytes &review,
                                                            const ImageMeasurement &image)
    -> Result<OfflineProfileInspection>;
#endif
// SHA-256 of bounded canonical authority-record bytes. This is a pure integrity helper.
[[nodiscard]] auto authority_record_digest(std::string_view contents) -> Result<Bytes>;
[[nodiscard]] auto current_boot_identity() -> Result<BootIdentity>;
[[nodiscard]] auto current_profile_epoch() -> Result<PolicyGeneration>;

} // namespace omarchy::privilege
