#pragma once

#include "policy_image.hpp"
#include "types.hpp"

#include <span>
#include <string>
#include <string_view>

namespace omarchy::privilege {

enum class ProfilePreparerOperation {
    measure_sources,
    measure_staged_sources,
    inspect,
    inspect_image,
    activate,
    prepare,
    prepare_reactivation,
    status,
    maintenance,
};

struct ProfilePreparerCommand final {
    ProfilePreparerOperation operation;
    ProfileSources sources;
    std::string candidate_sha256;
    std::string snapshot_id;
};

// This only decides whether an administrative operation may be attempted.
[[nodiscard]] auto is_profile_preparer_administrator(UserId real_uid, UserId effective_uid) -> bool;

// This only validates root-administrator command shapes. It performs no filesystem access.
[[nodiscard]] auto parse_profile_preparer_command(std::span<const std::string_view> arguments)
    -> Result<ProfilePreparerCommand>;

} // namespace omarchy::privilege
