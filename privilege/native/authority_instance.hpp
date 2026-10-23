#pragma once

#include "policy_image.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance>;
[[nodiscard]] auto verify_instance(const AuthorityInstance &instance) -> Result<void>;
[[nodiscard]] auto enter_maintenance() -> Result<void>;

} // namespace omarchy::privilege
