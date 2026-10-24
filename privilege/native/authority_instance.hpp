#pragma once

#include "policy_image.hpp"

namespace omarchy::privilege {

[[nodiscard]] auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance>;
// Recover only the currently enabled, root-recorded stock-polkit instance after broker restart.
[[nodiscard]] auto load_active_instance() -> Result<AuthorityInstance>;
[[nodiscard]] auto verify_instance(const AuthorityInstance &instance) -> Result<void>;
[[nodiscard]] auto enter_maintenance() -> Result<void>;

} // namespace omarchy::privilege
