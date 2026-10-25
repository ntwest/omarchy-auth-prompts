#pragma once

#include "policy_image.hpp"

#include <filesystem>
#include <optional>
#include <string_view>

namespace omarchy::privilege {

enum class StockPolkitVersion {
    version_127_3,
    version_128_1,
};

struct StockPolkitPackage final {
    StockPolkitVersion release;
    std::string_view version;
    std::filesystem::path authority_executable;
    std::filesystem::path package_description;
};

// This pure lookup recognizes packaged releases; it does not authorize a transition.
[[nodiscard]] auto supported_stock_polkit_package(std::string_view version)
    -> std::optional<StockPolkitPackage>;

[[nodiscard]] auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance>;
// Recover only the currently enabled, root-recorded stock-polkit instance after broker restart.
[[nodiscard]] auto load_active_instance() -> Result<AuthorityInstance>;
[[nodiscard]] auto verify_instance(const AuthorityInstance &instance) -> Result<void>;
[[nodiscard]] auto enter_maintenance() -> Result<void>;

} // namespace omarchy::privilege
