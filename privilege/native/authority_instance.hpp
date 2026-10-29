#pragma once

#include "policy_image.hpp"

#include <filesystem>
#include <optional>
#include <string_view>
#include <utility>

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

// A maintenance-mode authority verified from the same root-owned evidence as an active
// authority. It cannot be converted to AuthorityInstance or used by active-only APIs.
class PreparedAuthorityInstance final {
  public:
    PreparedAuthorityInstance(const PreparedAuthorityInstance &) = delete;
    auto operator=(const PreparedAuthorityInstance &) -> PreparedAuthorityInstance & = delete;
    PreparedAuthorityInstance(PreparedAuthorityInstance &&) noexcept = default;
    auto operator=(PreparedAuthorityInstance &&) noexcept -> PreparedAuthorityInstance & = default;
    ~PreparedAuthorityInstance() = default;

    [[nodiscard]] auto profile() const noexcept -> const ProfileId & { return instance_.profile; }
    [[nodiscard]] auto policy_generation() const noexcept -> PolicyGeneration {
        return instance_.policy_generation;
    }
    [[nodiscard]] auto authority_record_digest() const noexcept -> const Bytes & {
        return authority_record_digest_;
    }

  private:
    explicit PreparedAuthorityInstance(AuthorityInstance instance, Bytes authority_record_digest)
        : instance_(std::move(instance)),
          authority_record_digest_(std::move(authority_record_digest)) {}

    friend auto load_prepared_instance() -> Result<PreparedAuthorityInstance>;
    friend auto verify_prepared_instance(const PreparedAuthorityInstance &instance) -> Result<void>;
    friend auto prepare_profile(const ProfileManifest &manifest)
        -> Result<PreparedAuthorityInstance>;

    AuthorityInstance instance_;
    Bytes authority_record_digest_;
};

// This pure lookup recognizes packaged releases; it does not authorize a transition.
[[nodiscard]] auto supported_stock_polkit_package(std::string_view version)
    -> std::optional<StockPolkitPackage>;

[[nodiscard]] auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance>;
// Prepare a maintenance-only authority. This never publishes enabled mode or routes.
[[nodiscard]] auto prepare_profile(const ProfileManifest &manifest)
    -> Result<PreparedAuthorityInstance>;
// Recover only the currently enabled, root-recorded stock-polkit instance after broker restart.
[[nodiscard]] auto load_active_instance() -> Result<AuthorityInstance>;
[[nodiscard]] auto verify_instance(const AuthorityInstance &instance) -> Result<void>;
// Recover and verify only a root-recorded maintenance instance for a closed runtime.
[[nodiscard]] auto load_prepared_instance() -> Result<PreparedAuthorityInstance>;
[[nodiscard]] auto verify_prepared_instance(const PreparedAuthorityInstance &instance)
    -> Result<void>;
[[nodiscard]] auto enter_maintenance() -> Result<void>;

} // namespace omarchy::privilege
