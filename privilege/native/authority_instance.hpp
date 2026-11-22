#pragma once

#include "policy_image.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>

namespace omarchy::privilege {

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
class AuthorityInstanceTestAccess;
#endif
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
class BrokerStatusServerTestAccess;
#endif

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

struct ClosingManagedAuthorityObservation final {
    ProcessIdentity process;
    NamespaceIdentity mount_namespace{};
    Bytes system_bus_owner;
    BootIdentity boot;
    PolicyGeneration generation{};
    Bytes record_digest;
};

struct MaintenanceAuthorityObservation final {
    ProcessIdentity process;
    NamespaceIdentity mount_namespace{};
    Bytes system_bus_owner;
    NamespaceIdentity host_mount_namespace{};
};

// Holds a kernel reference to the verified authority. It exposes no process-signaling API.
class PinnedClosingManagedAuthority final {
  public:
    PinnedClosingManagedAuthority(const PinnedClosingManagedAuthority &) = delete;
    auto operator=(const PinnedClosingManagedAuthority &)
        -> PinnedClosingManagedAuthority & = delete;
    PinnedClosingManagedAuthority(PinnedClosingManagedAuthority &&) noexcept;
    auto operator=(PinnedClosingManagedAuthority &&) noexcept -> PinnedClosingManagedAuthority &;
    ~PinnedClosingManagedAuthority();

    [[nodiscard]] auto observation() const noexcept -> const ClosingManagedAuthorityObservation &;
    [[nodiscard]] auto exited() const -> Result<bool>;
    // Requires this exact process to have exited and a distinct stock authority in maintenance.
    [[nodiscard]] auto observe_stock_replacement() const -> Result<MaintenanceAuthorityObservation>;
    [[nodiscard]] static auto capture() -> Result<PinnedClosingManagedAuthority>;

  private:
    [[nodiscard]] auto teardown_for_interrupted_recovery() const -> Result<void>;
    friend auto recover_interrupted_authentication(const RequestId &id) -> Result<void>;

    struct State;
    explicit PinnedClosingManagedAuthority(std::unique_ptr<State> state) noexcept;

    std::unique_ptr<State> state_;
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
    [[nodiscard]] auto broker_boot_identity() const noexcept -> const BootIdentity & {
        return instance_.broker_boot_identity;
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
#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
    friend class AuthorityInstanceTestAccess;
#endif
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
    friend class BrokerStatusServerTestAccess;
#endif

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
// Replaces a previously prepared authority only after the native cold-runtime proof, including
// the paired masks, has closed the old runtime at the same policy generation.
[[nodiscard]] auto prepare_profile_for_reactivation(const ProfileManifest &manifest)
    -> Result<PreparedAuthorityInstance>;
// Recover only the currently enabled, root-recorded stock-polkit instance after broker restart.
[[nodiscard]] auto load_active_instance() -> Result<AuthorityInstance>;
[[nodiscard]] auto verify_instance(const AuthorityInstance &instance) -> Result<void>;
// Verifies a retained active instance while lifecycle closure may have durably switched the
// authority record to maintenance mode. It never constructs an active capability.
[[nodiscard]] auto verify_closing_instance(const AuthorityInstance &instance) -> Result<void>;
// Checks exact current enabled authority-record bytes against the digest published by the
// closed-runtime witness. The caller holds the lifecycle write lock and has verified instance.
[[nodiscard]] auto verify_active_instance_record_digest(const AuthorityInstance &instance,
                                                        const Bytes &published_digest)
    -> Result<void>;
// This exact-byte comparison is the production authority-record binding used by active handoff
// verification. Both digests must be complete SHA-256 values.
[[nodiscard]] auto active_authority_record_digest_matches_published(const Bytes &current_digest,
                                                                    const Bytes &published_digest)
    -> bool;
// Recover and verify only a root-recorded maintenance instance for a closed runtime.
[[nodiscard]] auto load_prepared_instance() -> Result<PreparedAuthorityInstance>;
[[nodiscard]] auto verify_prepared_instance(const PreparedAuthorityInstance &instance)
    -> Result<void>;
// Reads the exact durable authority record and verifies its live managed authority for closure.
[[nodiscard]] auto observe_closing_managed_authority()
    -> Result<ClosingManagedAuthorityObservation>;
[[nodiscard]] auto observe_maintenance_authority() -> Result<MaintenanceAuthorityObservation>;
// Closes only the durable lifecycle marker after a post-acknowledgement handoff failure. It does
// not run a policy transition or change the profile epoch.
[[nodiscard]] auto persist_maintenance_after_admission_handoff_failure() -> Result<void>;
// Closes the durable lifecycle marker for an authenticated upgrade. Unlike the handoff-failure
// recovery, this accepts a deliberately disabled or already-maintenance legacy runtime. It does
// not run a policy transition, open admission, or change the profile epoch.
[[nodiscard]] auto persist_maintenance_for_upgrade_closure() -> Result<void>;
[[nodiscard]] auto enter_maintenance() -> Result<void>;

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
// Fixture-only access to parser and binding contracts. It does not construct an authority.
class AuthorityInstanceTestAccess final {
  public:
    [[nodiscard]] static auto record_matches_for_test(std::string_view actual_mode,
                                                      std::string_view expected_mode,
                                                      const std::string &record,
                                                      const AuthorityInstance &instance) -> bool;
    [[nodiscard]] static auto prepared_receipt_matches_for_test(std::string_view receipt,
                                                                const ProfileId &profile,
                                                                PolicyGeneration generation,
                                                                const Bytes &record_digest) -> bool;
    [[nodiscard]] static auto record_digest_matches_for_test(std::string_view record,
                                                             const Bytes &digest) -> bool;
    [[nodiscard]] static auto
    admission_handoff_mode_permissions_are_safe_for_test(unsigned int permissions) -> bool;
    [[nodiscard]] static auto maintenance_process_uid_for_test(std::string_view status)
        -> std::optional<UserId>;
    // This test-only seam operates on a caller-owned temporary file. Production always validates
    // the fixed root-owned mode path and all root-owned ancestors.
    [[nodiscard]] static auto
    persist_maintenance_after_admission_handoff_failure_for_test(const std::filesystem::path &path)
        -> Result<void>;
    [[nodiscard]] static auto
    persist_maintenance_for_upgrade_closure_for_test(const std::filesystem::path &path)
        -> Result<void>;
};
#endif

} // namespace omarchy::privilege
