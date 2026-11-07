#pragma once

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace omarchy::privilege {

constexpr std::uint64_t maximum_upgrade_epoch{9'223'372'036'854'775'806ULL};
constexpr std::size_t maximum_upgrade_record_bytes{std::size_t{16U} * 1024U};
constexpr std::size_t maximum_legacy_inventory_bytes{std::size_t{1024U} * 1024U};

enum class UpgradeMachine {
    main,
    laptop,
};

enum class GuardOperation {
    inspect,
    close,
    advance,
    cold,
    retire,
    reconcile,
};

enum class GuardProofKind {
    inventory,
    modern_settlement,
    legacy_closure,
    epoch_transition,
    legacy_adoption,
    historical_retirement,
    reconciliation,
};

enum class GuardReconciliation {
    not_applicable,
    old_closed,
    old_active,
    prepared,
    acknowledged,
};

struct UpgradePlan final {
    UpgradeMachine machine{UpgradeMachine::main};
    std::string candidate_sha256;
    std::string legacy_inventory_sha256;
    std::string boot_sha256;
    std::string nonce;
    std::string old_policy_sha256;
    std::string old_public_sha256;
    std::string old_profile_sha256;
    std::uint64_t old_epoch{};
    std::uint64_t target_generation{};
    std::string identity_manifest_sha256;
    std::string backup_manifest_sha256;
    std::string target_manifest_sha256;
    ProcessId old_broker_pid{};
    ProcessStartIdentity old_broker_start{};
    ProcessId old_seat_pid{};
    ProcessStartIdentity old_seat_start{};
    ProcessId old_authority_pid{};
    ProcessStartIdentity old_authority_start{};
    std::string old_authority_bus_owner;
    NamespaceIdentity old_authority_namespace_device{};
    NamespaceIdentity old_authority_namespace_inode{};
};

struct GuardReceipt final {
    GuardOperation operation{GuardOperation::inspect};
    UpgradeMachine machine{UpgradeMachine::main};
    std::string plan_sha256;
    std::string candidate_sha256;
    std::string nonce;
    std::string boot_sha256;
    std::uint64_t before_epoch{};
    std::uint64_t after_epoch{};
    PolicyGeneration policy_generation{};
    GuardProofKind proof_kind{GuardProofKind::inventory};
    GuardReconciliation reconciliation{GuardReconciliation::not_applicable};
    std::size_t active_committed_jobs{};
    std::string evidence_sha256;
};

struct LegacyArtifact final {
    std::string role;
    std::string path;
    bool present{};
    UserId uid{};
    UserId gid{};
    std::string mode;
    std::string sha256;
};

struct LegacyInventory final {
    std::vector<LegacyArtifact> artifacts;
};

[[nodiscard]] auto encode_upgrade_plan(const UpgradePlan &plan) -> Result<std::string>;
[[nodiscard]] auto parse_upgrade_plan(std::string_view contents) -> Result<UpgradePlan>;
[[nodiscard]] auto encode_guard_receipt(const GuardReceipt &receipt) -> Result<std::string>;
[[nodiscard]] auto parse_guard_receipt(std::string_view contents) -> Result<GuardReceipt>;
struct UpgradeRuntimeRole final {
    std::string_view role;
    std::string_view path;
};

[[nodiscard]] auto upgrade_runtime_roles() -> std::span<const UpgradeRuntimeRole>;
[[nodiscard]] auto parse_legacy_inventory(std::string_view contents) -> Result<LegacyInventory>;

// Parsing a record is evidence capture, never compatibility authorization.
[[nodiscard]] auto sha256_hex(std::string_view contents) -> std::string;

} // namespace omarchy::privilege
