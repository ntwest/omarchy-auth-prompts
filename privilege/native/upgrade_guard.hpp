#pragma once

#include "lifecycle_cold_runtime.hpp"
#include "upgrade_records.hpp"

#include <string>
#include <string_view>

#ifdef OMARCHY_PRIVILEGE_UPGRADE_GUARD_TEST_HARNESS
#include <optional>
#include <vector>
#endif

namespace omarchy::privilege {

struct UpgradeGuardRequest final {
    GuardOperation operation{GuardOperation::inspect};
    UpgradeMachine machine{UpgradeMachine::main};
    std::string candidate_sha256;
    std::string plan_sha256;
};

// Production resolves every path from the fixed root-owned upgrade tree. It never accepts a
// caller path, process assertion, or success value. A missing native proof refuses the operation.
[[nodiscard]] auto execute_upgrade_guard(const UpgradeGuardRequest &request)
    -> Result<GuardReceipt>;
// Reopens the fixed staged plan and native receipt publication named by a lifecycle-owned
// transition. This is root-internal evidence validation, not a caller-selectable approval path.
[[nodiscard]] auto
verify_historical_runtime_mask_transition(const HistoricalRuntimeMaskTransition &transition)
    -> Result<void>;

#ifdef OMARCHY_PRIVILEGE_UPGRADE_GUARD_TEST_HARNESS
// The harness supplies wire fixtures and observations in a separate, uninstalled target.
// It cannot publish production receipts or construct native authority.
struct UpgradeGuardTestBackend final {
    std::size_t active_committed_jobs{1U};
    bool boot_matches{true};
    bool executable_matches{true};
    bool pidfd_matches{true};
    bool cgroups_empty{true};
    bool helpers_retired{true};
    bool listener_absent{true};
    bool outcome_lock_matches{true};
    bool outcomes_terminal{true};
    bool legacy_closure_proved{true};
    bool close_receipt_proved{};
    bool modern_settlement_proved{true};
    bool old_authority_retired{};
    bool old_helpers_retired{};
    GuardReconciliation acknowledgement{GuardReconciliation::old_closed};
    std::uint64_t before_epoch{};
    std::uint64_t after_epoch{};
    std::size_t required_advance_receipts{};
    std::size_t contiguous_advance_receipts{};
    unsigned int publication_attempts{};
    unsigned int ledger_initializations{};
    unsigned int maintenance_transitions{};
    unsigned int historical_retirements{};
};

// Wire records pass through the production codecs, binding checks, chain verifier, publication
// selector, and reconciliation dispatch. Only kernel/file observations are supplied by the harness.
struct GuardReconciliationTestRecord final {
    std::string receipt_sha256;
    std::string receipt;
    std::string evidence;
};
struct GuardReconciliationTestFixture final {
    UpgradePlan plan;
    UpgradeGuardRequest request;
    PolicyGeneration epoch{};
    std::vector<GuardReconciliationTestRecord> records;
    std::optional<std::string> transaction;
    std::optional<std::string> active_witness;
    std::optional<std::string> published_witness;
    std::optional<std::string> fresh_prepared_witness;
    std::string target_manifest;
    std::string live_policy_sha256;
    std::string live_public_sha256;
    std::string live_image_sha256;
    bool target_inputs_measured{true};
    bool prepared_broker_closed{true};
    bool old_authority_alive{true};
    bool replacement_authority_matches{true};
    bool original_masks_owned{true};
    bool original_outcome_lock_held{true};
    bool outcomes_terminal{true};
    bool cgroups_empty{true};
    bool listener_absent{true};
    unsigned int pre_retirement_reproofs{};
    unsigned int post_retirement_reproofs{};
    unsigned int modern_reproofs{};
};

class UpgradeGuardTestAccess final {
  public:
    [[nodiscard]] static auto reconcile_dispatch(GuardReconciliationTestFixture &fixture)
        -> Result<GuardReconciliation>;
    // Tests only metadata eligibility, never kernel measurement or a success receipt.
    [[nodiscard]] static auto image_metadata_is_safe(std::uint64_t links, std::int64_t size,
                                                     bool root_owned, bool writable_by_others,
                                                     bool regular) -> bool;
    [[nodiscard]] static auto close_legacy(UpgradeGuardTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto cold_adopt(UpgradeGuardTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto advance(UpgradeGuardTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto retire(UpgradeGuardTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto receipt_factory_accepts_close_and_lagging_advance() -> bool;
    [[nodiscard]] static auto retained_namespace_matches_current_process_for_test() -> Result<bool>;
    [[nodiscard]] static auto historical_transition_producer_phase_is_valid(
        const UpgradePlan &plan, std::string_view boot_sha256, PolicyGeneration epoch,
        PolicyGeneration policy_generation, PolicyGeneration close_policy_generation,
        bool old_documents) -> bool;
    [[nodiscard]] static auto
    historical_transition_repair_publication_is_valid(GuardReconciliationTestFixture &fixture,
                                                      GuardProofKind close_kind) -> bool;
    [[nodiscard]] static auto reconcile_for_mutation(UpgradeGuardTestBackend &backend)
        -> Result<void>;
    [[nodiscard]] static auto
    modern_retire_fence_is_valid(bool reconciliation, bool chain, bool transition_present,
                                 bool cold_transition_valid, bool historical_valid,
                                 bool current_masks_valid, bool current_cold_valid) -> bool;
    [[nodiscard]] static auto
    no_owned_stock_authority_matches(const UpgradePlan &plan, ProcessId authority_pid,
                                     const std::vector<ProcessId> &cgroup_members) -> bool;
};
#endif

} // namespace omarchy::privilege
