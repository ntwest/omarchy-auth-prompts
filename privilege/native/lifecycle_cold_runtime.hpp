#pragma once

#include "broker_server.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>

namespace omarchy::privilege {

struct AuthenticationSettlementEvidence;
struct ClosingManagedAuthorityObservation;
struct InterruptedAuthenticationAudit;
struct FinishedOutcomeAudit;
class LifecycleWriteLock;
class PinnedClosingManagedAuthority;

// Checks immutable evidence only. A match does not establish retirement of the old authority.
[[nodiscard]] auto verify_interrupted_outcome_binding(const AuthenticationSettlementEvidence &entry,
                                                      const FinishedOutcomeAudit &outcome)
    -> Result<void>;

// A recovery caller must already hold authenticated closure evidence for this broker. Check
// independently that only service leaders remain and no managed scope has any process.
[[nodiscard]] auto verify_idle_interrupted_recovery_services(const ProcessIdentity &broker)
    -> Result<void>;

// Runs authenticated offline recovery and leaves the runtime in maintenance.
[[nodiscard]] auto recover_interrupted_authentication(const RequestId &id) -> Result<void>;

// Closes admission through the authenticated broker and retires idle pinned services only.
[[nodiscard]] auto retire_interrupted_recovery_services(const RequestId &id) -> Result<void>;

// Publishes the exact unresolved request before its recovery changes runtime state.
[[nodiscard]] auto publish_pending_interrupted_authentication(const LifecycleWriteLock &lock,
                                                              const RequestId &id) -> Result<void>;

// Preserves the audited pair after verifying its pending journal under the lifecycle and outcome
// locks. This grants no authority retirement or ledger mutation.
[[nodiscard]] auto archive_interrupted_authentication(const RequestId &id) -> Result<void>;

// Publishes proof of retirement and the stock replacement without reconciling the ledger.
[[nodiscard]] auto publish_interrupted_authority_retirement(
    const RequestId &id, const PinnedClosingManagedAuthority &authority) -> Result<void>;

// Removes the exact unresolved entry only after revalidating its durable retirement proof.
// Preserves the journal in the archive before clearing the pending fence.
[[nodiscard]] auto reconcile_interrupted_authentication(const RequestId &id) -> Result<void>;

// Retires only the exact idle Broker captured by request_lifecycle_settlement(). A positive
// committed count always refuses before any unit, pidfd, cgroup, listener, or outcome action.
[[nodiscard]] auto retire_idle_lifecycle_broker(const LifecycleSettlementStatus &status)
    -> Result<void>;
// Finish closure after native maintenance has removed the managed authority. No admission opens.
[[nodiscard]] auto recover_completed_maintenance_runtime() -> Result<void>;
// A missing Broker is not sufficient. This validates the closed modern fence, settled ledger,
// empty managed state, absent listener, and the original OutcomeStore lock independently.
[[nodiscard]] auto prove_already_cold_modern_runtime() -> Result<void>;
// Records only a runtime mask created by native retirement at fixed /run paths.
[[nodiscard]] auto record_runtime_mask_ownership(std::string_view unit, std::uint64_t device,
                                                 std::uint64_t inode, const BootIdentity &boot,
                                                 PolicyGeneration epoch,
                                                 PolicyGeneration policy_generation,
                                                 std::string_view policy_sha256) -> Result<void>;
// Nonmutating proof for legacy closure. Both ownership records and the exact runtime mask
// symlinks must bind the supplied current boot, epoch, policy generation, and policy bytes.
[[nodiscard]] auto verify_owned_runtime_masks(const BootIdentity &boot, PolicyGeneration epoch,
                                              PolicyGeneration policy_generation,
                                              std::string_view policy_sha256) -> Result<void>;

enum class HistoricalRuntimeMaskTransitionKind {
    cold,
    retire,
};

// Only the native upgrade guard constructs this binding after it has verified the immutable
// upgrade plan and the published receipt chain. The lifecycle layer fills its mask-record fields
// from the exact root-owned runtime files it opens itself.
struct HistoricalRuntimeMaskTransitionBinding final {
    HistoricalRuntimeMaskTransitionKind kind{HistoricalRuntimeMaskTransitionKind::cold};
    std::string machine;
    std::string candidate_sha256;
    std::string plan_sha256;
    std::string nonce;
    std::string boot_sha256;
    PolicyGeneration target_epoch{};
    PolicyGeneration target_policy_generation{};
    std::string old_policy_sha256;
    std::string target_policy_sha256;
    std::string completed_receipt_sha256;
    std::string completed_evidence_sha256;
};

struct HistoricalRuntimeMaskTransition final {
    HistoricalRuntimeMaskTransitionBinding binding;
    std::string broker_ownership_sha256;
    std::string seat_ownership_sha256;
    std::uint64_t broker_mask_device{};
    std::uint64_t broker_mask_inode{};
    std::uint64_t seat_mask_device{};
    std::uint64_t seat_mask_inode{};
};

// Owns the nonblocking exclusive lock on the fixed root-owned transition directory. Callers
// retain this capability across a complete transition decision and its mutations so a publisher
// cannot change pointer state between the fence proof and receipt publication.
class HistoricalRuntimeMaskTransitionLock final {
  public:
    HistoricalRuntimeMaskTransitionLock(const HistoricalRuntimeMaskTransitionLock &) = delete;
    auto operator=(const HistoricalRuntimeMaskTransitionLock &)
        -> HistoricalRuntimeMaskTransitionLock & = delete;
    HistoricalRuntimeMaskTransitionLock(HistoricalRuntimeMaskTransitionLock &&other) noexcept;
    auto operator=(HistoricalRuntimeMaskTransitionLock &&other) noexcept
        -> HistoricalRuntimeMaskTransitionLock &;
    ~HistoricalRuntimeMaskTransitionLock();

  private:
    explicit HistoricalRuntimeMaskTransitionLock(int descriptor) noexcept;

    friend auto acquire_historical_runtime_mask_transition_lock()
        -> Result<HistoricalRuntimeMaskTransitionLock>;
    friend auto
    historical_runtime_mask_transition_is_present(const HistoricalRuntimeMaskTransitionLock &lock)
        -> Result<bool>;
    friend auto publish_historical_runtime_mask_transition(
        const HistoricalRuntimeMaskTransitionBinding &binding,
        const HistoricalRuntimeMaskTransitionLock &lock) -> Result<void>;

    int descriptor_{-1};
};

// Opens and locks the fixed root-owned transition directory. The caller keeps the opaque
// capability until every proof, state mutation, receipt write, and pointer write has completed.
[[nodiscard]] auto acquire_historical_runtime_mask_transition_lock()
    -> Result<HistoricalRuntimeMaskTransitionLock>;

// Persists the fixed current transition only after checking both exact ownership records and both
// live runtime mask inodes. A different existing transition refuses; an exact retry is harmless.
[[nodiscard]] auto
publish_historical_runtime_mask_transition(const HistoricalRuntimeMaskTransitionBinding &binding)
    -> Result<void>;
// Uses a caller-retained transition lock instead of reopening and reacquiring it. This prevents
// a self-deadlock while retaining the same lock from pointer selection through publication.
[[nodiscard]] auto
publish_historical_runtime_mask_transition(const HistoricalRuntimeMaskTransitionBinding &binding,
                                           const HistoricalRuntimeMaskTransitionLock &lock)
    -> Result<void>;
// Reopens only the fixed root-owned transition and reproves current cold state while retaining
// the close-time mask policy binding. Receipt-chain authorization is verified separately by the
// native guard before a caller can use this result to reprepare an authority.
[[nodiscard]] auto prove_historical_runtime_mask_transition()
    -> Result<HistoricalRuntimeMaskTransition>;
// Reopens the fixed root-owned transition directory and reports only whether the transition leaf
// exists. A present leaf is not trusted by this predicate; callers must prove its full contents.
[[nodiscard]] auto historical_runtime_mask_transition_is_present() -> Result<bool>;
// Reads the fixed transition leaf while retaining the lock that protects the later mutation.
[[nodiscard]] auto
historical_runtime_mask_transition_is_present(const HistoricalRuntimeMaskTransitionLock &lock)
    -> Result<bool>;
// Uses the historical bridge only while its fixed pointer exists. Once a successful replacement
// released that pointer, ordinary modern retirement must instead prove the current policy's exact
// masks, fence, ledger, outcomes, listener, and cgroups. A present but malformed pointer never
// falls back to the ordinary proof.
[[nodiscard]] auto prove_reactivation_cold_runtime()
    -> Result<std::optional<HistoricalRuntimeMaskTransition>>;
// Selects only the release proof that matches the fixed pointer state. The no-pointer route leaves
// strict current prepared-release validation to release_owned_runtime_masks(); a present pointer
// must be revalidated by the guard before the caller authorizes release.
[[nodiscard]] auto prove_reactivation_release_runtime()
    -> Result<std::optional<HistoricalRuntimeMaskTransition>>;
// This is narrower than the cold proof: it is usable only by the release path after the
// prepared-authority fence has been established. It accepts an interrupted release journal, but
// never an unbound or changed transition.
[[nodiscard]] auto prove_historical_runtime_mask_transition_for_release()
    -> Result<HistoricalRuntimeMaskTransition>;
// Removes only runtime masks which native retirement recorded against the current prepared
// authority, boot, and non-regressed profile epoch. A present transition must be the exact object
// the caller independently verified through the upgrade guard.
[[nodiscard]] auto release_owned_runtime_masks(
    const std::optional<HistoricalRuntimeMaskTransition> &historical_transition) -> Result<void>;

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_COLD_RUNTIME_TEST_HARNESS
enum class LifecycleRecordedBindingForTest {
    current,
    rebindable,
    foreign,
};

// Every input of the ownership-record classifier, so the harness can vary one at a time.
struct LifecycleRecordedBindingProbe final {
    std::string unit;
    std::string record_unit;
    std::uint64_t record_device{1U};
    std::uint64_t record_inode{2U};
    std::string record_boot_sha256;
    PolicyGeneration record_epoch{};
    PolicyGeneration record_generation{};
    std::string record_policy_sha256;
    bool record_present{true};
    bool mask_present{true};
    std::uint64_t mask_device{1U};
    std::uint64_t mask_inode{2U};
    std::string current_boot_sha256;
    PolicyGeneration epoch{};
    PolicyGeneration generation{};
    std::string current_policy_sha256;
};

struct LifecycleColdRuntimeTestBackend final {
    bool maintenance_authority_matches{true};
    bool maintenance_status_matches{true};
    unsigned int maintenance_status_calls{};
    unsigned int cold_proof_calls{};
    bool recovery_lock_held{};
    unsigned int retirement_lock_checks{};
    unsigned int cold_lock_checks{};
    bool broker_matches{true};
    bool seat_matches{true};
    bool fence_matches{true};
    bool broker_mask_succeeds{true};
    bool seat_mask_succeeds{true};
    bool broker_stop_succeeds{true};
    bool seat_stop_succeeds{true};
    bool broker_pidfd_dead{true};
    bool seat_pidfd_dead{true};
    bool cgroups_empty{true};
    bool listener_absent{true};
    bool outcomes_terminal{true};
    bool mask_ownership_recorded{true};
    unsigned int mask_calls{};
    unsigned int stop_calls{};
    unsigned int pidfd_dead_checks{};
    unsigned int cgroup_checks{};
    unsigned int listener_checks{};
    unsigned int outcome_checks{};
    unsigned int unmask_calls{};
    unsigned int ownership_records{};
    bool fresh_boot_is_root{true};
    bool policy_boot_matches{true};
    bool broker_running{};
    bool seat_running{};
    bool broker_has_loaded_invocation{};
    bool seat_has_loaded_invocation{};
    bool broker_mask_present{};
    bool seat_mask_present{};
    bool ownership_record_present{};
    bool broker_record_succeeds{true};
    bool seat_record_succeeds{true};
    // A garbage-collected unit reads as having no loaded invocation, so these two are the
    // independent proof that privileged work ran this boot.
    bool outcome_boot_record_present{};
    bool ledger_boot_record_present{};
    bool ledger_settled{true};
    bool ledger_initializable{true};
    // Conditions that only appear once the masks exist, because `mask --runtime` does not stop a
    // running unit: something started between the first check and the masking.
    bool unit_starts_after_masking{};
    bool invocation_after_masking{};
    bool listener_after_masking{};
    bool cgroups_nonempty_after_masking{};
    bool outcomes_nonterminal_after_masking{};
    bool ledger_record_after_masking{};
    unsigned int ownership_records_live{};
    unsigned int historical_retirements{};
    // One letter per call in order: I ledger initialization, M masking, U rollback, R retirement.
    // The scripted lock is held when recovery_lock_held is set before the call.
    std::string fresh_boot_calls;
    LifecycleRecordedBindingForTest recorded_binding{LifecycleRecordedBindingForTest::rebindable};
    bool unsettled_ledger_record_present{};
    bool rerecord_rewrite_succeeds{true};
    bool policy_check_passes{true};
    bool prepared_authority_matches{};
    bool masks_change_before_rewrite{};
    unsigned int rerecord_rewrites{};
};

class LifecycleColdRuntimeTestAccess final {
  public:
    [[nodiscard]] static auto cgroup_tree_contains_only(const std::filesystem::path &root,
                                                        ProcessId leader) -> bool;
    [[nodiscard]] static auto publish_pending_interrupted_authentication(
        int directory, const InterruptedAuthenticationAudit &ledger,
        const ClosingManagedAuthorityObservation &authority) -> Result<void>;
    [[nodiscard]] static auto verify_pending_interrupted_authentication(
        int directory, const InterruptedAuthenticationAudit &ledger,
        const ClosingManagedAuthorityObservation &authority) -> Result<void>;
    [[nodiscard]] static auto publish_interrupted_archive(int directory, const RequestId &id,
                                                          std::string_view contents)
        -> Result<void>;
    [[nodiscard]] static auto recover_completed(const LifecycleSettlementStatus &status,
                                                LifecycleColdRuntimeTestBackend &backend)
        -> Result<void>;
    [[nodiscard]] static auto establish_fresh_boot(const LifecycleSettlementStatus &status,
                                                   LifecycleColdRuntimeTestBackend &backend)
        -> Result<void>;
    [[nodiscard]] static auto rerecord_ownership(const LifecycleSettlementStatus &status,
                                                 LifecycleColdRuntimeTestBackend &backend)
        -> Result<void>;
    // Replaces one record file in an unprivileged directory with the production writer.
    [[nodiscard]] static auto
    rewrite_runtime_mask_record(std::string_view directory_path, std::string_view role,
                                const LifecycleRecordedBindingProbe &record) -> Result<void>;
    [[nodiscard]] static auto combine_recorded_bindings(LifecycleRecordedBindingForTest broker,
                                                        LifecycleRecordedBindingForTest seat)
        -> LifecycleRecordedBindingForTest;
    [[nodiscard]] static auto classify_recorded_binding(const LifecycleRecordedBindingProbe &probe)
        -> LifecycleRecordedBindingForTest;
    [[nodiscard]] static auto fresh_boot_ownership_directory_is_clean(std::string_view path)
        -> bool;
    [[nodiscard]] static auto retire(const LifecycleSettlementStatus &status,
                                     LifecycleColdRuntimeTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto historical_release_state_is_safe(bool ownership_present,
                                                               bool mask_present) -> bool;
    [[nodiscard]] static auto historical_transition_is_present(int directory) -> Result<bool>;
    [[nodiscard]] static auto
    historical_release_transition_matches(const HistoricalRuntimeMaskTransition &verified,
                                          const HistoricalRuntimeMaskTransition &current) -> bool;
    [[nodiscard]] static auto lock_historical_transition_directory(int directory,
                                                                   const struct stat &expected)
        -> Result<void>;
};
#endif

} // namespace omarchy::privilege
