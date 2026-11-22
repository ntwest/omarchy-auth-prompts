#pragma once

#include "types.hpp"

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace omarchy::privilege {

class LifecycleWriteLock;
class PinnedClosingManagedAuthority;

enum class AuthenticationSettlementState {
    prepared,
    authenticating,
    settled,
};

// This is captured from the accepted scope and active broker. It has no public parser and never
// contains caller-supplied text; the ledger's canonical encoder owns the on-disk representation.
struct AuthenticationSettlementEvidence final {
    RequestId request_id;
    RouteId route_id;
    RequestId scope_id;
    UserId caller_uid{};
    ProcessId caller_pid{};
    ProcessStartIdentity caller_start_identity{};
    CgroupIdentity caller_cgroup{};
    ProcessId broker_pid{};
    ProcessStartIdentity broker_start_identity{};
    BootIdentity boot;
    PolicyGeneration profile_epoch{};
    PolicyGeneration policy_generation{};
};

struct InterruptedAuthenticationAudit final {
    AuthenticationSettlementEvidence evidence;
    std::string bytes;
};

class AuthenticationSettlementLedger final {
  public:
    // Prepared-authority creation calls this once while it owns the lifecycle lock. A missing
    // ledger is never treated as evidence that no authentication occurred. An existing empty
    // directory without its marker, left by a crash, is completed; one holding records is not.
    [[nodiscard]] static auto initialize_root_owned() -> Result<void>;
    // True when any durable record, settled or not, binds this exact boot. A malformed record
    // or a missing ledger refuses rather than answering false.
    [[nodiscard]] static auto has_records_for_boot(const BootIdentity &boot) -> Result<bool>;
    // True when any durable record is prepared or authenticating, whatever its boot. A malformed
    // record or a missing ledger refuses rather than answering false.
    [[nodiscard]] static auto has_unsettled_records() -> Result<bool>;
    [[nodiscard]] static auto write_prepared(const AuthenticationSettlementEvidence &evidence)
        -> Result<void>;
    [[nodiscard]] static auto transition(const RequestId &request_id,
                                         AuthenticationSettlementState state) -> Result<void>;
    [[nodiscard]] static auto settle_cancelled_before_start(const ExecutionResult &result)
        -> Result<void>;
    // Returns the number of records only when every durable record is settled and bound to this
    // exact boot and generation fence. Missing, unsafe, malformed, or unresolved evidence
    // refuses rather than inferring an empty runtime.
    [[nodiscard]] static auto verify_settled(const BootIdentity &boot,
                                             PolicyGeneration profile_epoch,
                                             PolicyGeneration policy_generation)
        -> Result<std::size_t>;
    // Read a canonical authenticating entry without changing its state.
    [[nodiscard]] static auto audit_interrupted_for_lifecycle(const RequestId &request_id)
        -> Result<InterruptedAuthenticationAudit>;
    // Decodes immutable archive bytes. The caller still has to verify archive and receipt bindings.
    [[nodiscard]] static auto decode_archived_interrupted(const RequestId &request_id,
                                                          std::string_view bytes)
        -> Result<InterruptedAuthenticationAudit>;
    // An explicit lifecycle transition may retire only records that are already terminal and
    // bind an older boot or generation. It validates the whole ledger before deleting anything.
    [[nodiscard]] static auto
    retire_historical_settled(const LifecycleWriteLock &lifecycle_lock, const BootIdentity &boot,
                              PolicyGeneration profile_epoch, PolicyGeneration policy_generation)
        -> Result<std::size_t>;

  private:
    // Only the recovery transaction can remove an authenticating entry after receipt validation.
    [[nodiscard]] static auto
    retire_verified_interrupted(const LifecycleWriteLock &lock,
                                const InterruptedAuthenticationAudit &audit) -> Result<void>;
    friend auto reconcile_interrupted_authentication(const RequestId &id,
                                                     const PinnedClosingManagedAuthority &authority)
        -> Result<void>;
};

#ifdef OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
struct AuthenticationSettlementTestPaths final {
    std::filesystem::path directory;
};

class AuthenticationSettlementTestAccess final {
  public:
    [[nodiscard]] static auto initialize(const AuthenticationSettlementTestPaths &paths)
        -> Result<void>;
    [[nodiscard]] static auto has_unsettled_records(const AuthenticationSettlementTestPaths &paths)
        -> Result<bool>;
    [[nodiscard]] static auto has_records_for_boot(const AuthenticationSettlementTestPaths &paths,
                                                   const BootIdentity &boot) -> Result<bool>;
    [[nodiscard]] static auto
    settle_cancelled_before_start(const AuthenticationSettlementTestPaths &paths,
                                  const ExecutionResult &result) -> Result<void>;
    [[nodiscard]] static auto write_prepared(const AuthenticationSettlementTestPaths &paths,
                                             const AuthenticationSettlementEvidence &evidence)
        -> Result<void>;
    [[nodiscard]] static auto transition(const AuthenticationSettlementTestPaths &paths,
                                         const RequestId &request_id,
                                         AuthenticationSettlementState state) -> Result<void>;
    [[nodiscard]] static auto read_evidence(const AuthenticationSettlementTestPaths &paths,
                                            const RequestId &request_id)
        -> Result<AuthenticationSettlementEvidence>;
    [[nodiscard]] static auto audit_interrupted(const AuthenticationSettlementTestPaths &paths,
                                                const RequestId &request_id)
        -> Result<InterruptedAuthenticationAudit>;
    [[nodiscard]] static auto scan(const AuthenticationSettlementTestPaths &paths,
                                   const BootIdentity &boot, PolicyGeneration profile_epoch,
                                   PolicyGeneration policy_generation) -> Result<std::size_t>;
    [[nodiscard]] static auto
    retire_historical_settled(const AuthenticationSettlementTestPaths &paths,
                              const BootIdentity &boot, PolicyGeneration profile_epoch,
                              PolicyGeneration policy_generation) -> Result<std::size_t>;
};
#endif

} // namespace omarchy::privilege
