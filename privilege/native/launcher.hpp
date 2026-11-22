#pragma once

#include "queued_command.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace omarchy::privilege {

class OutcomeStore;
class KernelPeer;
class OfflineApprovalVerifier;
class Broker;
class OutputWriterPair;
class VerifiedRuntimeEligibility;
struct AuthenticationSettlementEvidence;
struct VerifiedOriginPreflight;
struct SignedChallengeV2;

// Exact signed POR bytes accompany a V2 challenge to the approval seat. The launcher creates
// this only from a preflight already verified and consumed by the target broker.
struct OriginProofSidecar final {
    Bytes record;
    Bytes signature;
};

// The enrolled broker creates this only after authenticating the origin. Launcher consumes the
// proof but cannot derive it from an RPC route name, PID or machine label.
class VerifiedRequestOwner final {
  public:
    VerifiedRequestOwner(const VerifiedRequestOwner &) = default;
    auto operator=(const VerifiedRequestOwner &) -> VerifiedRequestOwner & = default;
    VerifiedRequestOwner(VerifiedRequestOwner &&) noexcept = default;
    auto operator=(VerifiedRequestOwner &&) noexcept -> VerifiedRequestOwner & = default;
    ~VerifiedRequestOwner() = default;

  private:
    friend class Broker;
    friend class Launcher;
    friend class OutcomeStore;
    explicit VerifiedRequestOwner(RequestOwner owner) : owner_{std::move(owner)} {}

    RequestOwner owner_;
};

// Only the fixed native offline signature verifier may create a receipt.
class ApprovalReceipt final {
  public:
    ApprovalReceipt(const ApprovalReceipt &) = delete;
    auto operator=(const ApprovalReceipt &) -> ApprovalReceipt & = delete;
    ApprovalReceipt(ApprovalReceipt &&) noexcept = default;
    auto operator=(ApprovalReceipt &&) noexcept -> ApprovalReceipt & = default;
    ~ApprovalReceipt() = default;

  private:
    friend class OfflineApprovalVerifier;
    friend class Launcher;

    ApprovalReceipt(RequestId request_id, Nonce nonce, RouteId route_id, ProfileId profile,
                    HardwareKeyFingerprint key, Invocation invocation, Bytes approval_record,
                    std::chrono::steady_clock::time_point deadline)
        : request_id_{request_id}, nonce_{nonce}, route_id_{route_id}, profile_{std::move(profile)},
          key_{std::move(key)}, invocation_{std::move(invocation)},
          approval_record_{std::move(approval_record)}, deadline_{deadline} {}

    RequestId request_id_;
    Nonce nonce_;
    RouteId route_id_;
    ProfileId profile_;
    HardwareKeyFingerprint key_;
    Invocation invocation_;
    Bytes approval_record_;
    std::chrono::steady_clock::time_point deadline_;
};

class OfflineApprovalVerifier final {
  public:
    [[nodiscard]] static auto verify(const Challenge &target_challenge, const Approval &approval,
                                     ByteView enrolled_public_key, const Route &route,
                                     std::chrono::steady_clock::time_point target_deadline)
        -> Result<ApprovalReceipt>;
    // Onward approvals use PAP2 under approval-v2 for a v2 challenge, and PAP4 under approval-v4
    // for a v4 challenge. A v4 approval names the listed key that signed it, and the route must
    // carry that same key. The separate overload prevents a caller from passing a V2 challenge
    // through the V1 verification path.
    [[nodiscard]] static auto verify(const ChallengeV2 &target_challenge, const Approval &approval,
                                     ByteView enrolled_public_key, const Route &route,
                                     std::chrono::steady_clock::time_point target_deadline)
        -> Result<ApprovalReceipt>;
    // A pure wire parser seam for native fixtures. It cannot start a helper or create a receipt.
    [[nodiscard]] static auto helper_response_matches_for_test(ByteView response, ByteView key,
                                                               ByteView frame,
                                                               std::byte expected_purpose) -> bool;
    // The privilege-verify purpose name to wire byte table the verifier uses, exposed so a native
    // test can pin it against approval-helper.c. Unknown names have no byte.
    [[nodiscard]] static auto approval_helper_purpose_byte_for_test(std::string_view name)
        -> std::optional<std::byte>;
};

// The pure field checks of the onward verify, without the root, deadline and helper steps. A v2
// approval must be PAP2 under approval_v2 for the challenge's fixed key. A v4 approval must be
// PAP4 under approval_v4, and its used key must be listed, be the route's key and be the key the
// enrolled public key fingerprints to. Both bind the request, route and nonce, and require UP and
// UV and a signature.
[[nodiscard]] auto onward_approval_preflight_matches(const ChallengeV2 &target_challenge,
                                                     const Approval &approval,
                                                     ByteView enrolled_public_key,
                                                     const Route &route) -> bool;

// OpenSSH public-key fingerprint over the raw SSH wire blob, in canonical SHA256: form.
[[nodiscard]] auto fingerprint_public_key_blob(ByteView public_key_blob)
    -> Result<HardwareKeyFingerprint>;
[[nodiscard]] auto public_key_matches_fingerprint(ByteView public_key_blob,
                                                  const HardwareKeyFingerprint &fingerprint)
    -> bool;
[[nodiscard]] auto canonical_wire_boot_identity(const BootIdentity &raw_boot_identity)
    -> Result<BootIdentity>;

[[nodiscard]] auto validate_invocation_form(const Invocation &invocation) -> Result<void>;
[[nodiscard]] auto measure_executable_identity(const Bytes &path, UserId requester_uid)
    -> Result<ExecutableIdentity>;
[[nodiscard]] auto derive_target_deadline(std::chrono::steady_clock::time_point now,
                                          std::chrono::nanoseconds absolute_scope_deadline,
                                          std::chrono::nanoseconds approval_duration)
    -> Result<std::chrono::steady_clock::time_point>;

struct LauncherOptions final {
    std::chrono::nanoseconds pending_approval_timeout{Limits::default_approval_deadline};
    enum class ControllerRequirement { required, disposable_guest_compatibility };
    ControllerRequirement controller_requirement{ControllerRequirement::required};
};

// Pinned root-controller state: a seat-lock eventfd and a live local transport peer.
class PrecommitSources final {
  public:
    [[nodiscard]] static auto create(int seat_lock_eventfd, int transport_socket) noexcept
        -> Result<PrecommitSources>;
    [[nodiscard]] static auto create(int seat_lock_eventfd, int transport_socket,
                                     DirectQueuedPrecommitWatch watch) noexcept
        -> Result<PrecommitSources>;
    PrecommitSources(const PrecommitSources &) = delete;
    auto operator=(const PrecommitSources &) -> PrecommitSources & = delete;
    PrecommitSources(PrecommitSources &&other) noexcept;
    auto operator=(PrecommitSources &&other) noexcept -> PrecommitSources &;
    ~PrecommitSources();

    [[nodiscard]] auto live() const noexcept -> bool;

  private:
    friend class Launcher;
    friend class DirectQueuedPrecommitProtection;
    PrecommitSources(int seat_lock_eventfd, int transport_socket,
                     std::optional<DirectQueuedPrecommitWatch> watch) noexcept
        : seat_lock_eventfd_{seat_lock_eventfd}, transport_socket_{transport_socket},
          watch_{std::move(watch)} {}
    [[nodiscard]] auto duplicate() const noexcept -> Result<PrecommitSources>;
    int seat_lock_eventfd_;
    int transport_socket_;
    std::optional<DirectQueuedPrecommitWatch> watch_;
};

struct HeldProcessPair final {
    ProcessIdentity parent;
    ProcessIdentity child;
    int parent_pidfd{-1};
    int child_pidfd{-1};
};

struct ProcessHandoffReport final {
    RequestId job;
    ProcessIdentity parent;
    ProcessIdentity child;
};

struct DurableCommitNotice final {
    RequestId job;
    std::uint32_t tag{};
};

inline constexpr std::uint32_t durable_commit_notice_tag{0x434d4954U};

// Root-owned local seqpacket channel used only to observe held processes in a proof fixture.
class ProcessHandoff final {
  public:
    [[nodiscard]] static auto create(int socket) noexcept -> Result<ProcessHandoff>;
    ProcessHandoff(const ProcessHandoff &) = delete;
    auto operator=(const ProcessHandoff &) -> ProcessHandoff & = delete;
    ProcessHandoff(ProcessHandoff &&other) noexcept;
    auto operator=(ProcessHandoff &&other) noexcept -> ProcessHandoff &;
    ~ProcessHandoff();

    [[nodiscard]] auto send(const RequestId &job, const HeldProcessPair &pair) const noexcept
        -> bool;

  private:
    friend class Launcher;
    explicit ProcessHandoff(int socket) noexcept : socket_{socket} {}
    [[nodiscard]] auto send_committed(const RequestId &job) const noexcept -> bool;
    int socket_;
};

// Key decisions of the launcher, kept pure so they can be tested without root. A job is prepared
// for the key of the route lease it runs under, which may differ from the route default.
[[nodiscard]] auto job_key_is_usable(const HardwareKeyFingerprint &selected_key) noexcept -> bool;
// The key a job's own challenge carries: the V2 challenge when the job has one, else the V1.
[[nodiscard]] auto job_challenge_key(const Challenge &challenge,
                                     const std::optional<ChallengeV2> &challenge_v2) noexcept
    -> const HardwareKeyFingerprint &;
// A receipt commits a job only when it names a key the job's own challenge accepts: exactly the
// fixed key of a V1 or V2 challenge, or any listed key of a v4 challenge.
[[nodiscard]] auto receipt_key_matches_job(const HardwareKeyFingerprint &receipt_key,
                                           const Challenge &challenge,
                                           const std::optional<ChallengeV2> &challenge_v2) noexcept
    -> bool;
// The approval record a job holds its receipt to. A V1 or V2 job's record is fixed by its
// challenge. A v4 job's record is the PAP4 record for the receipt's key, and no record exists for
// a key the challenge does not list.
[[nodiscard]] auto approval_frame_for_job(const Challenge &challenge,
                                          const std::optional<ChallengeV2> &challenge_v2,
                                          const HardwareKeyFingerprint &receipt_key)
    -> Result<Bytes>;

// The keys an onward challenge offers, chosen by the root broker from root policy and the route
// lease. An empty allowed list makes a v2 challenge fixed to hint. A non-empty list makes a v4
// challenge that lists those keys, with hint as the one the seat tries first.
struct OnwardKeyChoice final {
    HardwareKeyFingerprint hint;
    std::vector<HardwareKeyFingerprint> allowed;
};
// Sets the version, purpose and key fields of an onward challenge whose other fields are already
// set. An empty list leaves a v2 challenge with hint as its selected key; a non-empty list makes
// it v4 with no selected key. Refuses an empty hint, a list valid_allowed_keys rejects and a hint
// the list does not hold. The launcher holds no route key set, so the broker checks membership.
[[nodiscard]] auto set_onward_challenge_keys(ChallengeV2 &challenge, const OnwardKeyChoice &keys)
    -> Result<void>;

class Launcher final {
  private:
    struct Impl;

  public:
    [[nodiscard]] static auto
    create(const AuthorityInstance &instance, const Route &route,
           const MachineIdentity &requester_broker, OutcomeStore &outcomes,
           const std::filesystem::path &administrator_enrollment, LauncherOptions options = {})
        -> Result<std::unique_ptr<Launcher>>;

    Launcher(const Launcher &) = delete;
    auto operator=(const Launcher &) -> Launcher & = delete;
    Launcher(Launcher &&) = delete;
    auto operator=(Launcher &&) -> Launcher & = delete;
    ~Launcher();

    // The argument type is private; callers obtain instances through create().
    explicit Launcher(std::unique_ptr<Impl> impl);

    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope)
        -> Result<OwnedJob>;
    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope,
                                   const RequestId &job_request_id) -> Result<OwnedJob>;
    // The overloads above exist for the isolated guest and use the route's default key. The two
    // owner overloads below take the key of the route lease the job runs under. The launcher
    // refuses an empty key. It holds no allowed-key list, so Broker must have checked the key
    // against the route enrollment (Broker::open does) before calling.
    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope,
                                   const VerifiedRequestOwner &owner,
                                   const HardwareKeyFingerprint &selected_key) -> Result<OwnedJob>;
    [[nodiscard]] auto prepare_job(const Invocation &invocation, const Scope &scope,
                                   const RequestId &job_request_id,
                                   const VerifiedRequestOwner &owner,
                                   const HardwareKeyFingerprint &selected_key) -> Result<OwnedJob>;
    // Onward preparation consumes a broker-claimed origin preflight. It never makes a nonce or
    // owner from relay data. It creates a v2 challenge for the lease key when keys.allowed is
    // empty, and otherwise a v4 challenge listing keys.allowed. Broker builds keys from root
    // policy and the lease (onward_key_choice); the launcher only checks their form.
    [[nodiscard]] auto prepare_onward_job(const Invocation &invocation, const Scope &scope,
                                          const VerifiedOriginPreflight &preflight,
                                          const VerifiedRuntimeEligibility *eligibility,
                                          const OnwardKeyChoice &keys) -> Result<OwnedJob>;
    // The root broker must present the exact authority, route and requester-broker enrollment
    // used when this launcher was made. Any replacement invalidates pending admission.
    [[nodiscard]] auto matches_admission_context(const AuthorityInstance &instance,
                                                 const Route &route,
                                                 const MachineIdentity &requester_broker) const
        -> Result<void>;
    [[nodiscard]] auto attach_authentication_turn(const OwnedJob &job, KernelPeer &sender)
        -> Result<void>;
    [[nodiscard]] auto bind_precommit_sources(const OwnedJob &job, const PrecommitSources &sources)
        -> Result<void>;
    // A failed data-only handoff refuses the job before the startup barrier opens. A successful
    // return records commitment and releases the held child, but does not wait for execution.
    [[nodiscard]] auto begin_commit(OwnedJob &job, const ApprovalReceipt &receipt,
                                    const ProcessHandoff *handoff = nullptr)
        -> Result<ExecutionResult>;
    // Returns no value while the committed child can still publish a terminal outcome. A value
    // is either that terminal outcome or the durable Committed state after terminal evidence was
    // lost; neither case can become NotStarted.
    [[nodiscard]] auto poll_committed_job(OwnedJob &job) -> Result<std::optional<ExecutionResult>>;
    // Compatibility wrapper for callers that still intentionally wait for terminal execution.
    [[nodiscard]] auto commit_job(OwnedJob &job, const ApprovalReceipt &receipt,
                                  const ProcessHandoff *handoff = nullptr)
        -> Result<ExecutionResult>;
    // Cancellation releases the held process barrier only after OutcomeStore durably reports a
    // terminal NotStarted result. On any store failure the job remains held and callers may retry.
    [[nodiscard]] auto cancel_job(const RequestId &request_id) -> Result<ExecutionResult>;
    [[nodiscard]] auto query_outcome(const RequestId &request_id) -> Result<ExecutionResult>;
    [[nodiscard]] auto target_deadline(const RequestId &request_id)
        -> Result<std::chrono::steady_clock::time_point>;
    [[nodiscard]] auto approval_challenge(const RequestId &request_id) -> Result<Challenge>;
    [[nodiscard]] auto approval_challenge_v2(const RequestId &request_id) -> Result<ChallengeV2>;
    [[nodiscard]] auto origin_proof_sidecar(const RequestId &request_id)
        -> Result<OriginProofSidecar>;
    [[nodiscard]] auto authentication_observed(const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] auto authentication_callback_observed(const RequestId &request_id)
        -> Result<bool>;
    [[nodiscard]] auto authentication_time(const RequestId &request_id)
        -> Result<std::chrono::steady_clock::time_point>;
    [[nodiscard]] auto identity_refusal_observed(const RequestId &request_id) -> Result<bool>;

  private:
    // Broker invokes this only after it has verified the exact prepared target challenge against
    // the retained queued record. The writers remain root-owned until the held child inherits
    // them, and stdin is still supplied by run_pkexec_child as /dev/null.
    [[nodiscard]] auto bind_direct_output_writers(const OwnedJob &job,
                                                  const OutputWriterPair &writers) -> Result<void>;
    // This returns only an already-held V2 job whose exact target tuple and POR sidecar match.
    // Broker uses it before consuming a direct queued binding capability.
    [[nodiscard]] auto direct_queued_prepared_job(const SignedChallengeV2 &challenge,
                                                  const Scope &scope) -> Result<OwnedJob>;

    friend class Broker;
    std::unique_ptr<Impl> impl_;
};

#ifdef OMARCHY_PRIVILEGE_LAUNCHER_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
// This uninstalled seam accepts only a disposable ledger directory. It cannot create an
// authority, a job, or a production authentication capability.
class LauncherAuthenticationSettlementTestAccess final {
  public:
    [[nodiscard]] static auto held_child_pid_timeout() -> bool;
    [[nodiscard]] static auto
    write_prepared_before_exposure(const std::filesystem::path &directory,
                                   const AuthenticationSettlementEvidence &evidence)
        -> Result<bool>;
    [[nodiscard]] static auto
    write_authenticating_before_registration(const std::filesystem::path &directory,
                                             const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto settle_after_receipt(const std::filesystem::path &directory,
                                                   const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto settle_after_identity_refusal(const std::filesystem::path &directory,
                                                            const RequestId &request_id)
        -> Result<bool>;
    [[nodiscard]] static auto
    retain_unresolved_after_ambiguous_poll(const std::filesystem::path &directory,
                                           const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto
    retain_unresolved_after_unavailable_poll(const std::filesystem::path &directory,
                                             const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto
    retain_unresolved_after_idle_poll(const std::filesystem::path &directory,
                                      const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto
    retain_unresolved_after_unconfirmed_success(const std::filesystem::path &directory,
                                                const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto dispatch_terminal_receipt(const std::filesystem::path &directory,
                                                        const RequestId &request_id)
        -> Result<bool>;
    [[nodiscard]] static auto
    dispatch_terminal_identity_refusal(const std::filesystem::path &directory,
                                       const RequestId &request_id) -> Result<bool>;
    [[nodiscard]] static auto
    dispatch_terminal_ambiguous_poll(const std::filesystem::path &directory,
                                     const RequestId &request_id) -> Result<bool>;
};
#endif

} // namespace omarchy::privilege
