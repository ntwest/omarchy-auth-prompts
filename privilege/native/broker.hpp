#pragma once

#include "approval_verification.hpp"
#include "launcher.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "scope.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <variant>
#include <vector>

namespace omarchy::privilege {

class Launcher;
class OutcomeStore;
class BrokerStatusServer;
class BrokerTestAccess;
class InteractiveExitStore;
class VerifiedRuntimeEligibility;
class OriginPreflightState;
class OriginPreflightClock;
class OriginAttestationVerifier;
class OriginPreflightPeerClassifier;
struct OriginPreflight;
struct OriginPreflightNotice;
struct OriginPreflightLease;
struct VerifiedOriginPreflight;
struct OriginAttestation;
struct OnwardPrepareAndSignRequest;
struct PreparedOnwardChallenge;
struct SignedChallengeV2;
class VerifiedDirectQueuedPrepare;
class VerifiedDirectQueuedPrecommitAuthority;
class RootValidatedDirectQueuedControllerCapability;
class DirectQueuedOutcomePublisher;
class DirectQueuedNativeAssociation;
class DirectQueuedPrecommitProtection;
class DirectQueuedBinder;
struct InteractiveExitRecord;
struct InteractiveLaunchRequest;

// Borrowed only for a single broker admission call. The root service owns every Launcher for the
// whole call, and this object deliberately stores no launcher pointer beyond that call.
struct BrokerLauncherBinding final {
    RouteId route_id;
    Launcher &launcher;
};

// The root server supplies this synchronous cleanup only after Broker has authenticated the
// local peer and confirmed that it owns the route lease. The callback must not call Broker.
using BrokerRouteCloseCleanup = std::function<Result<void>(const RouteId &)>;

// The root server supplies the one-shot binding from a prepared job to the exact relay it
// already claimed. Broker admission calls this before requesting the launcher challenge. A
// failing bind must synchronously cancel the held job before it returns an error.
class OnwardPrecommitBinder {
  public:
    virtual ~OnwardPrecommitBinder() = default;
    [[nodiscard]] virtual auto bind(const OwnedJob &job) -> Result<void> = 0;
};

enum class BrokerOperation : std::uint8_t {
    open,
    launch,
    classify,
    prepare,
    approve,
    cancel,
    list,
    status,
    close,
};

struct BrokerLimits final {
    std::chrono::nanoseconds maximum_route_lifetime{Limits::maximum_route_duration};
    std::chrono::nanoseconds maximum_approval_lifetime{Limits::maximum_approval_duration};
    std::size_t maximum_pending_jobs_per_uid{Limits::maximum_pending_jobs_per_uid};
    std::size_t maximum_active_routes_per_uid{Limits::maximum_active_routes_per_uid};
};

// This records lifecycle progress only. Neither field proves that an authenticator settled; the
// root lifecycle caller must retain its exclusive authentication lock until that is established.
struct BrokerMaintenanceStatus final {
    bool admission_closed{};
    bool scopes_closed{};
    std::size_t active_committed_jobs{};
};

struct RouteEnrollment final {
    Route route;
    // Canonical decoded `ssh-ed25519` public-key wire blobs. They are not host labels or hashes.
    MachineIdentity requester_broker;
    MachineIdentity target_broker;
    MachineIdentity seat_broker;
    std::vector<HardwareKeyFingerprint> allowed_keys;
    std::vector<UserId> caller_uids;
    std::vector<UserId> administrator_uids;
    // The seat may offer the route's allowed keys for the user to choose from.
    bool seat_key_choice{false};
};

// The one field-by-field comparison of two route enrollments. Every policy comparison uses it so
// that a new RouteEnrollment field is compared everywhere or nowhere.
[[nodiscard]] auto route_enrollments_equal(const RouteEnrollment &first,
                                           const RouteEnrollment &second) noexcept -> bool;

// Class of one enrolled approval credential. A missing document field means pin.
enum class ApprovalFactor : std::uint8_t { pin = 0, touch = 1 };

// Root-owned mapping for the short label shown by the privilege panel. The panel may supply a
// label for lookup, but it never chooses the fingerprint associated with that label.
struct DisplayedHardwareKeyEnrollment final {
    Bytes label;
    HardwareKeyFingerprint fingerprint;
    // Exact decoded SSH SK public-key wire blob, enrolled by root with this fingerprint.
    Bytes public_key;
    ApprovalFactor approval{ApprovalFactor::pin};
};

struct RootPolicyConfiguration final {
    BootIdentity boot_identity;
    ProfileId profile;
    PolicyGeneration policy_generation{};
    BrokerLimits limits;
    std::vector<RouteEnrollment> routes;
    std::vector<DisplayedHardwareKeyEnrollment> displayed_keys;
};

class RootPolicy final {
  public:
    [[nodiscard]] static auto create(RootPolicyConfiguration configuration) -> Result<RootPolicy>;
    [[nodiscard]] static auto load_root_owned(const std::filesystem::path &path)
        -> Result<RootPolicy>;

    [[nodiscard]] auto boot_identity() const noexcept -> const BootIdentity & {
        return boot_identity_;
    }
    [[nodiscard]] auto profile() const noexcept -> const ProfileId & { return profile_; }
    [[nodiscard]] auto policy_generation() const noexcept -> PolicyGeneration {
        return policy_generation_;
    }
    [[nodiscard]] auto limits() const noexcept -> const BrokerLimits & { return limits_; }
    [[nodiscard]] auto routes() const noexcept -> const std::vector<RouteEnrollment> & {
        return routes_;
    }
    [[nodiscard]] auto find_route(const RouteId &id) const noexcept -> const RouteEnrollment *;
    // An absent label is denied. This does not trust a panel-provided fingerprint.
    [[nodiscard]] auto resolve_displayed_key(ByteView label) const
        -> Result<HardwareKeyFingerprint>;
    // Reverse lookup is unique because root-policy validation rejects duplicate fingerprints.
    // The approval card uses only this enrolled label for a verified selected key.
    [[nodiscard]] auto label_for_displayed_key(const HardwareKeyFingerprint &fingerprint) const
        -> Result<Bytes>;
    [[nodiscard]] auto public_key_for_selected(const HardwareKeyFingerprint &fingerprint) const
        -> Result<Bytes>;
    [[nodiscard]] auto displayed_keys() const noexcept
        -> const std::vector<DisplayedHardwareKeyEnrollment> & {
        return displayed_keys_;
    }

  private:
    RootPolicy(BootIdentity boot_identity, ProfileId profile, PolicyGeneration policy_generation,
               BrokerLimits limits, std::vector<RouteEnrollment> routes,
               std::vector<DisplayedHardwareKeyEnrollment> displayed_keys) noexcept;

    BootIdentity boot_identity_;
    ProfileId profile_;
    PolicyGeneration policy_generation_{};
    BrokerLimits limits_;
    std::vector<RouteEnrollment> routes_;
    std::vector<DisplayedHardwareKeyEnrollment> displayed_keys_;
};

// Syntax and schema validation only. Production callers must use load_root_owned().
[[nodiscard]] auto parse_root_policy_document(ByteView document) -> Result<RootPolicy>;
// A complete semantic comparison used when a root-owned policy is reloaded at an authority
// boundary. New policy fields must be added here before they can affect live authority.
[[nodiscard]] auto root_policies_equal(const RootPolicy &left, const RootPolicy &right) noexcept
    -> bool;

// route_set keeps the whole route key list. selected_only narrows the lease to the key chosen at
// open; it can never widen the list the root policy enrolled.
enum class LeaseKeyScope : std::uint8_t { route_set = 0, selected_only = 1 };

struct OpenRequest final {
    RouteId route_id;
    std::chrono::nanoseconds requested_lifetime{};
    HardwareKeyFingerprint selected_key;
    LeaseKeyScope key_scope{LeaseKeyScope::route_set};
};

struct LaunchRequest final {
    RouteId route_id;
    Argv argv;
};

struct ClassifyRequest final {};

struct PrepareRequest final {
    RequestId request_id;
    Invocation invocation;
};

struct ApproveRequest final {
    Approval approval;
};

struct CancelRequest final {
    RequestId request_id;
};

struct ListRequest final {};

struct StatusRequest final {
    RequestId request_id;
};

struct CloseRequest final {
    RouteId route_id;
};

using RequestPayload =
    std::variant<OpenRequest, LaunchRequest, ClassifyRequest, PrepareRequest, ApproveRequest,
                 CancelRequest, ListRequest, StatusRequest, CloseRequest>;

struct Request final {
    BrokerOperation operation{BrokerOperation::status};
    RequestPayload payload;
};

// An in-memory lease is an admission record only. It is not a kernel scope and cannot authorize
// a root invocation until a later broker checkpoint binds it to a verified Scope and Launcher.
struct RouteLease final {
    Route route;
    // The opener is retained for audit. Lifecycle authorization is instead based on the
    // kernel-authenticated enrolled UID and the immutable route ID.
    ProcessIdentity owner;
    std::chrono::steady_clock::time_point deadline;
    // An expired scope stays recorded so its descendants keep refusing until close_scope()
    // durably marks it closed. A lease without a scope may be reclaimed at its deadline.
    std::optional<Scope> scope;
    LeaseKeyScope key_scope{LeaseKeyScope::route_set};
};

// The key an onward job runs under and whether its lease was narrowed to that key.
struct OnwardLeaseKey final {
    HardwareKeyFingerprint key;
    LeaseKeyScope scope{LeaseKeyScope::route_set};
};

struct RouteList final {
    std::vector<RouteLease> leases;
};

using Response = std::variant<RouteLease, RouteList, ScopeClassification, Scope, ExecutionResult>;

// Launch requires an actual root-owned Scope bound to the exact live lease owner. Prepare,
// approve, cancel and status remain deliberately fail closed until they have durable request
// state, a target-turn FD and an OfflineApprovalVerifier receipt that an untrusted RPC payload
// cannot substitute.
class Broker final {
  public:
    [[nodiscard]] static auto create(RootPolicy policy) -> Result<std::unique_ptr<Broker>>;

    // RootPolicy has no public unchecked constructor; this accepts only a policy already admitted
    // by RootPolicy::create() or RootPolicy::load_root_owned().
    explicit Broker(RootPolicy policy) noexcept;

    Broker(const Broker &) = delete;
    auto operator=(const Broker &) -> Broker & = delete;
    Broker(Broker &&) = delete;
    auto operator=(Broker &&) -> Broker & = delete;
    ~Broker();

    [[nodiscard]] auto handle(KernelPeer &peer, const Request &request) -> Result<Response>;

    // This is a root-internal admission boundary, not an RPC operation. Its caller supplies the
    // stock-polkit authority snapshot and every route launcher retained by root bootstrap.
    [[nodiscard]] auto prepare_internal(KernelPeer &peer, const PrepareRequest &request,
                                        const AuthorityInstance &instance,
                                        std::span<const BrokerLauncherBinding> launchers)
        -> Result<OwnedJob>;

    // Target-only admission, called after the target captures the actual remote requester peer.
    // None of these methods is a PRPC operation. The claim is consumed before a later version 2
    // launcher may create an owner or job.
    [[nodiscard]] auto activate_origin_route_internal(KernelPeer &peer, const RouteId &route_id)
        -> Result<OriginPreflightLease>;
    [[nodiscard]] auto issue_origin_preflight_internal(KernelPeer &peer,
                                                       const RequestId &request_id,
                                                       const ChallengeDigest &invocation_digest)
        -> Result<OriginPreflight>;
    [[nodiscard]] auto claim_origin_preflight_internal(KernelPeer &peer,
                                                       const OriginAttestation &attestation)
        -> Result<VerifiedOriginPreflight>;
    // This target-only boundary consumes an already verified origin and returns a prepared V2
    // job only after the root server has bound the exact claimed relay as its precommit source.
    // It is deliberately absent from PRPC.
    [[nodiscard]] auto prepare_and_sign_onward_internal(
        KernelPeer &peer, const OnwardPrepareAndSignRequest &request,
        const AuthorityInstance &instance, std::span<const BrokerLauncherBinding> launchers,
        const VerifiedRuntimeEligibility *eligibility, OnwardPrecommitBinder &binder)
        -> Result<PreparedOnwardChallenge>;
    // Finds the sole live root-owned scope for a captured remote peer. The route and scope never
    // come from a relay frame; they come from cgroup classification and the private lease table.
    [[nodiscard]] auto active_scope_for_remote_peer_internal(const KernelPeer &peer)
        -> Result<Scope>;
    // Target transport teardown is distinct from a requester-local route close. It cancels this
    // target route's jobs before revoking its target nonces.
    [[nodiscard]] auto close_origin_route_internal(const RouteId &route_id,
                                                   std::span<const BrokerLauncherBinding> launchers)
        -> Result<void>;

    // Root-internal lifecycle boundary. The server invokes it only after the caller's local
    // peer proves ownership of the route lease. The synchronous cleanup closes target
    // controllers while the lease remains available for relay-capability revocation.
    [[nodiscard]] auto close_internal(KernelPeer &peer, const CloseRequest &request,
                                      std::span<const BrokerLauncherBinding> launchers,
                                      const BrokerRouteCloseCleanup &cleanup) -> Result<Response>;
    // Root-internal only: starts the fixed scoped SSH relay after the server captured the
    // caller's two stream descriptors. The route deadline and executable come from root-held
    // state; neither comes from the relay request.
    [[nodiscard]] auto launch_scoped_relay_internal(KernelPeer &peer, const RouteId &route_id)
        -> Result<PendingScopedRelayLaunch>;
    [[nodiscard]] auto launch_interactive_internal(KernelPeer &peer, const RouteId &route_id,
                                                   const InteractiveLaunchRequest &request)
        -> Result<PendingInteractiveScopeLaunch>;
    // Root-internal only: the caller has already decoded canonical PIV and transferred exactly
    // two writers. The broker keeps the original kernel identity and writers; no relay receives
    // either capability from this receipt.
    [[nodiscard]] auto enqueue_interactive_command_internal(
        KernelPeer &peer, const RouteId &route_id, const Invocation &invocation,
        QueuedCommandMode mode, OutputWriterPair writers) -> Result<QueueInteractiveCommandReceipt>;
    // Root-internal only: returns immutable queued metadata to the exact live phase-one
    // controller captured at PILS. It never exposes the retained original-owner or output FDs.
    [[nodiscard]] auto read_queued_interactive_command_internal(KernelPeer &peer,
                                                                const RouteId &route_id)
        -> Result<QueuedInteractiveCommandDispatch>;
    [[nodiscard]] auto
    read_direct_queued_interactive_command_internal(KernelPeer &peer, const RouteId &route_id,
                                                    DirectQueuedRoleBinding binding)
        -> Result<QueuedInteractiveCommandDispatch>;
    // Root-internal only: the exact controller that received PIRD may discard one uncommitted
    // command. It never changes the borrowed interactive parent's lifecycle.
    [[nodiscard]] auto
    cancel_queued_interactive_command_internal(KernelPeer &peer, const RequestId &request_id,
                                               const QueueTicket &ticket, const RouteId &route_id)
        -> Result<void>;
    // Root-internal only: the original PIRQ wrapper may query its own native queue record.
    // No caller-provided status is accepted.
    [[nodiscard]] auto
    query_queued_interactive_terminal_internal(KernelPeer &peer, const RequestId &request_id,
                                               const QueueTicket &ticket, const RouteId &route_id)
        -> Result<QueuedInteractiveCommandTerminal>;
    [[nodiscard]] auto query_queued_interactive_readiness_internal(
        KernelPeer &peer, const RequestId &request_id, const QueueTicket &ticket,
        const RouteId &route_id, bool target_prepared) -> Result<QueuedInteractiveCommandReadiness>;
    [[nodiscard]] auto
    confirm_queued_interactive_turn_internal(KernelPeer &peer, const RequestId &request_id,
                                             const QueueTicket &ticket, const RouteId &route_id)
        -> Result<void>;
    [[nodiscard]] auto mark_queued_interactive_turn_attached_internal(KernelPeer &peer,
                                                                      const RequestId &request_id,
                                                                      const RouteId &route_id)
        -> Result<void>;
    // Root-internal gate for the already authenticated PIFM path. It exposes no queue state:
    // success means this exact retained direct job reached both actual-turn and owner-confirmed.
    [[nodiscard]] auto
    queued_interactive_turn_confirmed_for_inbox_internal(const RequestId &request_id,
                                                         const RouteId &route_id) -> Result<void>;
    [[nodiscard]] auto
    claim_queued_original_owner_internal(KernelPeer &peer, const RequestId &request_id,
                                         const QueueTicket &ticket, const RouteId &route_id,
                                         const OriginPreflightNotice &notice)
        -> Result<QueuedOriginalOwnerDelegate>;
    // The target record is checked by the root-owned verifier before Broker returns this private
    // capability. A decoded wire aggregate cannot stand in for the verified PREPARE state.
    [[nodiscard]] auto
    verify_direct_queued_prepare_internal(KernelPeer &peer, const RequestId &request_id,
                                          const QueueTicket &ticket, const RouteId &route_id,
                                          const SignedChallengeV2 &challenge, Launcher &launcher)
        -> Result<VerifiedDirectQueuedPrepare>;
    // Local F may prepare only the retained direct queue record. The method supplies the saved
    // original remote peer to the shared V2 core; it never claims a relay capability.
    [[nodiscard]] auto prepare_direct_queued_internal(
        KernelPeer &frontend, const Invocation &invocation, const OriginAttestation &attestation,
        const AuthorityInstance &instance, std::span<const BrokerLauncherBinding> launchers,
        const VerifiedRuntimeEligibility *eligibility, const std::filesystem::path &private_key,
        std::unique_ptr<VerifiedDirectQueuedPrecommitAuthority> &authority,
        OnwardPrecommitBinder &binder) -> Result<PreparedOnwardChallenge>;
    [[nodiscard]] auto make_direct_queued_precommit_protection_internal(
        const VerifiedDirectQueuedPrecommitAuthority &authority,
        const RootSelectedDirectQueuedRole &role, const OwnedJob &job, Launcher &launcher)
        -> Result<std::unique_ptr<DirectQueuedPrecommitProtection>>;
    // This consumes the private verified capability and attaches only the retained writers.
    [[nodiscard]] auto
    bind_direct_queued_output_after_prepare(VerifiedDirectQueuedPrepare &prepared,
                                            Launcher &launcher) -> Result<void>;
    [[nodiscard]] auto retain_interactive_exit_internal(const Scope &scope, int launcher_pidfd)
        -> Result<void>;
    // The server checks this immediately before releasing a held interactive child. It binds the
    // acknowledgement to the current lease rather than only to controller-held wire fields.
    [[nodiscard]] auto interactive_scope_is_current_internal(const RouteId &route_id,
                                                             const RequestId &scope_id,
                                                             const ProcessIdentity &launcher)
        -> Result<void>;
    // Same checks as interactive_scope_is_current_internal, and it returns the key the current
    // lease was opened with. That key can differ from the route's enrolled default, so every
    // challenge for this scope must be built from it.
    [[nodiscard]] auto interactive_scope_selected_key_internal(const RouteId &route_id,
                                                               const RequestId &scope_id,
                                                               const ProcessIdentity &launcher)
        -> Result<HardwareKeyFingerprint>;
    [[nodiscard]] auto query_interactive_exit_internal(KernelPeer &peer, const RouteId &route_id,
                                                       const RequestId &scope_id)
        -> Result<InteractiveExitRecord>;
    [[nodiscard]] auto revoke_interactive_internal(const RouteId &route_id,
                                                   const RequestId &scope_id) -> Result<void>;
    // Root-internal teardown for a relay whose acknowledgement could not be delivered. The
    // exact scope identity prevents a disconnected caller from selecting another route or scope.
    [[nodiscard]] auto revoke_scoped_relay_internal(const RouteId &route_id,
                                                    const RequestId &scope_id) -> Result<void>;
    // Root-internal lifecycle transition. It closes scope and origin admission state while
    // retaining pending outcome reservations; it never rewrites a committed job outcome.
    [[nodiscard]] auto enter_maintenance_internal() -> Result<void>;
    [[nodiscard]] auto retire_internal(std::span<const BrokerLauncherBinding> launchers)
        -> Result<void>;

  private:
    struct PendingAdmission final {
        UserId caller_uid{};
        Scope scope;
        bool rollback_only{};
    };

    struct RetainedRelay final {
        RootValidatedRelayCapability capability;
        bool scope_closed{};
    };

    struct QueuedTargetNotice final {
        RequestId request_id;
        RouteId route_id;
        Nonce target_nonce;
        BootIdentity target_boot_identity;
        PolicyGeneration target_policy_generation{};
        ChallengeDigest invocation_digest;
    };

    struct QueuedInteractiveCommand final {
        enum class State : std::uint8_t {
            queued,
            prepared,
            committed,
            terminal,
            unknown,
        };

        Scope scope;
        ProcessIdentity original_owner;
        CgroupIdentity original_cgroup{};
        ReceivedFd original_owner_pidfd;
        std::optional<KernelPeer> original_owner_peer;
        QueueTicket ticket;
        InvocationDigest invocation_digest;
        Bytes canonical_invocation;
        QueuedCommandMode mode{QueuedCommandMode::direct};
        OutputWriterPair writers;
        std::chrono::steady_clock::time_point deadline;
        ProcessIdentity delivered_to;
        CgroupIdentity delivered_cgroup{};
        std::optional<DirectQueuedRoleBinding> delivered_role;
        bool origin_proof_claimed{};
        bool direct_prepare_claimed{};
        std::shared_ptr<QueuedOriginalOwnerGuard> origin_proof_guard;
        std::optional<QueuedTargetNotice> origin_notice;
        bool target_turn_attached{};
        bool original_owner_turn_confirmed{};
        State state{State::queued};
        std::optional<ExecutionResult> verified_result;
    };

    struct InteractiveControllerBinding final {
        RouteId route_id;
        RequestId scope_id;
        ProcessIdentity peer;
        ReceivedFd peer_pidfd;
    };

    static auto release_queue_owned_writers_after_native_bind(QueuedInteractiveCommand &queued)
        -> void;

    struct OriginPreflightRuntime;

    [[nodiscard]] static auto
    bounded_interactive_deadline(std::chrono::steady_clock::time_point parent_deadline,
                                 std::chrono::steady_clock::time_point now) noexcept
        -> std::chrono::steady_clock::time_point;
    auto discard_expired(std::chrono::steady_clock::time_point now) -> void;
    // Caller holds mutex_. Returns the key and key scope of the lease that an onward job for
    // this scope runs under, after checking that the lease is live, holds exactly this scope,
    // and allows the uid with that key. The key may differ from the enrolled default key.
    [[nodiscard]] auto onward_lease_key_locked(const RouteEnrollment &enrollment, UserId uid,
                                               const Scope &scope,
                                               std::chrono::steady_clock::time_point now) const
        -> Result<OnwardLeaseKey>;
    auto discard_queued_for_route(const RouteId &route_id) noexcept -> void;
    [[nodiscard]] auto queued_owner_is_at_capacity(UserId owner) const -> bool;
    [[nodiscard]] auto retire_pending(std::span<const BrokerLauncherBinding> launchers,
                                      std::chrono::steady_clock::time_point now) -> Result<void>;
    [[nodiscard]] auto
    reap_terminal_pending_after_maintenance(std::span<const BrokerLauncherBinding> launchers)
        -> Result<void>;
    [[nodiscard]] auto reap_relay_capabilities() -> Result<void>;
    [[nodiscard]] auto cancel_tracked_job(Launcher &launcher, const RequestId &request_id)
        -> Result<void>;
    [[nodiscard]] auto cancel_route_pending(const RouteId &route_id,
                                            std::span<const BrokerLauncherBinding> launchers)
        -> Result<void>;
    [[nodiscard]] auto close_origin_route_if_active(const RouteId &route_id) -> Result<void>;
    [[nodiscard]] auto read_queued_interactive_command_with_role_internal(
        KernelPeer &peer, const RouteId &route_id, std::optional<DirectQueuedRoleBinding> binding)
        -> Result<QueuedInteractiveCommandDispatch>;
    [[nodiscard]] auto open(KernelPeer &peer, const OpenRequest &request) -> Result<Response>;
    [[nodiscard]] auto launch(KernelPeer &peer, const LaunchRequest &request) -> Result<Response>;
    [[nodiscard]] auto close(KernelPeer &peer, const CloseRequest &request) -> Result<Response>;
    [[nodiscard]] auto list(const KernelPeer &peer) -> Result<Response>;
    // Only BrokerStatusServer may consume this proof, immediately into a retained controller.
    // Exposing it to another root-internal caller would permit a dropped proof to strand a relay.
    [[nodiscard]] auto claim_relay_capability_internal(const KernelPeer &peer)
        -> Result<RootValidatedRelayCapability>;
    [[nodiscard]] auto mint_direct_queued_controller_capability_internal(
        VerifiedDirectQueuedPrepare &prepared, RootSelectedDirectQueuedRole role,
        std::unique_ptr<DirectQueuedPrecommitProtection> &protection)
        -> Result<RootValidatedDirectQueuedControllerCapability>;
    [[nodiscard]] auto mint_direct_queued_native_association_internal(
        const VerifiedDirectQueuedPrecommitAuthority &authority, const OwnedJob &job)
        -> Result<DirectQueuedNativeAssociation>;
    [[nodiscard]] auto direct_queued_precommit_authority_current_internal(
        const VerifiedDirectQueuedPrecommitAuthority &authority) const -> Result<void>;
    [[nodiscard]] auto
    make_direct_queued_outcome_publisher_internal(DirectQueuedNativeAssociation association,
                                                  OutcomeStore &outcomes)
        -> Result<std::unique_ptr<DirectQueuedOutcomePublisher>>;
    [[nodiscard]] auto project_direct_queued_historical_result_internal(
        const DirectQueuedNativeAssociation &association, const ExecutionResult &result)
        -> Result<void>;

    friend class BrokerStatusServer;
    friend class BrokerTestAccess;
    friend class DirectQueuedOutcomePublisher;
    friend class DirectQueuedBinder;

    RootPolicy policy_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, RouteLease> leases_;
    std::map<std::array<std::byte, 16>, RetainedRelay> relay_capabilities_;
    std::map<std::array<std::byte, 16>, QueuedInteractiveCommand> queued_commands_;
    std::map<std::array<std::byte, 16>, InteractiveControllerBinding> interactive_controllers_;
    std::unique_ptr<InteractiveExitStore> interactive_exits_;
    std::map<std::array<std::byte, 16>, PendingAdmission> pending_requests_;
    std::unique_ptr<OriginPreflightRuntime> origin_preflight_;
    bool admission_closed_{};
};

struct OriginAttestation final {
    RouteId route_id;
    RequestId request_id;
    Nonce target_nonce;
    ProcessIdentity requester_caller;
    ChallengeDigest invocation_digest;
    MachineIdentity requester_broker;
    Bytes signature;
};

// A seat must verify `signature` against `signer` under the challenge namespace before it shows
// a PIN. `frame` is retained verbatim so that verification cannot silently re-encode the
// challenge with a different representation.
struct SignedChallenge final {
    Challenge challenge;
    Bytes frame;
    Bytes signature;
    MachineIdentity signer;
};

struct TargetChallengeSigningRequest final {
    Challenge challenge;
    std::filesystem::path private_key;
};

// The target receives this only after OriginPreflightState has verified the POR. The state keeps
// the claim live until signing consumes it, so callers cannot use a copied capability after route
// closure or its deadline. Neither reference is represented in an RPC payload.
struct TargetChallengeV2SigningRequest final {
    ChallengeV2 challenge;
    const VerifiedOriginPreflight &origin_preflight;
    OriginPreflightState &origin_state;
    std::filesystem::path private_key;
};

// Exact target challenge bytes plus the exact requester-broker POR sidecar that the seat must
// independently verify before it opens a hardware key.
struct SignedChallengeV2 final {
    ChallengeV2 challenge;
    Bytes frame;
    Bytes signature;
    MachineIdentity signer;
    Bytes origin_record;
    Bytes origin_signature;
    MachineIdentity origin_signer;
};

struct DirectQueuedPrecommitNotice final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    BootIdentity target_boot_identity;
    PolicyGeneration target_policy_generation{};
    ChallengeDigest invocation_digest;
};

// This records only the evidence already verified before a native PREPARE claim. It cannot
// authorize target approval and deliberately contains no signed target challenge.
class VerifiedDirectQueuedPrecommitAuthority final {
  private:
    class ConstructionToken final {
      private:
        ConstructionToken() = default;

        friend class Broker;
    };

  public:
    VerifiedDirectQueuedPrecommitAuthority(const VerifiedDirectQueuedPrecommitAuthority &) = delete;
    auto operator=(const VerifiedDirectQueuedPrecommitAuthority &)
        -> VerifiedDirectQueuedPrecommitAuthority & = delete;
    VerifiedDirectQueuedPrecommitAuthority(VerifiedDirectQueuedPrecommitAuthority &&) noexcept =
        default;
    auto operator=(VerifiedDirectQueuedPrecommitAuthority &&) noexcept
        -> VerifiedDirectQueuedPrecommitAuthority & = default;
    ~VerifiedDirectQueuedPrecommitAuthority() = default;

  private:
    VerifiedDirectQueuedPrecommitAuthority(ConstructionToken, RequestId request_id,
                                           QueueTicket ticket, RouteId route_id,
                                           std::shared_ptr<QueuedOriginalOwnerGuard> guard,
                                           DirectQueuedPrecommitNotice notice,
                                           Scope original_s2_scope, Invocation invocation,
                                           RequestOwner expected_owner,
                                           DirectQueuedRoleBinding delivered_role) noexcept;

    RequestId request_id_;
    QueueTicket ticket_;
    RouteId route_id_;
    std::shared_ptr<QueuedOriginalOwnerGuard> guard_;
    DirectQueuedPrecommitNotice notice_;
    Scope original_s2_scope_;
    Invocation invocation_;
    RequestOwner expected_owner_;
    DirectQueuedRoleBinding delivered_role_;

    friend class Broker;
};

// This stays inside the requester root process between target PREPARE verification and direct
// output binding. It is move-only and has neither a public constructor nor serializable fields.
class VerifiedDirectQueuedPrepare final {
  public:
    VerifiedDirectQueuedPrepare(const VerifiedDirectQueuedPrepare &) = delete;
    auto operator=(const VerifiedDirectQueuedPrepare &) -> VerifiedDirectQueuedPrepare & = delete;
    VerifiedDirectQueuedPrepare(VerifiedDirectQueuedPrepare &&) noexcept = default;
    auto operator=(VerifiedDirectQueuedPrepare &&) noexcept
        -> VerifiedDirectQueuedPrepare & = default;
    ~VerifiedDirectQueuedPrepare() = default;

  private:
    VerifiedDirectQueuedPrepare(RequestId request_id, QueueTicket ticket, RouteId route_id,
                                std::shared_ptr<QueuedOriginalOwnerGuard> guard,
                                SignedChallengeV2 challenge, OwnedJob job,
                                DirectQueuedRoleBinding delivered_role) noexcept
        : request_id_{request_id}, ticket_{ticket}, route_id_{route_id}, guard_{std::move(guard)},
          challenge_{std::move(challenge)}, job_{job}, delivered_role_{std::move(delivered_role)} {}

    RequestId request_id_;
    QueueTicket ticket_;
    RouteId route_id_;
    std::shared_ptr<QueuedOriginalOwnerGuard> guard_;
    SignedChallengeV2 challenge_;
    OwnedJob job_;
    DirectQueuedRoleBinding delivered_role_;
    bool writers_bound_{};
    bool consumed_{};

    friend class Broker;
    friend class RootValidatedDirectQueuedControllerCapability;
};

// One direct job owns this root-only pair from native binding until its controller takes it over.
// Launcher receives only a duplicate through bind(), so the controller can never rebind a second
// pair after challenge exposure.
class DirectQueuedPrecommitProtection final {
  public:
    DirectQueuedPrecommitProtection(const DirectQueuedPrecommitProtection &) = delete;
    auto operator=(const DirectQueuedPrecommitProtection &)
        -> DirectQueuedPrecommitProtection & = delete;
    DirectQueuedPrecommitProtection(DirectQueuedPrecommitProtection &&) = delete;
    auto operator=(DirectQueuedPrecommitProtection &&)
        -> DirectQueuedPrecommitProtection & = delete;
    ~DirectQueuedPrecommitProtection();

  private:
    DirectQueuedPrecommitProtection(OwnedJob job, std::unique_ptr<PrecommitSources> sources,
                                    ReceivedFd seat_loss, ReceivedFd precommit_peer) noexcept;

    [[nodiscard]] static auto create(OwnedJob job, DirectQueuedPrecommitWatch watch)
        -> Result<std::unique_ptr<DirectQueuedPrecommitProtection>>;
    [[nodiscard]] auto bind(Launcher &launcher) -> Result<void>;
    [[nodiscard]] auto matches(const OwnedJob &job) const noexcept -> bool;
    [[nodiscard]] auto bound() const noexcept -> bool;
    [[nodiscard]] auto duplicate_sources() const -> Result<PrecommitSources>;
    [[nodiscard]] auto duplicate_seat_loss() const -> Result<ReceivedFd>;
    [[nodiscard]] auto duplicate_precommit_peer() const -> Result<ReceivedFd>;

    OwnedJob job_;
    std::unique_ptr<PrecommitSources> sources_;
    ReceivedFd seat_loss_;
    ReceivedFd precommit_peer_;
    bool bound_{};

    friend class Broker;
    friend class RootValidatedDirectQueuedControllerCapability;
    friend class TargetController;
};

// Immutable root-minted native evidence. It outlives the live F role and the precommit guard, so
// native cancellation and publication never depend on a target-signed challenge.
class DirectQueuedNativeAssociation final {
  private:
    class ConstructionToken final {
      private:
        ConstructionToken() = default;

        friend class Broker;
    };

  public:
    DirectQueuedNativeAssociation(const DirectQueuedNativeAssociation &) = default;
    auto operator=(const DirectQueuedNativeAssociation &)
        -> DirectQueuedNativeAssociation & = default;
    DirectQueuedNativeAssociation(DirectQueuedNativeAssociation &&) noexcept = default;
    auto operator=(DirectQueuedNativeAssociation &&) noexcept
        -> DirectQueuedNativeAssociation & = default;
    ~DirectQueuedNativeAssociation() = default;

    DirectQueuedNativeAssociation(ConstructionToken, RequestId request_id, QueueTicket ticket,
                                  RouteId route_id, DirectQueuedPrecommitNotice notice,
                                  Invocation invocation, ChallengeDigest invocation_digest,
                                  Scope original_s2_scope, OwnedJob job,
                                  RequestOwner expected_owner) noexcept;

  private:
    RequestId request_id_;
    QueueTicket ticket_;
    RouteId route_id_;
    DirectQueuedPrecommitNotice notice_;
    Invocation invocation_;
    ChallengeDigest invocation_digest_;
    Scope original_s2_scope_;
    OwnedJob job_;
    RequestOwner expected_owner_;

    friend class Broker;
    friend class DirectQueuedOutcomePublisher;
};

// Only Broker can construct this publisher from an immutable association and the installed
// OutcomeStore. Its later publication path is deliberately independent of the live role.
class DirectQueuedOutcomePublisher final {
  private:
    class ConstructionToken final {
      private:
        ConstructionToken() = default;

        friend class Broker;
    };

  public:
    DirectQueuedOutcomePublisher(const DirectQueuedOutcomePublisher &) = delete;
    auto operator=(const DirectQueuedOutcomePublisher &) -> DirectQueuedOutcomePublisher & = delete;
    DirectQueuedOutcomePublisher(DirectQueuedOutcomePublisher &&) = delete;
    auto operator=(DirectQueuedOutcomePublisher &&) -> DirectQueuedOutcomePublisher & = delete;
    ~DirectQueuedOutcomePublisher() = default;

    DirectQueuedOutcomePublisher(ConstructionToken, Broker &broker,
                                 DirectQueuedNativeAssociation association,
                                 OutcomeStore &outcomes) noexcept;

  private:
    [[nodiscard]] auto publish_from_store(const OwnedJob &job, const ExecutionResult &result)
        -> Result<void>;
    [[nodiscard]] static auto allows_projection(const std::optional<ExecutionResult> &previous,
                                                const ExecutionResult &next) noexcept -> bool;
    [[nodiscard]] auto matches_capability(
        const RootValidatedDirectQueuedControllerCapability &capability) const noexcept -> bool;

    // Broker and OutcomeStore are service-owned and outlive each retained controller/publisher.
    Broker &broker_;
    DirectQueuedNativeAssociation association_;
    OutcomeStore &outcomes_;
    std::optional<ExecutionResult> published_;

    friend class Broker;
    friend class TargetController;
    friend class BrokerTestAccess;
    friend class BrokerStatusServer;
};

// This move-only capability seals the current direct F role together with the verified prepare
// tuple. It is not serializable and admits no caller-supplied authority or result.
class RootValidatedDirectQueuedControllerCapability final {
  private:
    class ConstructionToken final {
      private:
        ConstructionToken() = default;

        friend class Broker;
        friend class DirectQueuedOutcomePublisher;
    };

  public:
    RootValidatedDirectQueuedControllerCapability(
        const RootValidatedDirectQueuedControllerCapability &) = delete;
    auto operator=(const RootValidatedDirectQueuedControllerCapability &)
        -> RootValidatedDirectQueuedControllerCapability & = delete;
    RootValidatedDirectQueuedControllerCapability(
        RootValidatedDirectQueuedControllerCapability &&) noexcept = default;
    auto operator=(RootValidatedDirectQueuedControllerCapability &&) noexcept
        -> RootValidatedDirectQueuedControllerCapability & = default;
    ~RootValidatedDirectQueuedControllerCapability() = default;

    RootValidatedDirectQueuedControllerCapability(
        ConstructionToken, VerifiedDirectQueuedPrepare prepared, RootSelectedDirectQueuedRole role,
        Nonce target_nonce, BootIdentity target_boot_identity,
        PolicyGeneration target_policy_generation, ChallengeDigest invocation_digest,
        std::unique_ptr<DirectQueuedPrecommitProtection> protection) noexcept;

    [[nodiscard]] auto verify_precommit() const -> Result<void>;
    [[nodiscard]] auto verify_direct_role_live() const -> Result<void>;
    [[nodiscard]] auto verify_precommit_sender(const KernelPeer &peer) const -> Result<void>;
    [[nodiscard]] auto verify_original_owner_turn(const KernelPeer &peer) const -> Result<void>;
    [[nodiscard]] auto verify_result_recipient(const KernelPeer &peer) const -> Result<void>;

  private:
    [[nodiscard]] auto make_precommit_watch() const noexcept -> Result<DirectQueuedPrecommitWatch>;

    RootSelectedDirectQueuedRole role_;
    RequestId request_id_;
    QueueTicket ticket_;
    RouteId route_id_;
    std::shared_ptr<QueuedOriginalOwnerGuard> guard_;
    SignedChallengeV2 challenge_;
    Nonce target_nonce_;
    BootIdentity target_boot_identity_;
    PolicyGeneration target_policy_generation_{};
    ChallengeDigest invocation_digest_;
    OwnedJob job_;
    std::unique_ptr<DirectQueuedPrecommitProtection> protection_;

    friend class Broker;
    friend class TargetController;
    friend class DirectQueuedOutcomePublisher;
};

// All inputs are root-internal values. `scope` originates from the target's existing root-owned
// remote scope and is checked again against the captured peer before job creation.
struct OnwardPrepareAndSignRequest final {
    Scope scope;
    Invocation invocation;
    OriginAttestation attestation;
    std::filesystem::path private_key;
};

// The caller may pass this only to the next root-internal seat transport stage. The absence of a
// result means no prepared job remains: the broker cancels it before returning an error.
struct PreparedOnwardChallenge final {
    OwnedJob job;
    SignedChallengeV2 challenge;
};

struct OriginAttestationSigningRequest final {
    OriginAttestation attestation;
    std::filesystem::path private_key;
};

// Signs an exact canonical target challenge using the root-only enrolled broker key. The local
// broker validates its policy snapshot before invoking the fixed helper. The seat independently
// verifies the signature against the enrolled target broker public key; a wrong private key can
// therefore never become a trusted target identity.
[[nodiscard]] auto sign_target_challenge(const RootPolicy &policy,
                                         const TargetChallengeSigningRequest &request)
    -> Result<SignedChallenge>;

// Root-internal onward-request boundary. It has no PRPC entry point and accepts only a consumed
// origin claim. Version one challenge signing cannot be used as a fallback for this route.
[[nodiscard]] auto sign_target_challenge_v2(const RootPolicy &policy,
                                            const TargetChallengeV2SigningRequest &request)
    -> Result<SignedChallengeV2>;

// The requester broker signs only a canonical POR record under the separate origin namespace.
// This function does not open a route, create an owned job, or expose a public RPC operation.
[[nodiscard]] auto sign_origin_attestation(const RootPolicy &policy,
                                           const OriginAttestationSigningRequest &request)
    -> Result<OriginAttestation>;

// Encodes the unframed POR\x01 record authenticated by the requester broker. This is pure so
// protocol fixtures can verify the broker's signed bytes without loading a key or checking route
// enrollment.
[[nodiscard]] auto encode_origin_attestation_record(const OriginAttestation &attestation)
    -> Result<Bytes>;

// Parses an exact unframed POR\x01 record and attaches only the detached signature bytes supplied
// by the transport. It does not authorize the embedded requester identity or verify the signature.
[[nodiscard]] auto decode_origin_attestation_record(ByteView record, ByteView signature)
    -> Result<OriginAttestation>;

// Verifies an enrolled requester-broker signature over an onward request. The target's local
// controller is deliberately not part of this cross-host origin record.
[[nodiscard]] auto
verify_origin_attestation(const OriginAttestation &attestation, const RouteEnrollment &enrollment,
                          const Nonce &target_nonce, const ChallengeDigest &invocation_digest)
    -> Result<void>;

enum class TargetEvent : std::uint8_t {
    cancelled,
    seat_locked,
    transport_lost,
    deadline_expired,
};

// This serializes only events accepted by the target. An external event that has not reached
// observe() has no ordering relationship to commit().
class CommitmentSequencer final {
  public:
    [[nodiscard]] auto prepare(const RequestId &id) -> Result<void>;
    [[nodiscard]] auto observe(const RequestId &id, TargetEvent event) -> Result<ExecutionResult>;
    [[nodiscard]] auto commit(const RequestId &id) -> Result<ExecutionResult>;

  private:
    enum class State : std::uint8_t { pending, not_started, committed };
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, State> states_;
};

[[nodiscard]] auto request_payload_matches_operation(const Request &request) noexcept -> bool;
[[nodiscard]] auto route_enrollment_allows(const RouteEnrollment &route, UserId caller_uid,
                                           const HardwareKeyFingerprint &key) noexcept -> bool;

// The keys an onward challenge offers on this route, read only from root policy and the lease.
// PIN mode on an unflagged route gets a v2 choice fixed to the lease key. Touch mode on an
// unflagged route gets a v4 choice of the route's whole allowed set, sorted bytewise, even when
// the lease is narrowed. A flagged route keeps today's v4 choice in either mode: the route's
// allowed keys, or only the lease key when the lease is narrowed. The hint is always the lease
// key. Refuses a lease key outside the route's set, and a set that valid_allowed_keys rejects,
// such as more than 8 keys; it never truncates.
[[nodiscard]] auto onward_key_choice(const RouteEnrollment &enrollment,
                                     const HardwareKeyFingerprint &lease_key, LeaseKeyScope scope,
                                     ApprovalVerification mode = ApprovalVerification::pin)
    -> Result<OnwardKeyChoice>;
// True when a v4 challenge's list is the route's whole allowed set in sorted order, or exactly
// one member of it, and its hint is listed. The target checks this before signing and the seat
// checks it before showing a card. Touch mode accepts that list while seat_key_choice is off.
// PIN mode still requires the flag.
[[nodiscard]] auto
onward_challenge_keys_match_route(const RouteEnrollment &enrollment, const ChallengeV2 &challenge,
                                  ApprovalVerification mode = ApprovalVerification::pin) -> bool;
[[nodiscard]] auto onward_list_matches_route(const RouteEnrollment &enrollment,
                                             const ChallengeV2 &challenge) -> bool;
// True when a challenge carries exactly the keys of one lease's choice: for v2, the hint as its
// selected key and no list; for v4, the same list in the same order and the same hint. The target
// checks this on its own held challenge before signing it.
[[nodiscard]] auto onward_challenge_matches_key_choice(const ChallengeV2 &challenge,
                                                       const OnwardKeyChoice &keys) -> bool;

} // namespace omarchy::privilege
