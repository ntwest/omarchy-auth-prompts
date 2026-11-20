#pragma once

#include "approval_verification.hpp"
#include "authority_instance.hpp"
#include "broker.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "types.hpp"

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
#include "current_policy_witness.hpp"
#include "status_runtime.hpp"
#endif

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <sys/types.h>

namespace omarchy::privilege {

#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
class BrokerStatusServerTestAccess;

// Harness input for the production released-controller selector. The test harness supplies
// kernel-captured message peers and real pidfds/sockets; production never accepts this aggregate.
struct ReleasedInteractiveControllerLookupTestCandidate final {
    ProcessIdentity peer;
    CgroupIdentity peer_cgroup{};
    RouteId route_id;
    int peer_pidfd{-1};
    int parked_socket{-1};
    bool released{};
};

// Fixture-only binding values. Production obtains every field from the opaque prepared authority
// and root-owned policy; this cannot be compiled into the installed server.
struct ClosedRuntimeTestBinding final {
    ProfileId profile;
    PolicyGeneration generation{};
    BootIdentity boot;
    Bytes authority_record_digest;
};

struct ClosedRuntimeTestEvidence final {
    bool prepared_verified{};
    RootPolicy current_policy;
    CurrentPolicyWitness witness;
    bool witness_published{};
};
#endif
struct ProfileManifest;

struct BrokerSocketEndpoint final {
    std::filesystem::path path;
    uid_t owner{};
    gid_t group{};
    mode_t mode{};
};

struct LifecycleSettlementStatus final {
    BootIdentity boot;
    PolicyGeneration profile_epoch{};
    PolicyGeneration policy_generation{};
    std::size_t active_committed_jobs{};
    ProcessIdentity broker;
};

// Root-owned inputs retained for the broker lifetime. None are accepted over PRPC.
struct BrokerRuntimePaths final {
    std::filesystem::path policy;
    std::filesystem::path outcomes;
    std::filesystem::path administrator_enrollment;
    // Empty keeps the staged broker's PSRQ endpoint as a typed denial. The root service must
    // provide an absolute root-owned key before it can construct a StatusRuntime.
    std::filesystem::path status_signing_key{};
    // Signs target ChallengeV2 records. It is retained from root configuration, never a relay
    // field, and remains unusable until the separate onward transport is installed.
    std::filesystem::path target_challenge_signing_key{};
    // These paths enable the requester-only PRPQ endpoint. The submission directory and broker
    // key are root-owned local configuration, never requester protocol fields.
    std::filesystem::path requester_submissions{};
    std::filesystem::path requester_signing_key{};
    // Enables requester-local PSPQ recovery proof signing. It uses the fixed root-owned key
    // under the dedicated status signature purpose; no key selector is accepted over the socket.
    std::filesystem::path requester_status_signing_key{};
};

// The key rule applied when a target approval arrives, after the policy-equality check. For a v2
// challenge, its fixed key must still be in the current route's allowed keys; the used key is not
// read, because the verifier then holds the approval to exactly that key. For a v4 challenge, the
// used key must be in both the retained challenge's list and the current route's allowed keys.
// Key choice allows that while the flag is set. Touch mode allows it while the target setting is
// touch, including when the flag is off. Pin mode without the flag refuses a v4 receipt.
[[nodiscard]] auto
approval_key_allowed(const RouteEnrollment &current, const ChallengeV2 &retained,
                     const HardwareKeyFingerprint &used,
                     ApprovalVerification verification = ApprovalVerification::pin) -> bool;

// Status is deliberately ID-only Unknown. Route operations require a verified active authority.
class BrokerStatusServer final {
  private:
    struct Impl;

  public:
    [[nodiscard]] static auto create(const BrokerSocketEndpoint &endpoint)
        -> Result<std::unique_ptr<BrokerStatusServer>>;
    [[nodiscard]] static auto create_with_routes(const BrokerSocketEndpoint &endpoint,
                                                 RootPolicy policy, AuthorityInstance authority,
                                                 BrokerRuntimePaths paths)
        -> Result<std::unique_ptr<BrokerStatusServer>>;
    // Creates the fixed root lifecycle endpoint while admission is closed. This accepts only
    // maintenance-verified prepared authority evidence and never constructs active runtime
    // dependencies.
    [[nodiscard]] static auto create_closed(const BrokerSocketEndpoint &endpoint, RootPolicy policy,
                                            PreparedAuthorityInstance prepared,
                                            BrokerRuntimePaths runtime_paths = {})
        -> Result<std::unique_ptr<BrokerStatusServer>>;

    BrokerStatusServer(const BrokerStatusServer &) = delete;
    auto operator=(const BrokerStatusServer &) -> BrokerStatusServer & = delete;
    BrokerStatusServer(BrokerStatusServer &&) = delete;
    auto operator=(BrokerStatusServer &&) -> BrokerStatusServer & = delete;
    ~BrokerStatusServer();

    explicit BrokerStatusServer(std::unique_ptr<Impl> impl);

    [[nodiscard]] auto accept_client() -> Result<void>;
    // Returns unavailable when no client arrives by the bounded deadline. The listener is
    // nonblocking, so a client that disconnects before acceptance cannot hold the event loop.
    [[nodiscard]] auto accept_client_for(std::chrono::milliseconds timeout) -> Result<void>;
    // Inspects the accepted peer without consuming a packet. It returns true and releases that
    // peer only for a clean connect-and-close with no data or ancillary records. It returns false
    // when a packet is ready, and nullopt while the peer has not sent or closed yet. Packets and
    // pending peers remain retained for the normal request path or caller failure handling.
    [[nodiscard]] auto discard_clean_disconnect() -> Result<std::optional<bool>>;
    [[nodiscard]] auto serve_request() -> Result<void>;
    // Processes at most one packet from one accepted connection and accepts at most one new
    // connection. This keeps a parked interactive controller from monopolizing the broker.
    [[nodiscard]] auto serve_fair_once(std::chrono::milliseconds timeout) -> Result<void>;
    // Advances deadline, relay-loss and held-job cleanup even without a new client.
    [[nodiscard]] auto tick() -> Result<void>;
    [[nodiscard]] auto has_client() const noexcept -> bool;
    // Root-internal lifecycle boundary. It closes new admission before cleanup, leaves committed
    // work pollable, and does not prove that any authenticator has settled.
    [[nodiscard]] auto quiesce_for_maintenance_internal() -> Result<BrokerMaintenanceStatus>;
    [[nodiscard]] auto maintenance_status_internal() const noexcept -> BrokerMaintenanceStatus;
    [[nodiscard]] auto settle_for_lifecycle_internal(LifecycleSettlementOperation operation)
        -> Result<LifecycleSettlementStatus>;

    // Root-internal only: PRPC has no prepare operation. KernelPeer must come from a live,
    // captured Unix peer after the broker opened and launched its scope.
    [[nodiscard]] auto prepare_internal(KernelPeer &peer, const PrepareRequest &request)
        -> Result<OwnedJob>;
    // Root-internal V2 seam. It derives the target scope from the captured peer and the signer
    // path from BrokerRuntimePaths before entering the existing one-use POR admission path.
    // PRPC cannot invoke this method.
    [[nodiscard]] auto prepare_onward_internal(KernelPeer &peer, const Invocation &invocation,
                                               const OriginAttestation &attestation)
        -> Result<PreparedOnwardChallenge>;
    [[nodiscard]] auto prepare_direct_queued_internal(KernelPeer &peer,
                                                      const Invocation &invocation,
                                                      const OriginAttestation &attestation)
        -> Result<PreparedOnwardChallenge>;
    // Root-internal composition for Task 3's direct path. It verifies the target-signed PREPARE
    // record, mints no wire-visible capability, and binds only the original queued writers.
    [[nodiscard]] auto bind_direct_queued_output_after_prepare_internal(
        KernelPeer &peer, const RequestId &request_id, const QueueTicket &ticket,
        const RouteId &route_id, const SignedChallengeV2 &challenge) -> Result<void>;
    // Root-internal only: cancels a prepared, uncommitted job before its route scope closes.
    [[nodiscard]] auto close_internal(KernelPeer &peer, const CloseRequest &request)
        -> Result<Response>;

  private:
#ifdef OMARCHY_PRIVILEGE_BROKER_SERVER_TEST_HARNESS
    // Test-only seam. Production enters through create_with_routes(), which constructs its own
    // StatusRuntime from root-owned inputs. This declaration and its implementation are absent
    // from the production broker-server library, so production cannot accept an injected runtime.
    [[nodiscard]] static auto
    create_with_status_runtime_for_test(const BrokerSocketEndpoint &endpoint,
                                        std::unique_ptr<StatusWireRuntime> runtime)
        -> Result<std::unique_ptr<BrokerStatusServer>>;

    // This exists only in the distinct test harness. Production captures its own active profile
    // and cannot provide an arbitrary manifest to the eligibility binder.
    [[nodiscard]] static auto
    reviewed_invocation_is_eligible_for_test(const ProfileManifest &manifest,
                                             const AuthorityInstance &authority,
                                             const Invocation &invocation) -> Result<bool>;

    [[nodiscard]] static auto held_pila_requires_acknowledgement_for_test(ByteView input) -> bool;
    // Exercises cancellation with only an actual retained transport identity. It creates no
    // controller, policy, claim, or authority and is absent from the production library.
    [[nodiscard]] auto cancel_retained_inbox_for_test() -> Result<void>;
    [[nodiscard]] static auto
    held_pila_expired_for_test(std::chrono::steady_clock::time_point prepared,
                               std::chrono::steady_clock::time_point now) -> bool;

    // Test-only evidence seam for the exact retained-policy/witness comparison used after the
    // production factory has independently verified its opaque prepared authority.
    [[nodiscard]] static auto
    closed_runtime_binding_matches_for_test(const ClosedRuntimeTestBinding &binding,
                                            const CurrentPolicyWitness &witness) -> bool;
    [[nodiscard]] static auto closed_runtime_factory_evidence_matches_for_test(
        const RootPolicy &retained, const RootPolicy &current,
        const ClosedRuntimeTestBinding &binding, const CurrentPolicyWitness &witness) -> bool;
    static auto install_closed_runtime_evidence_for_test(ClosedRuntimeTestEvidence evidence)
        -> void;
    [[nodiscard]] auto quiesce_after_admission_handoff_failure_for_test()
        -> Result<BrokerMaintenanceStatus>;
    [[nodiscard]] static auto released_interactive_controller_socket_for_test(
        KernelPeer &peer, const RouteId &route_id,
        std::span<const ReleasedInteractiveControllerLookupTestCandidate> candidates)
        -> Result<int>;

    friend class BrokerStatusServerTestAccess;
#endif
    // The fixed PAHT dispatch is the sole caller. Keeping this private ensures that active
    // dependencies cannot be installed and admission opened without the PAHA response path that
    // retains the broker dispatch mutex through its write.
    [[nodiscard]] auto admission_handoff_internal() -> Result<void>;
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
