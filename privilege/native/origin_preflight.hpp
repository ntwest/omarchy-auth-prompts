#pragma once

#include "broker.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>

namespace omarchy::privilege {

// Production uses a target-local monotonic clock. A fixture can supply a deterministic clock
// without changing the nonce source or the attestation verifier.
class OriginPreflightClock {
  public:
    virtual ~OriginPreflightClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::steady_clock::time_point = 0;
};

class SteadyOriginPreflightClock final : public OriginPreflightClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::steady_clock::time_point override;
};

// This seam leaves production verification at verify_origin_attestation(), while allowing the
// state machine to prove one-use and lifecycle behavior without a software signing key.
class OriginAttestationVerifier {
  public:
    virtual ~OriginAttestationVerifier() = default;
    [[nodiscard]] virtual auto verify(const OriginAttestation &attestation,
                                      const RouteEnrollment &enrollment, const Nonce &target_nonce,
                                      const ChallengeDigest &invocation_digest) const
        -> Result<void> = 0;
};

class NativeOriginAttestationVerifier final : public OriginAttestationVerifier {
  public:
    [[nodiscard]] auto verify(const OriginAttestation &attestation,
                              const RouteEnrollment &enrollment, const Nonce &target_nonce,
                              const ChallengeDigest &invocation_digest) const
        -> Result<void> override;
};

// classify_caller() verifies that a live peer is in a root-owned remote scope and that its
// cgroup belongs to that scope. The cgroup is repeated here so state can reject a classifier
// result that is not for this exact peer.
struct OriginPreflightPeerClassification final {
    ScopeDisposition disposition{ScopeDisposition::refuse};
    std::optional<RouteId> route_id;
    CgroupIdentity cgroup_identity{};
};

class OriginPreflightPeerClassifier {
  public:
    virtual ~OriginPreflightPeerClassifier() = default;
    [[nodiscard]] virtual auto classify(const KernelPeer &peer)
        -> Result<OriginPreflightPeerClassification> = 0;
};

class NativeOriginPreflightPeerClassifier final : public OriginPreflightPeerClassifier {
  public:
    [[nodiscard]] auto classify(const KernelPeer &peer)
        -> Result<OriginPreflightPeerClassification> override;
};

struct OriginPreflightPolicy final {
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
    std::chrono::nanoseconds lifetime{};
    std::size_t maximum_pending{};
};

// A root-side route activation binds preflights to one remote scope cgroup. Generation changes
// on each explicit activation, so a close for an old lease cannot revoke a later reopen.
struct OriginPreflightLease final {
    RouteId route_id;
    CgroupIdentity cgroup_identity{};
    std::uint64_t generation{};
};

// This record is issued before an OwnedJob or RequestOwner exists. It binds the target nonce to
// the exact current peer and cgroup, rather than to an untrusted relay identity.
struct OriginPreflight final {
    RequestId request_id;
    RouteId route_id;
    OriginPreflightLease lease;
    Nonce target_nonce;
    ProcessIdentity relay_peer;
    CgroupIdentity relay_cgroup{};
    ChallengeDigest invocation_digest;
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
};

struct VerifiedOriginPreflight final {
    [[nodiscard]] auto preflight() const noexcept -> const OriginPreflight & { return preflight_; }
    [[nodiscard]] auto original_caller() const noexcept -> const ProcessIdentity & {
        return original_caller_;
    }
    [[nodiscard]] auto requester_broker() const noexcept -> const MachineIdentity & {
        return requester_broker_;
    }
    [[nodiscard]] auto attestation() const noexcept -> const OriginAttestation & {
        return attestation_;
    }
    [[nodiscard]] auto origin_record() const noexcept -> const Bytes & { return origin_record_; }
    [[nodiscard]] auto origin_proof_binding() const noexcept -> const OriginProofBindingDigest & {
        return origin_proof_binding_;
    }

  private:
    friend class OriginPreflightState;
    using SigningToken = std::array<std::byte, 16>;

    VerifiedOriginPreflight(OriginPreflight preflight_value, ProcessIdentity caller_value,
                            MachineIdentity broker_value, OriginAttestation attestation_value,
                            Bytes record_value, OriginProofBindingDigest binding_value,
                            SigningToken signing_token) noexcept
        : preflight_{std::move(preflight_value)}, original_caller_{caller_value},
          requester_broker_{std::move(broker_value)}, attestation_{std::move(attestation_value)},
          origin_record_{std::move(record_value)}, origin_proof_binding_{std::move(binding_value)},
          signing_token_{signing_token} {}

    OriginPreflight preflight_;
    ProcessIdentity original_caller_;
    MachineIdentity requester_broker_;
    OriginAttestation attestation_;
    Bytes origin_record_;
    OriginProofBindingDigest origin_proof_binding_;
    SigningToken signing_token_;
};

// A move-only root-internal guard. OriginPreflightState retains its mutex until this object is
// destroyed, so target route closure cannot interleave with the signature it authorizes.
class OriginPreflightSigningLease final {
  private:
    friend class OriginPreflightState;
    explicit OriginPreflightSigningLease(std::unique_lock<std::mutex> lock) noexcept
        : lock_{std::move(lock)} {}

    std::unique_lock<std::mutex> lock_;
};

// Root-internal state only. It neither creates an owned job nor exposes an RPC operation. A
// later broker integration must call issue() before construction of RequestOwner or Launcher.
class OriginPreflightState final {
  private:
    class ConstructionToken final {
      private:
        friend class OriginPreflightState;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto
    create(OriginPreflightPolicy policy, const OriginPreflightClock &clock,
           const OriginAttestationVerifier &verifier, OriginPreflightPeerClassifier &classifier)
        -> Result<std::unique_ptr<OriginPreflightState>>;

    // Public only for std::make_unique; ConstructionToken confines construction to create().
    OriginPreflightState(OriginPreflightPolicy policy, const OriginPreflightClock &clock,
                         const OriginAttestationVerifier &verifier,
                         OriginPreflightPeerClassifier &classifier, ConstructionToken) noexcept;

    OriginPreflightState(const OriginPreflightState &) = delete;
    auto operator=(const OriginPreflightState &) -> OriginPreflightState & = delete;
    OriginPreflightState(OriginPreflightState &&) = delete;
    auto operator=(OriginPreflightState &&) -> OriginPreflightState & = delete;
    ~OriginPreflightState() = default;

    // Explicit activation revokes any former lease for this route before allowing a reopen.
    [[nodiscard]] auto activate_route(const KernelPeer &peer, const RootPolicy &policy,
                                      const RouteId &route_id) -> Result<OriginPreflightLease>;

    [[nodiscard]] auto issue(const KernelPeer &peer, const RootPolicy &policy,
                             const RequestId &request_id, const OriginPreflightLease &lease,
                             const ChallengeDigest &invocation_digest) -> Result<OriginPreflight>;

    // Verify against the current root policy, then atomically remove the matching preflight. A
    // failed proof leaves it usable until its deadline or route closure. A successful claim moves
    // it to state-owned verified storage, where it remains until one signing lease consumes it.
    [[nodiscard]] auto claim(const KernelPeer &peer, const RootPolicy &policy,
                             const OriginAttestation &attestation)
        -> Result<VerifiedOriginPreflight>;

    // Root-internal V2 signing admission. This validates an immutable capability against the
    // retained verified claim, consumes it, and keeps the state lock through signature emission.
    // There is no RPC transport for the capability or the signing lease.
    [[nodiscard]] auto acquire_signing_lease(const RootPolicy &policy,
                                             const VerifiedOriginPreflight &claim)
        -> Result<OriginPreflightSigningLease>;

    // Root lifecycle diagnostics only. This is not an authorization signal or an RPC field.
    [[nodiscard]] auto waiting_close_count() const noexcept -> std::uint32_t {
        return close_waiters_.load();
    }

    // A route close is terminal for this exact lease. An explicit later activation receives a
    // different generation and is not affected by a stale close call.
    [[nodiscard]] auto close_route(const OriginPreflightLease &lease) -> Result<void>;

  private:
    struct Pending final {
        OriginPreflight preflight;
        std::chrono::steady_clock::time_point expires_at;
        MachineIdentity requester_broker;
    };

    struct VerifiedPending final {
        OriginPreflight preflight;
        std::chrono::steady_clock::time_point expires_at;
        VerifiedOriginPreflight::SigningToken signing_token{};
    };

    auto prune_expired(std::chrono::steady_clock::time_point now) -> void;
    [[nodiscard]] auto classify_remote_scope(const KernelPeer &peer, const RouteId &route_id)
        -> Result<OriginPreflightPeerClassification>;
    [[nodiscard]] static auto same_lease(const OriginPreflightLease &left,
                                         const OriginPreflightLease &right) noexcept -> bool;

    OriginPreflightPolicy policy_;
    const OriginPreflightClock &clock_;
    const OriginAttestationVerifier &verifier_;
    OriginPreflightPeerClassifier &classifier_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, Pending> pending_;
    std::map<std::array<std::byte, 16>, VerifiedPending> verified_;
    std::map<std::array<std::byte, 16>, OriginPreflightLease> active_leases_;
    std::atomic<std::uint32_t> close_waiters_{0U};
    std::uint64_t next_lease_generation_{1U};
};

} // namespace omarchy::privilege
