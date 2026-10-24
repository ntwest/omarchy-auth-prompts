#pragma once

#include "broker.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>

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

struct OriginPreflightPolicy final {
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
    std::chrono::nanoseconds lifetime{};
    std::size_t maximum_pending{};
};

// This record is issued before an OwnedJob or RequestOwner exists. It binds the target nonce to
// the exact current peer and cgroup, rather than to an untrusted relay identity.
struct OriginPreflight final {
    RequestId request_id;
    RouteId route_id;
    Nonce target_nonce;
    ProcessIdentity relay_peer;
    CgroupIdentity relay_cgroup{};
    ChallengeDigest invocation_digest;
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
};

struct VerifiedOriginPreflight final {
    OriginPreflight preflight;
    ProcessIdentity original_caller;
    MachineIdentity requester_broker;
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
    [[nodiscard]] static auto create(OriginPreflightPolicy policy,
                                     const OriginPreflightClock &clock,
                                     const OriginAttestationVerifier &verifier)
        -> Result<std::unique_ptr<OriginPreflightState>>;

    // Public only for std::make_unique; ConstructionToken confines construction to create().
    OriginPreflightState(OriginPreflightPolicy policy, const OriginPreflightClock &clock,
                         const OriginAttestationVerifier &verifier, ConstructionToken) noexcept;

    OriginPreflightState(const OriginPreflightState &) = delete;
    auto operator=(const OriginPreflightState &) -> OriginPreflightState & = delete;
    OriginPreflightState(OriginPreflightState &&) = delete;
    auto operator=(OriginPreflightState &&) -> OriginPreflightState & = delete;
    ~OriginPreflightState() = default;

    [[nodiscard]] auto issue(const KernelPeer &peer, const RootPolicy &policy,
                             const RequestId &request_id, const RouteId &route_id,
                             const ChallengeDigest &invocation_digest) -> Result<OriginPreflight>;

    // Verify against the current root policy, then atomically remove the matching preflight. A
    // failed proof leaves it usable until its deadline, route closure, or a successful claim.
    [[nodiscard]] auto claim(const KernelPeer &peer, const RootPolicy &policy,
                             const OriginAttestation &attestation)
        -> Result<VerifiedOriginPreflight>;

    // A route close is terminal for every issued nonce on that route.
    auto close_route(const RouteId &route_id) -> void;

  private:
    struct Pending final {
        OriginPreflight preflight;
        std::chrono::steady_clock::time_point expires_at;
        MachineIdentity requester_broker;
    };

    auto prune_expired(std::chrono::steady_clock::time_point now) -> void;

    OriginPreflightPolicy policy_;
    const OriginPreflightClock &clock_;
    const OriginAttestationVerifier &verifier_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, Pending> pending_;
};

} // namespace omarchy::privilege
