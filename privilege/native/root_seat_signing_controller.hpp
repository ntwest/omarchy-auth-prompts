#pragma once

#include "broker.hpp"
#include "seat_lock_source.hpp"
#include "seat_observation_issuer.hpp"
#include "seat_signing_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

namespace omarchy::privilege {

class SeatSigningClock {
  public:
    virtual ~SeatSigningClock() = default;
    [[nodiscard]] virtual auto now() const noexcept -> std::chrono::nanoseconds = 0;
};

// A retained exchange fixes the signed target challenge, enrolled route, local boot identity,
// signing key, and lock source before it accepts any freshness observation.
class SeatSigningExchange {
  public:
    virtual ~SeatSigningExchange() = default;
    [[nodiscard]] virtual auto issue_boot_proof() -> Result<SignedSeatBootProof> = 0;
    [[nodiscard]] virtual auto observe(const SeatFreshnessChallenge &challenge)
        -> Result<SignedSeatObservation> = 0;
};

// The factory is root-owned. request_id() structurally derives the target request ID before any
// signing, allowing the controller to reject replay and capacity requests without opening a key.
class SeatSigningExchangeFactory {
  public:
    virtual ~SeatSigningExchangeFactory() = default;
    [[nodiscard]] virtual auto request_id(const SeatSigningBootProofWireRequest &request) const
        -> Result<RequestId> = 0;
    [[nodiscard]] virtual auto open(const SeatSigningBootProofWireRequest &request)
        -> Result<std::unique_ptr<SeatSigningExchange>> = 0;
};

struct SeatSigningControllerPolicy final {
    std::size_t maximum_active{};
    // A retained exchange expires within the target's root-policy approval cap. The target
    // preflight is one-use, so expiry never permits another proof for a live request.
    std::chrono::nanoseconds retention_lifetime{};
};

struct SeatSigningControllerDependencies final {
    std::unique_ptr<SeatSigningClock> clock;
    std::unique_ptr<SeatSigningExchangeFactory> factory;
};

// All production fields below come from root-owned seat startup state. The root factory captures
// the current boot identity once; each subordinate issuer checks that identity again before use.
struct RootSeatSigningControllerConfiguration final {
    std::vector<RouteEnrollment> routes;
    SeatLockSourceConfiguration lock_source;
    SeatObservationIssuerConfiguration issuer;
    SeatSigningControllerPolicy policy;
};

class RootSeatSigningController final {
  public:
    RootSeatSigningController(const RootSeatSigningController &) = delete;
    auto operator=(const RootSeatSigningController &) -> RootSeatSigningController & = delete;
    RootSeatSigningController(RootSeatSigningController &&) = delete;
    auto operator=(RootSeatSigningController &&) -> RootSeatSigningController & = delete;
    ~RootSeatSigningController();

    [[nodiscard]] static auto create_for_testing(SeatSigningControllerPolicy policy,
                                                 SeatSigningControllerDependencies dependencies)
        -> Result<std::unique_ptr<RootSeatSigningController>>;
    [[nodiscard]] static auto
    create_root_owned(RootSeatSigningControllerConfiguration configuration)
        -> Result<std::unique_ptr<RootSeatSigningController>>;

    // A well-formed wire request always receives an operation-bound success or refusal. This
    // controller does not accept a key, route, caller identity, PIN, or helper selector.
    [[nodiscard]] auto handle(const SeatSigningWireRequest &request) -> SeatSigningWireResponse;
    auto tick() -> void;

  private:
    struct Entry;
    class ConstructionToken final {
      private:
        friend class RootSeatSigningController;
        ConstructionToken() = default;
    };

  public:
    RootSeatSigningController(SeatSigningControllerPolicy policy,
                              SeatSigningControllerDependencies dependencies,
                              ConstructionToken) noexcept;

  private:
    [[nodiscard]] static auto create(SeatSigningControllerPolicy policy,
                                     SeatSigningControllerDependencies dependencies)
        -> Result<std::unique_ptr<RootSeatSigningController>>;
    [[nodiscard]] auto boot(const SeatSigningBootProofWireRequest &request)
        -> Result<SeatSigningBootProofWireSuccess>;
    [[nodiscard]] auto observation(const SeatSigningObservationWireRequest &request)
        -> Result<SeatSigningObservationWireSuccess>;
    auto prune_locked(std::chrono::nanoseconds now) -> void;

    SeatSigningControllerPolicy policy_;
    SeatSigningControllerDependencies dependencies_;
    std::mutex mutex_;
    std::map<std::array<std::byte, 16>, Entry> entries_;
};

} // namespace omarchy::privilege
