#pragma once

#include "seat_observation.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>

namespace omarchy::privilege {

// The caller may carry this value over a user-controlled relay. The verifier below must derive
// every trusted field from a target-signed challenge and root-owned enrollment before returning.
struct SeatObservationSigningRequest final {
    SeatFreshnessChallenge challenge;
    MachineIdentity target_broker;
    Bytes target_challenge_record;
    Bytes target_challenge_signature;
};

// A production verifier validates the exact target signature and route attestation. It returns
// only the canonical challenge and target identity that it independently verified.
struct VerifiedSeatObservationChallenge final {
    SeatFreshnessChallenge challenge;
    MachineIdentity target_broker;
};

class SeatObservationChallengeVerifier {
  public:
    virtual ~SeatObservationChallengeVerifier() = default;
    [[nodiscard]] virtual auto verify(const SeatObservationSigningRequest &request)
        -> Result<VerifiedSeatObservationChallenge> = 0;
};

enum class SeatObservationSeatLockState : std::uint8_t {
    unlocked,
    locked,
    uncertain,
};

class SeatObservationSeatLockSource {
  public:
    virtual ~SeatObservationSeatLockSource() = default;
    [[nodiscard]] virtual auto state() const -> Result<SeatObservationSeatLockState> = 0;
};

// This root-owned boundary selects its dedicated signing key. It receives only canonical SOB v1
// bytes and never takes a key selector, route, state, PIN, or hardware handle from the caller.
class SeatObservationIssuer {
  public:
    virtual ~SeatObservationIssuer() = default;
    [[nodiscard]] virtual auto sign(SeatObservationSignaturePurpose purpose,
                                    const MachineIdentity &issuer, ByteView record)
        -> Result<Bytes> = 0;
};

// One root service instance signs observations for exactly one enrolled target/seat route.
// `maximum_tracked_challenges` bounds immutable one-use nonce tombstones for its lifetime and
// may not exceed the service's fixed implementation maximum.
struct SeatObservationSigningPolicy final {
    RouteId route_id;
    MachineIdentity target_broker;
    MachineIdentity seat_broker;
    BootIdentity seat_boot_identity;
    std::size_t maximum_tracked_challenges{};
};

// The signer observes the root-maintained lock state before and after signing. It never compares
// seat and target clocks; the target Session supplies and enforces its own two-second freshness.
class SeatObservationSigningService final {
  private:
    class ConstructionToken final {
      private:
        friend class SeatObservationSigningService;
        ConstructionToken() = default;
    };

  public:
    SeatObservationSigningService(const SeatObservationSigningService &) = delete;
    auto operator=(const SeatObservationSigningService &)
        -> SeatObservationSigningService & = delete;
    SeatObservationSigningService(SeatObservationSigningService &&) = delete;
    auto operator=(SeatObservationSigningService &&) -> SeatObservationSigningService & = delete;
    ~SeatObservationSigningService() = default;

    [[nodiscard]] static auto
    create(SeatObservationSigningPolicy policy,
           std::unique_ptr<SeatObservationChallengeVerifier> challenge_verifier,
           std::unique_ptr<SeatObservationSeatLockSource> lock_source,
           std::unique_ptr<SeatObservationIssuer> issuer)
        -> Result<std::unique_ptr<SeatObservationSigningService>>;

    SeatObservationSigningService(
        SeatObservationSigningPolicy policy,
        std::unique_ptr<SeatObservationChallengeVerifier> challenge_verifier,
        std::unique_ptr<SeatObservationSeatLockSource> lock_source,
        std::unique_ptr<SeatObservationIssuer> issuer, ConstructionToken) noexcept
        : policy_{std::move(policy)}, challenge_verifier_{std::move(challenge_verifier)},
          lock_source_{std::move(lock_source)}, issuer_{std::move(issuer)} {}

    // A locked, uncertain, missing, malformed, mismatched, or reused challenge is refused.
    // A transition away from unlocked after signing consumes the challenge but returns no
    // signature.
    [[nodiscard]] auto sign(const SeatObservationSigningRequest &request)
        -> Result<SignedSeatObservation>;

  private:
    [[nodiscard]] auto lock_is_unlocked() const -> Result<void>;
    [[nodiscard]] auto
    valid_verified_challenge(const SeatObservationSigningRequest &request,
                             const VerifiedSeatObservationChallenge &verified) const
        -> Result<void>;
    [[nodiscard]] static auto nonce_key(const SeatFreshnessChallenge &challenge) noexcept
        -> std::array<std::byte, 56>;

    SeatObservationSigningPolicy policy_;
    std::unique_ptr<SeatObservationChallengeVerifier> challenge_verifier_;
    std::unique_ptr<SeatObservationSeatLockSource> lock_source_;
    std::unique_ptr<SeatObservationIssuer> issuer_;
    std::mutex mutex_;
    std::set<std::array<std::byte, 56>> consumed_challenges_;
};

} // namespace omarchy::privilege
