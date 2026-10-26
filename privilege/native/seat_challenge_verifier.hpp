#pragma once

#include "seat_boot_proof.hpp"
#include "seat_observation_signer.hpp"
#include "types.hpp"

#include <memory>
#include <utility>

namespace omarchy::privilege {

// Root policy supplies every identity in this configuration. Relay input cannot select either
// signing key, route labels, route, target boot, or the seat boot that the target issued its
// observation challenge for.
struct SeatChallengeVerifierConfiguration final {
    MachineIdentity target_broker;
    BootIdentity target_boot_identity;
    MachineIdentity seat_broker;
    MachineIdentity route_target;
    MachineIdentity route_seat;
    RouteId route_id;
    BootIdentity seat_boot_identity;
};

// This narrow boundary accepts the complete target signature tuple only. The production
// implementation runs the fixed root-owned offline verifier under its challenge-v2 broker role.
class TargetChallengeRecordVerifier {
  public:
    virtual ~TargetChallengeRecordVerifier() = default;
    [[nodiscard]] virtual auto verify(const MachineIdentity &target_broker, ByteView record,
                                      ByteView signature) const -> Result<void> = 0;
};

// The fixed root-owned verifier checks the exact signed challenge-v2 record against the
// enrolled target broker. It refuses non-root callers or an insecure verifier installation.
[[nodiscard]] auto verify_target_challenge_record_root_owned(const MachineIdentity &target_broker,
                                                             ByteView record, ByteView signature)
    -> Result<void>;

// A seat verifies the target's canonical challenge before it will sign a freshness observation.
// The target's SeatObservationSession owns the freshness nonce and sequence; they do not appear
// in ChallengeV2. This adapter validates their structure and binds the signed context around them.
class RootSeatObservationChallengeVerifier final : public SeatObservationChallengeVerifier {
  public:
    [[nodiscard]] static auto create_root_owned(SeatChallengeVerifierConfiguration configuration)
        -> Result<std::unique_ptr<RootSeatObservationChallengeVerifier>>;
    [[nodiscard]] static auto
    create_for_testing(SeatChallengeVerifierConfiguration configuration,
                       std::unique_ptr<TargetChallengeRecordVerifier> record_verifier)
        -> Result<std::unique_ptr<RootSeatObservationChallengeVerifier>>;

    RootSeatObservationChallengeVerifier(const RootSeatObservationChallengeVerifier &) = delete;
    auto operator=(const RootSeatObservationChallengeVerifier &)
        -> RootSeatObservationChallengeVerifier & = delete;
    RootSeatObservationChallengeVerifier(RootSeatObservationChallengeVerifier &&) = delete;
    auto operator=(RootSeatObservationChallengeVerifier &&)
        -> RootSeatObservationChallengeVerifier & = delete;
    ~RootSeatObservationChallengeVerifier() override = default;

    RootSeatObservationChallengeVerifier(
        SeatChallengeVerifierConfiguration configuration,
        std::unique_ptr<TargetChallengeRecordVerifier> record_verifier) noexcept
        : configuration_{std::move(configuration)}, record_verifier_{std::move(record_verifier)} {}

    [[nodiscard]] auto verify(const SeatObservationSigningRequest &request)
        -> Result<VerifiedSeatObservationChallenge> override;

    // Derives the target's retained boot-proof bindings only after checking its exact signed
    // ChallengeV2 against root-owned route enrollment. No seat boot is accepted from transport.
    [[nodiscard]] auto verify_boot_proof_challenge(ByteView target_challenge_record,
                                                   ByteView target_challenge_signature) const
        -> Result<SeatBootProofExpected>;

  private:
    SeatChallengeVerifierConfiguration configuration_;
    std::unique_ptr<TargetChallengeRecordVerifier> record_verifier_;
};

#if defined(OMARCHY_PRIVILEGE_SEAT_CHALLENGE_VERIFIER_TEST_ACCESS)
// This test-only seam proves a normal helper reservation does not make the launcher multithreaded.
[[nodiscard]] auto seat_challenge_reaper_reservation_is_threadless_for_test() -> bool;
[[nodiscard]] auto seat_challenge_reaper_adoption_starts_worker_for_test(int child) -> bool;
[[nodiscard]] auto seat_challenge_reaper_worker_start_failure_retains_child_for_test(int child)
    -> bool;
#endif

} // namespace omarchy::privilege
