#pragma once

#include "broker.hpp"
#include "launcher.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "target_controller.hpp"
#include "types.hpp"

#include <chrono>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {

// One held target job owns one boot-proof nonce and one observation session. The root broker
// supplies its retained signed challenge, enrolled route, held job, and current target boot;
// none of these values come from the seat proof or a requester frame.
class TargetSeatProofState final : public TargetControllerSeatFreshness {
  private:
    class ConstructionToken final {
      private:
        friend class TargetSeatProofState;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto create_root_owned(
        const SignedChallengeV2 &challenge, const RootPolicy &policy, TargetController &controller,
        Launcher &launcher, SeatBootProofVerifier &boot_verifier,
        SeatObservationVerifier &observation_verifier, SeatObservationNonceSource &nonces,
        const SeatObservationClock &clock) -> Result<std::unique_ptr<TargetSeatProofState>>;
    [[nodiscard]] static auto create_for_testing(
        const SignedChallengeV2 &challenge, const RouteEnrollment &enrollment, const OwnedJob &job,
        const BootIdentity &target_boot, std::chrono::nanoseconds target_absolute_deadline,
        TargetChallengeRecordVerifier &challenge_verifier, SeatBootProofVerifier &boot_verifier,
        SeatObservationVerifier &observation_verifier, SeatObservationNonceSource &nonces,
        const SeatObservationClock &clock) -> Result<std::unique_ptr<TargetSeatProofState>>;

    TargetSeatProofState(const TargetSeatProofState &) = delete;
    auto operator=(const TargetSeatProofState &) -> TargetSeatProofState & = delete;
    TargetSeatProofState(TargetSeatProofState &&) = delete;
    auto operator=(TargetSeatProofState &&) -> TargetSeatProofState & = delete;
    ~TargetSeatProofState() override = default;

    TargetSeatProofState(std::unique_ptr<RetainedSeatBootPreflight> preflight,
                         std::unique_ptr<SeatBootProofAdmission> admission,
                         std::unique_ptr<SeatObservationSession> observations, RequestId request_id,
                         std::chrono::nanoseconds deadline, const SeatObservationClock &clock,
                         ConstructionToken) noexcept
        : preflight_{std::move(preflight)}, admission_{std::move(admission)},
          observations_{std::move(observations)}, request_id_{request_id}, deadline_{deadline},
          clock_{clock} {}

    [[nodiscard]] auto accept_boot_proof(const SignedSeatBootProof &submission)
        -> Result<SeatFreshnessChallenge>;
    [[nodiscard]] auto accept_observation(const SignedSeatObservation &submission) -> Result<void>;
    [[nodiscard]] auto issue_next() -> Result<SeatFreshnessChallenge>;
    [[nodiscard]] auto is_fresh(const RequestId &request_id) const -> Result<void> override;
    [[nodiscard]] auto retire() -> Result<void>;

  private:
    [[nodiscard]] static auto create_verified(
        const SignedChallengeV2 &challenge, const RouteEnrollment &enrollment, const OwnedJob &job,
        const BootIdentity &target_boot, std::chrono::nanoseconds target_absolute_deadline,
        SeatBootProofVerifier &boot_verifier, SeatObservationVerifier &observation_verifier,
        SeatObservationNonceSource &nonces, const SeatObservationClock &clock)
        -> Result<std::unique_ptr<TargetSeatProofState>>;

    [[nodiscard]] auto expired() const noexcept -> bool;

    std::unique_ptr<RetainedSeatBootPreflight> preflight_;
    std::unique_ptr<SeatBootProofAdmission> admission_;
    std::unique_ptr<SeatObservationSession> observations_;
    RequestId request_id_;
    std::chrono::nanoseconds deadline_;
    const SeatObservationClock &clock_;
    mutable std::mutex mutex_;
    bool begun_{};
    bool retired_{};
};

} // namespace omarchy::privilege
