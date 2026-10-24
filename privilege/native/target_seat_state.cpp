#include "target_seat_state.hpp"

#include "broker.hpp"
#include "launcher.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_challenge_verifier.hpp"
#include "seat_observation.hpp"
#include "target_controller.hpp"
#include "types.hpp"

#include <algorithm>
#include <chrono>
#include <expected>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto challenge_matches_job(const SignedChallengeV2 &signed_challenge,
                                         const RouteEnrollment &enrollment, const OwnedJob &job,
                                         const BootIdentity &target_boot) -> bool {
    const ChallengeV2 &challenge = signed_challenge.challenge;
    const auto canonical = encode_challenge_v2(challenge);
    return canonical.has_value() && *canonical == signed_challenge.frame &&
           !signed_challenge.signature.empty() &&
           signed_challenge.signer.pinned_key == enrollment.target_broker.pinned_key &&
           job.scope.state == ScopeState::active && job.state == ExecutionState::not_started &&
           challenge.broker_boot_identity.value == target_boot.value &&
           challenge.request_id.value == job.request_id.value &&
           challenge.request_id.value == job.scope.request_id.value &&
           challenge.route_id.value == job.route_id.value &&
           challenge.route_id.value == job.scope.route_id.value &&
           challenge.route_id.value == enrollment.route.id.value &&
           challenge.policy_generation == enrollment.route.policy_generation &&
           challenge.requester.pinned_key == enrollment.route.requester.pinned_key &&
           challenge.target.pinned_key == enrollment.route.target.pinned_key &&
           challenge.seat.pinned_key == enrollment.route.seat.pinned_key &&
           challenge.approval_deadline > std::chrono::nanoseconds{} &&
           job.scope.deadline > std::chrono::nanoseconds{};
}

[[nodiscard]] auto preflight_deadline(const SignedChallengeV2 &challenge, const OwnedJob &job,
                                      const std::chrono::nanoseconds target_absolute_deadline,
                                      const SeatObservationClock &clock)
    -> Result<std::chrono::nanoseconds> {
    const auto now = clock.now();
    const auto duration = challenge.challenge.approval_deadline;
    if (now < std::chrono::nanoseconds{} || target_absolute_deadline <= now ||
        target_absolute_deadline > job.scope.deadline ||
        target_absolute_deadline - now > duration) {
        return std::unexpected{Error::expired};
    }
    return target_absolute_deadline;
}

} // namespace

auto TargetSeatProofState::create_root_owned(
    const SignedChallengeV2 &challenge, const RootPolicy &policy, TargetController &controller,
    Launcher &launcher, SeatBootProofVerifier &boot_verifier,
    SeatObservationVerifier &observation_verifier, SeatObservationNonceSource &nonces,
    const SeatObservationClock &clock) -> Result<std::unique_ptr<TargetSeatProofState>> {
    if (controller.state() != TargetControllerState::precommit ||
        challenge.challenge.policy_generation != policy.policy_generation()) {
        return std::unexpected{Error::denied};
    }
    const OwnedJob &job = controller.job();
    const auto enrollment =
        std::ranges::find_if(policy.routes(), [&job](const RouteEnrollment &entry) {
            return entry.route.id.value == job.route_id.value;
        });
    if (enrollment == policy.routes().end() ||
        challenge.challenge.policy_generation != enrollment->route.policy_generation) {
        return std::unexpected{Error::denied};
    }
    const auto target_deadline = launcher.target_deadline(job.request_id);
    if (!target_deadline.has_value()) {
        return std::unexpected{target_deadline.error()};
    }
    const auto absolute_deadline =
        std::chrono::duration_cast<std::chrono::nanoseconds>(target_deadline->time_since_epoch());
    const auto verified = verify_target_challenge_record_root_owned(
        enrollment->target_broker, challenge.frame, challenge.signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto claimed = controller.claim_seat_proof_state();
    if (!claimed.has_value()) {
        return std::unexpected{claimed.error()};
    }
    return create_verified(challenge, *enrollment, job, policy.boot_identity(), absolute_deadline,
                           boot_verifier, observation_verifier, nonces, clock);
}

auto TargetSeatProofState::create_for_testing(
    const SignedChallengeV2 &challenge, const RouteEnrollment &enrollment, const OwnedJob &job,
    const BootIdentity &target_boot, const std::chrono::nanoseconds target_absolute_deadline,
    TargetChallengeRecordVerifier &challenge_verifier, SeatBootProofVerifier &boot_verifier,
    SeatObservationVerifier &observation_verifier, SeatObservationNonceSource &nonces,
    const SeatObservationClock &clock) -> Result<std::unique_ptr<TargetSeatProofState>> {
    const auto verified =
        challenge_verifier.verify(enrollment.target_broker, challenge.frame, challenge.signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    return create_verified(challenge, enrollment, job, target_boot, target_absolute_deadline,
                           boot_verifier, observation_verifier, nonces, clock);
}

auto TargetSeatProofState::create_verified(
    const SignedChallengeV2 &challenge, const RouteEnrollment &enrollment, const OwnedJob &job,
    const BootIdentity &target_boot, const std::chrono::nanoseconds target_absolute_deadline,
    SeatBootProofVerifier &boot_verifier, SeatObservationVerifier &observation_verifier,
    SeatObservationNonceSource &nonces, const SeatObservationClock &clock)
    -> Result<std::unique_ptr<TargetSeatProofState>> {
    if (!challenge_matches_job(challenge, enrollment, job, target_boot)) {
        return std::unexpected{Error::denied};
    }
    const auto deadline = preflight_deadline(challenge, job, target_absolute_deadline, clock);
    if (!deadline.has_value()) {
        return std::unexpected{deadline.error()};
    }
    SeatBootProofExpected expected{
        .request_id = challenge.challenge.request_id,
        .route_id = challenge.challenge.route_id,
        .target_preflight_nonce = challenge.challenge.target_nonce,
        .target_broker = enrollment.target_broker,
        .target_route = enrollment.route.target,
        .seat_broker = enrollment.seat_broker,
        .seat_route = enrollment.route.seat,
        .target_boot_identity = target_boot,
    };
    auto preflight = RetainedSeatBootPreflight::create(std::move(expected), *deadline, clock);
    if (!preflight.has_value()) {
        return std::unexpected{preflight.error()};
    }
    auto admission = SeatBootProofAdmission::create(**preflight, boot_verifier);
    if (!admission.has_value()) {
        return std::unexpected{admission.error()};
    }
    auto observations =
        SeatObservationSession::create({.maximum_pending = 1U, .maximum_tracked_requests = 1U},
                                       nonces, observation_verifier, clock);
    if (!observations.has_value()) {
        return std::unexpected{observations.error()};
    }
    return std::make_unique<TargetSeatProofState>(std::move(*preflight), std::move(*admission),
                                                  std::move(*observations), job.request_id,
                                                  *deadline, clock, ConstructionToken{});
}

auto TargetSeatProofState::expired() const noexcept -> bool { return clock_.now() >= deadline_; }

auto TargetSeatProofState::accept_boot_proof(const SignedSeatBootProof &submission)
    -> Result<SeatFreshnessChallenge> {
    const std::scoped_lock lock{mutex_};
    if (retired_ || begun_ || expired()) {
        return std::unexpected{Error::denied};
    }
    const auto context = admission_->accept(submission);
    if (!context.has_value()) {
        return std::unexpected{context.error()};
    }
    const auto first = observations_->begin(*context);
    if (!first.has_value()) {
        preflight_->revoke();
        retired_ = true;
        return std::unexpected{first.error()};
    }
    begun_ = true;
    return expired() ? Result<SeatFreshnessChallenge>{std::unexpected{Error::expired}}
                     : Result<SeatFreshnessChallenge>{*first};
}

auto TargetSeatProofState::accept_observation(const SignedSeatObservation &submission)
    -> Result<void> {
    const std::scoped_lock lock{mutex_};
    if (retired_ || !begun_ || expired() ||
        submission.observation.context.request_id.value != request_id_.value) {
        return std::unexpected{Error::denied};
    }
    const auto accepted = observations_->accept(submission);
    return accepted.has_value() && expired() ? Result<void>{std::unexpected{Error::expired}}
                                             : accepted;
}

auto TargetSeatProofState::issue_next() -> Result<SeatFreshnessChallenge> {
    const std::scoped_lock lock{mutex_};
    if (retired_ || !begun_) {
        return std::unexpected{Error::denied};
    }
    if (expired()) {
        return std::unexpected{Error::expired};
    }
    const auto next = observations_->issue_next(request_id_);
    return next.has_value() && expired()
               ? Result<SeatFreshnessChallenge>{std::unexpected{Error::expired}}
               : next;
}

auto TargetSeatProofState::is_fresh(const RequestId &request_id) const -> Result<void> {
    const std::scoped_lock lock{mutex_};
    if (retired_ || !begun_ || request_id.value != request_id_.value) {
        return std::unexpected{Error::denied};
    }
    if (expired()) {
        return std::unexpected{Error::expired};
    }
    const auto fresh = observations_->is_fresh(request_id);
    return fresh.has_value() && expired() ? Result<void>{std::unexpected{Error::expired}} : fresh;
}

auto TargetSeatProofState::retire() -> Result<void> {
    const std::scoped_lock lock{mutex_};
    if (retired_) {
        return std::unexpected{Error::denied};
    }
    preflight_->revoke();
    retired_ = true;
    return begun_ ? observations_->retire(request_id_) : Result<void>{};
}

} // namespace omarchy::privilege
