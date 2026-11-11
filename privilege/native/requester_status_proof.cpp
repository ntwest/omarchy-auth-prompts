#include "requester_status_proof.hpp"

#include "broker.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <unistd.h>

namespace omarchy::privilege {
namespace {

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto peer_is_current_local_requester(const KernelPeer &peer,
                                                   const RequesterSubmission &submission)
    -> Result<void> {
    if (peer.pidfd() < 0 || peer.transferred_descriptor_count() != 0U || peer.process().uid == 0U ||
        peer.process().uid != submission.requester_uid || peer.process().pid <= 0 ||
        peer.process().start_identity == 0U) {
        return std::unexpected{Error::denied};
    }
    const auto classification = classify_caller(peer);
    if (!classification.has_value()) {
        return std::unexpected{classification.error()};
    }
    return classification->disposition == ScopeDisposition::local &&
                   !classification->route_id.has_value()
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto canonical_challenge(const SignedTargetStatusChallenge &signed_challenge)
    -> Result<StatusChallenge> {
    if (signed_challenge.record.empty() || signed_challenge.signature.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto decoded = decode_status_challenge(signed_challenge.record);
    if (!decoded.has_value()) {
        return std::unexpected{decoded.error()};
    }
    const auto canonical = encode_status_challenge(*decoded);
    if (!canonical.has_value() || *canonical != signed_challenge.record) {
        return std::unexpected{Error::invalid_input};
    }
    return *decoded;
}

[[nodiscard]] auto challenge_matches_submission(const StatusChallenge &challenge,
                                                const RequesterSubmission &submission,
                                                const RootPolicy &policy,
                                                const RouteEnrollment &enrollment) -> bool {
    return nonzero(challenge.request_id.value) && nonzero(challenge.route_id.value) &&
           nonzero(challenge.target_nonce.value) &&
           challenge.target_boot_identity.value.size() == 32U &&
           challenge.response_deadline > std::chrono::nanoseconds{0} &&
           challenge.response_deadline <= Limits::maximum_approval_duration &&
           challenge.request_id.value == submission.request_id.value &&
           challenge.route_id.value == submission.route_id.value &&
           challenge.policy_generation == policy.policy_generation() &&
           submission.policy_generation == policy.policy_generation() &&
           challenge.target_broker.pinned_key == enrollment.target_broker.pinned_key &&
           challenge.target_broker.pinned_key == submission.target_broker.pinned_key &&
           challenge.requester_broker.pinned_key == enrollment.requester_broker.pinned_key &&
           challenge.requester_uid == submission.requester_uid &&
           std::ranges::find(enrollment.caller_uids, submission.requester_uid) !=
               enrollment.caller_uids.end();
}

} // namespace

auto RequesterStatusProofService::is_available_to_current_process() noexcept -> bool {
    return ::geteuid() == 0;
}

auto RequesterStatusProofService::create(RequesterSubmissionStore &submissions,
                                         const RootPolicy &policy, StatusRecordSigner &signer,
                                         StatusRecordVerifier &verifier)
    -> Result<std::unique_ptr<RequesterStatusProofService>> {
    if (!is_available_to_current_process()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RequesterStatusProofService>(submissions, policy, signer, verifier,
                                                         ConstructionToken{});
}

auto RequesterStatusProofService::sign_proof(const KernelPeer &peer,
                                             const SignedTargetStatusChallenge &signed_challenge)
    -> Result<SignedRequesterStatusProof> {
    if (!is_available_to_current_process()) {
        return std::unexpected{Error::denied};
    }
    const auto challenge = canonical_challenge(signed_challenge);
    if (!challenge.has_value()) {
        return std::unexpected{challenge.error()};
    }
    const auto submission = submissions_.lookup(challenge->request_id);
    if (!submission.has_value()) {
        return std::unexpected{submission.error()};
    }
    if (!submission->has_value()) {
        return std::unexpected{Error::denied};
    }
    const RequesterSubmission &admission = **submission;
    const auto peer_valid = peer_is_current_local_requester(peer, admission);
    if (!peer_valid.has_value()) {
        return std::unexpected{peer_valid.error()};
    }
    const RouteEnrollment *const enrollment = policy_.find_route(admission.route_id);
    if (enrollment == nullptr ||
        !challenge_matches_submission(*challenge, admission, policy_, *enrollment)) {
        return std::unexpected{Error::denied};
    }
    const auto target_verified = verifier_.verify_status(
        StatusSignaturePurpose::recovery_status_v1, enrollment->target_broker,
        signed_challenge.record, signed_challenge.signature);
    if (!target_verified.has_value()) {
        return std::unexpected{target_verified.error()};
    }
    const auto digest = status_challenge_digest(*challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const StatusProof proof{
        .request_id = challenge->request_id,
        .route_id = challenge->route_id,
        .target_nonce = challenge->target_nonce,
        .challenge_digest = *digest,
        .requester_broker = enrollment->requester_broker,
        .requester_uid = admission.requester_uid,
    };
    const auto record = encode_status_proof(proof);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    if (!peer_is_current_local_requester(peer, admission).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto signature = signer_.sign_status(StatusSignaturePurpose::recovery_status_v1, *record);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    if (!peer_is_current_local_requester(peer, admission).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto requester_verified =
        verifier_.verify_status(StatusSignaturePurpose::recovery_status_v1,
                                enrollment->requester_broker, *record, *signature);
    if (!requester_verified.has_value()) {
        return std::unexpected{requester_verified.error()};
    }
    if (!peer_is_current_local_requester(peer, admission).has_value()) {
        return std::unexpected{Error::denied};
    }
    return SignedRequesterStatusProof{.record = *record, .signature = *signature};
}

} // namespace omarchy::privilege
