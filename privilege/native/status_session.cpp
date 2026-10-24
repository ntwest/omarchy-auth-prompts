#include "status_session.hpp"

#include "scope.hpp"
#include "status_protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <memory>
#include <mutex>
#include <utility>

namespace omarchy::privilege {
namespace {

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_policy(const StatusSessionPolicy &policy) -> bool {
    return policy.target_boot_identity.value.size() == 32U && policy.policy_generation != 0U &&
           !policy.target_broker.pinned_key.empty() &&
           policy.proof_lifetime > std::chrono::nanoseconds{0} &&
           policy.proof_lifetime <= Limits::maximum_approval_duration &&
           policy.maximum_pending > 0U &&
           policy.maximum_pending <= Limits::maximum_pending_jobs_per_uid;
}

template <typename PendingMap>
auto prune_expired(PendingMap &pending, const std::chrono::nanoseconds now) -> void {
    std::erase_if(pending, [now](const auto &entry) { return now >= entry.second.expires_at; });
}

[[nodiscard]] auto peer_matches_owner(const KernelPeer &peer, const RequestOwner &owner) -> bool {
    return owner.caller_uid != 0U && owner.caller_uid == peer.process().uid &&
           owner.original_caller.uid == owner.caller_uid && owner.scope_cgroup != 0U &&
           nonzero(owner.route_id.value) && nonzero(owner.scope_id.value) &&
           !owner.requester_broker.pinned_key.empty();
}

[[nodiscard]] auto same_owner(const RequestOwner &left, const RequestOwner &right) -> bool {
    return left.route_id.value == right.route_id.value &&
           left.scope_id.value == right.scope_id.value && left.scope_cgroup == right.scope_cgroup &&
           left.requester_broker.pinned_key == right.requester_broker.pinned_key &&
           left.caller_uid == right.caller_uid &&
           left.original_caller.uid == right.original_caller.uid &&
           left.original_caller.pid == right.original_caller.pid &&
           left.original_caller.start_identity == right.original_caller.start_identity;
}

[[nodiscard]] auto proof_matches(const StatusProof &proof, const StatusChallenge &challenge,
                                 const RequestOwner &owner) -> Result<void> {
    const auto digest = status_challenge_digest(challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    return proof.request_id.value == challenge.request_id.value &&
                   proof.route_id.value == challenge.route_id.value &&
                   proof.target_nonce.value == challenge.target_nonce.value &&
                   proof.challenge_digest.value == digest->value &&
                   proof.requester_broker.pinned_key == owner.requester_broker.pinned_key &&
                   proof.requester_uid == owner.caller_uid
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

} // namespace

StatusSession::StatusSession(StatusSessionPolicy policy, StatusOwnerAuthority &authority,
                             StatusNonceSource &nonces, StatusRecordSigner &signer,
                             StatusRecordVerifier &verifier, const StatusClock &clock,
                             ConstructionToken)
    : policy_{std::move(policy)}, authority_{authority}, nonces_{nonces}, signer_{signer},
      verifier_{verifier}, clock_{clock} {}

auto StatusSession::create(StatusSessionPolicy policy, StatusOwnerAuthority &authority,
                           StatusNonceSource &nonces, StatusRecordSigner &signer,
                           StatusRecordVerifier &verifier, const StatusClock &clock)
    -> Result<std::unique_ptr<StatusSession>> {
    if (!valid_policy(policy)) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<StatusSession>(std::move(policy), authority, nonces, signer, verifier,
                                           clock, ConstructionToken{});
}

auto StatusSession::issue(const KernelPeer &peer, const RequestId &request_id)
    -> Result<SignedStatusChallenge> {
    if (!nonzero(request_id.value)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto owner = authority_.verify_owner(peer, request_id);
    if (!owner.has_value()) {
        return std::unexpected{owner.error()};
    }
    if (!peer_matches_owner(peer, *owner)) {
        return std::unexpected{Error::denied};
    }
    const auto nonce = nonces_.next();
    if (!nonce.has_value()) {
        return std::unexpected{nonce.error()};
    }
    if (!nonzero(nonce->value)) {
        return std::unexpected{Error::unavailable};
    }
    const StatusChallenge challenge{
        .request_id = request_id,
        .route_id = owner->route_id,
        .target_nonce = *nonce,
        .target_boot_identity = policy_.target_boot_identity,
        .policy_generation = policy_.policy_generation,
        .target_broker = policy_.target_broker,
        .requester_broker = owner->requester_broker,
        .requester_uid = owner->caller_uid,
        .response_deadline = policy_.proof_lifetime,
    };
    const auto record = encode_status_challenge(challenge);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature = signer_.sign_status(StatusSignaturePurpose::recovery_status_v1, *record);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    const auto verified = verifier_.verify_status(StatusSignaturePurpose::recovery_status_v1,
                                                  policy_.target_broker, *record, *signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto now = clock_.now();
    const auto expiry = now + policy_.proof_lifetime;
    const std::scoped_lock lock{mutex_};
    prune_expired(pending_, now);
    if (pending_.size() >= policy_.maximum_pending || pending_.contains(nonce->value)) {
        return std::unexpected{Error::denied};
    }
    pending_.emplace(nonce->value, Pending{
                                       .challenge = challenge,
                                       .owner = *owner,
                                       .expires_at = expiry,
                                   });
    return SignedStatusChallenge{
        .challenge = challenge,
        .record = *record,
        .signature = *signature,
    };
}

auto StatusSession::pending_for_proof(const Nonce &nonce) -> Result<Pending> {
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(nonce.value);
    if (found == pending_.end()) {
        return std::unexpected{Error::denied};
    }
    if (clock_.now() >= found->second.expires_at) {
        pending_.erase(found);
        return std::unexpected{Error::expired};
    }
    return found->second;
}

auto StatusSession::claim_pending_proof(const Nonce &nonce) -> Result<void> {
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(nonce.value);
    if (found == pending_.end() || found->second.proof_claimed) {
        return std::unexpected{Error::denied};
    }
    if (clock_.now() >= found->second.expires_at) {
        pending_.erase(found);
        return std::unexpected{Error::expired};
    }
    found->second.proof_claimed = true;
    return {};
}

auto StatusSession::finalize_pending_proof(const Nonce &nonce) -> Result<void> {
    const std::scoped_lock lock{mutex_};
    const auto found = pending_.find(nonce.value);
    if (found == pending_.end() || !found->second.proof_claimed) {
        return std::unexpected{Error::denied};
    }
    if (clock_.now() >= found->second.expires_at) {
        pending_.erase(found);
        return std::unexpected{Error::expired};
    }
    pending_.erase(found);
    return {};
}

auto StatusSession::answer(const KernelPeer &peer, const StatusProofSubmission &submission)
    -> Result<SignedStatusOutcome> {
    if (submission.record.empty() || submission.signature.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto proof = decode_status_proof(submission.record);
    if (!proof.has_value()) {
        return std::unexpected{proof.error()};
    }
    const auto canonical = encode_status_proof(*proof);
    if (!canonical.has_value() || *canonical != submission.record) {
        return std::unexpected{Error::invalid_input};
    }
    const auto pending = pending_for_proof(proof->target_nonce);
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    if (!peer_matches_owner(peer, pending->owner)) {
        return std::unexpected{Error::denied};
    }
    const auto matches = proof_matches(*proof, pending->challenge, pending->owner);
    if (!matches.has_value()) {
        return std::unexpected{matches.error()};
    }
    const auto verified = verifier_.verify_status(StatusSignaturePurpose::recovery_status_v1,
                                                  pending->owner.requester_broker,
                                                  submission.record, submission.signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto claimed = claim_pending_proof(proof->target_nonce);
    if (!claimed.has_value()) {
        return std::unexpected{claimed.error()};
    }
    const auto verified_outcome = authority_.verify_owner_and_read_outcome(peer, proof->request_id);
    const auto finalized = finalize_pending_proof(proof->target_nonce);
    if (!finalized.has_value()) {
        return std::unexpected{finalized.error()};
    }
    if (!verified_outcome.has_value()) {
        return std::unexpected{verified_outcome.error()};
    }
    if (!peer_matches_owner(peer, verified_outcome->owner) ||
        !same_owner(verified_outcome->owner, pending->owner) ||
        verified_outcome->execution.request_id.value != proof->request_id.value) {
        return std::unexpected{Error::denied};
    }
    const auto digest = status_challenge_digest(pending->challenge);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const StatusOutcome outcome{
        .request_id = proof->request_id,
        .route_id = proof->route_id,
        .target_nonce = proof->target_nonce,
        .challenge_digest = *digest,
        .outcome = verified_outcome->execution.outcome,
    };
    const auto record = encode_status_outcome(outcome);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature = signer_.sign_status(StatusSignaturePurpose::recovery_status_v1, *record);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    const auto target_verified = verifier_.verify_status(
        StatusSignaturePurpose::recovery_status_v1, policy_.target_broker, *record, *signature);
    if (!target_verified.has_value()) {
        return std::unexpected{target_verified.error()};
    }
    return SignedStatusOutcome{
        .outcome = outcome,
        .record = *record,
        .signature = *signature,
    };
}

} // namespace omarchy::privilege
