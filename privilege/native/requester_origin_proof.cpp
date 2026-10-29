#include "requester_origin_proof.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <iostream>
#include <memory>
#include <optional>
#include <string_view>
#include <unistd.h>

namespace omarchy::privilege {
namespace {

template <std::size_t Size>
[[nodiscard]] auto nonzero(const std::array<std::byte, Size> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_notice(const OriginPreflightNotice &notice) noexcept -> bool {
    return nonzero(notice.request_id.value) && nonzero(notice.route_id.value) &&
           nonzero(notice.target_nonce.value) && notice.target_boot_identity.value.size() == 32U &&
           notice.target_policy_generation != 0U && notice.invocation_digest.value.size() == 32U &&
           std::ranges::any_of(notice.invocation_digest.value,
                               [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto peer_is_admitted_caller(const KernelPeer &peer, const RouteId &route_id)
    -> bool {
    const auto classification = classify_caller(peer);
    return classification.has_value() && classification->disposition == ScopeDisposition::remote &&
           classification->route_id.has_value() &&
           classification->route_id->value == route_id.value && peer.pidfd() >= 0 &&
           peer.transferred_descriptor_count() == 0U && peer.cgroup_identity() != 0U &&
           peer.process().uid != 0U && peer.process().pid > 0 &&
           peer.process().start_identity != 0U;
}

[[nodiscard]] auto origin_proof_failure(const std::string_view stage, const Error error)
    -> Result<OriginAttestation> {
    std::cerr << "broker requester-origin-proof stage=" << stage
              << " error=" << static_cast<int>(error) << '\n';
    return std::unexpected{error};
}

} // namespace

auto RequesterOriginProofService::is_available_to_current_process() noexcept -> bool {
    return ::geteuid() == 0;
}

auto RootOwnedOriginProofPolicySource::load_current() const -> Result<RootPolicy> {
    return RootPolicy::load_root_owned(path_);
}

auto RequesterOriginProofService::create(RequesterSubmissionStore &submissions,
                                         OriginProofPolicySource &policy_source,
                                         OriginProofSigner &signer)
    -> Result<std::unique_ptr<RequesterOriginProofService>> {
    if (!is_available_to_current_process()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RequesterOriginProofService>(submissions, policy_source, signer,
                                                         ConstructionToken{});
}

auto RequesterOriginProofService::submit_and_issue(const KernelPeer &peer,
                                                   const OriginPreflightNotice &notice,
                                                   const Invocation &invocation)
    -> Result<OriginAttestation> {
    if (!is_available_to_current_process()) {
        return origin_proof_failure("availability", Error::denied);
    }
    if (!valid_notice(notice) || !peer_is_admitted_caller(peer, notice.route_id)) {
        return origin_proof_failure("peer_before_record", Error::denied);
    }
    const auto policy = policy_source_.load_current();
    if (!policy.has_value()) {
        return origin_proof_failure("policy_reload", policy.error());
    }
    const RouteEnrollment *const enrollment = policy->find_route(notice.route_id);
    const auto digest = invocation_digest(invocation);
    if (enrollment == nullptr || !digest.has_value() ||
        digest->value != notice.invocation_digest.value ||
        notice.target_policy_generation != policy->policy_generation() ||
        std::ranges::find(enrollment->caller_uids, peer.process().uid) ==
            enrollment->caller_uids.end()) {
        return origin_proof_failure("policy_current", Error::denied);
    }
    const RequesterSubmission submission{
        .request_id = notice.request_id,
        .route_id = notice.route_id,
        .requester_uid = peer.process().uid,
        .target_broker = enrollment->target_broker,
        .original_caller = peer.process(),
        .requester_cgroup_identity = peer.cgroup_identity(),
        .invocation_digest = *digest,
        .target_boot_identity = notice.target_boot_identity,
        .policy_generation = notice.target_policy_generation,
    };
    const auto recorded = submissions_.record(submission);
    if (!recorded.has_value()) {
        return origin_proof_failure("record", recorded.error());
    }
    const OriginAttestation unsigned_attestation{
        .route_id = notice.route_id,
        .request_id = notice.request_id,
        .target_nonce = notice.target_nonce,
        .requester_caller = peer.process(),
        .invocation_digest = *digest,
        .requester_broker = enrollment->requester_broker,
        .signature = {},
    };
    const auto record = encode_origin_attestation_record(unsigned_attestation);
    if (!record.has_value()) {
        return origin_proof_failure("record_encode", record.error());
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return origin_proof_failure("peer_before_reserve", Error::denied);
    }
    const auto reserved = submissions_.reserve_origin_proof(notice.request_id);
    if (!reserved.has_value()) {
        return origin_proof_failure("reserve", reserved.error());
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return origin_proof_failure("peer_before_sign", Error::denied);
    }
    const auto signature =
        signer_.sign_origin(notice.target_policy_generation, unsigned_attestation);
    if (!signature.has_value() || signature->empty()) {
        return origin_proof_failure("sign",
                                    signature.has_value() ? Error::denied : signature.error());
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return origin_proof_failure("peer_after_sign", Error::denied);
    }
    const auto verified = signer_.verify_origin(notice.target_policy_generation,
                                                enrollment->requester_broker, *record, *signature);
    if (!verified.has_value()) {
        return origin_proof_failure("verify", verified.error());
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return origin_proof_failure("peer_after_verify", Error::denied);
    }
    OriginAttestation result = unsigned_attestation;
    result.signature = *signature;
    return result;
}

auto RequesterOriginProofService::queued_guard_is_current(const QueuedOriginalOwnerGuard &guard,
                                                          const OriginPreflightNotice &notice) const
    -> Result<void> {
    const auto policy = policy_source_.load_current();
    const RouteEnrollment *const enrollment =
        policy.has_value() ? policy->find_route(notice.route_id) : nullptr;
    const bool selected_key_is_allowed =
        enrollment != nullptr &&
        std::ranges::any_of(enrollment->allowed_keys, [&guard](const auto &key) {
            return key.value == guard.selected_key_.value;
        });
    if (!policy.has_value() || !guard.is_current(notice).has_value() || enrollment == nullptr ||
        policy->policy_generation() != guard.policy_generation_ ||
        policy->profile().value != guard.profile_.value || !selected_key_is_allowed ||
        std::ranges::find(enrollment->caller_uids, guard.owner_peer_.process().uid) ==
            enrollment->caller_uids.end() ||
        enrollment->requester_broker.pinned_key != guard.requester_broker_.pinned_key ||
        enrollment->target_broker.pinned_key != guard.target_broker_.pinned_key) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RequesterOriginProofService::issue_for_queued_owner(QueuedOriginalOwnerDelegate &delegate,
                                                         const OriginPreflightNotice &notice)
    -> Result<OriginAttestation> {
    if (!is_available_to_current_process() || delegate.consumed_ || delegate.guard_ == nullptr ||
        !valid_notice(notice)) {
        return origin_proof_failure("queued_delegate", Error::denied);
    }
    if (!queued_guard_is_current(*delegate.guard_, notice).has_value()) {
        return origin_proof_failure("queued_policy", Error::denied);
    }
    delegate.consumed_ = true;
    const RequesterSubmission submission{
        .request_id = notice.request_id,
        .route_id = notice.route_id,
        .requester_uid = delegate.guard_->owner_peer_.process().uid,
        .target_broker = delegate.guard_->target_broker_,
        .original_caller = delegate.guard_->owner_peer_.process(),
        .requester_cgroup_identity = delegate.guard_->owner_peer_.cgroup_identity(),
        .invocation_digest = {.value = Bytes(delegate.guard_->digest_.value.begin(),
                                             delegate.guard_->digest_.value.end())},
        .target_boot_identity = notice.target_boot_identity,
        .policy_generation = notice.target_policy_generation,
    };
    const auto recorded = submissions_.record(submission);
    if (!recorded.has_value() || !queued_guard_is_current(*delegate.guard_, notice).has_value()) {
        return origin_proof_failure("queued_record",
                                    recorded.has_value() ? Error::denied : recorded.error());
    }
    const auto reserved = submissions_.reserve_origin_proof(notice.request_id);
    if (!reserved.has_value() || !queued_guard_is_current(*delegate.guard_, notice).has_value()) {
        return origin_proof_failure("queued_reserve",
                                    reserved.has_value() ? Error::denied : reserved.error());
    }
    const OriginAttestation unsigned_attestation{
        .route_id = notice.route_id,
        .request_id = notice.request_id,
        .target_nonce = notice.target_nonce,
        .requester_caller = delegate.guard_->owner_peer_.process(),
        .invocation_digest = {.value = Bytes(delegate.guard_->digest_.value.begin(),
                                             delegate.guard_->digest_.value.end())},
        .requester_broker = delegate.guard_->requester_broker_,
        .signature = {},
    };
    const auto record = encode_origin_attestation_record(unsigned_attestation);
    const auto signature = record.has_value() ? signer_.sign_origin(notice.target_policy_generation,
                                                                    unsigned_attestation)
                                              : Result<Bytes>{std::unexpected{record.error()}};
    if (!signature.has_value() || signature->empty() ||
        !queued_guard_is_current(*delegate.guard_, notice).has_value()) {
        return origin_proof_failure("queued_sign",
                                    signature.has_value() ? Error::denied : signature.error());
    }
    const auto verified = signer_.verify_origin(
        notice.target_policy_generation, delegate.guard_->requester_broker_, *record, *signature);
    if (!verified.has_value() || !queued_guard_is_current(*delegate.guard_, notice).has_value()) {
        return origin_proof_failure("queued_verify",
                                    verified.has_value() ? Error::denied : verified.error());
    }
    OriginAttestation result = unsigned_attestation;
    result.signature = *signature;
    return result;
}

} // namespace omarchy::privilege
