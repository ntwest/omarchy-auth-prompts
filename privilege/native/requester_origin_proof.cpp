#include "requester_origin_proof.hpp"

#include "broker.hpp"
#include "origin_preflight.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
#include <unistd.h>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto same_process(const ProcessIdentity &left, const ProcessIdentity &right) noexcept
    -> bool {
    return left.uid == right.uid && left.pid == right.pid &&
           left.start_identity == right.start_identity;
}

[[nodiscard]] auto peer_is_original_caller(const KernelPeer &peer,
                                           const RequesterSubmission &submission) -> bool {
    const auto classification = classify_caller(peer);
    return classification.has_value() && classification->disposition == ScopeDisposition::remote &&
           classification->route_id.has_value() &&
           classification->route_id->value == submission.route_id.value && peer.pidfd() >= 0 &&
           peer.transferred_descriptor_count() == 0U &&
           peer.cgroup_identity() == submission.requester_cgroup_identity &&
           same_process(peer.process(), submission.original_caller);
}

[[nodiscard]] auto preflight_matches_submission(const OriginPreflight &preflight,
                                                const RequesterSubmission &submission,
                                                const RootPolicy &policy,
                                                const RouteEnrollment &enrollment) -> bool {
    return preflight.request_id.value == submission.request_id.value &&
           preflight.route_id.value == submission.route_id.value &&
           preflight.lease.route_id.value == submission.route_id.value &&
           preflight.lease.cgroup_identity != 0U && preflight.lease.generation != 0U &&
           std::ranges::any_of(preflight.target_nonce.value,
                               [](const std::byte value) { return value != std::byte{}; }) &&
           preflight.invocation_digest.value == submission.invocation_digest.value &&
           preflight.target_boot_identity.value == submission.target_boot_identity.value &&
           preflight.policy_generation == submission.policy_generation &&
           preflight.policy_generation == policy.policy_generation() &&
           enrollment.route.id.value == submission.route_id.value &&
           enrollment.target_broker.pinned_key == submission.target_broker.pinned_key &&
           std::ranges::find(enrollment.caller_uids, submission.requester_uid) !=
               enrollment.caller_uids.end();
}

} // namespace

auto RequesterOriginProofService::is_available_to_current_process() noexcept -> bool {
    return ::geteuid() == 0;
}

auto RootOwnedOriginProofPolicySource::load_current() const -> Result<RootPolicy> {
    return RootPolicy::load_root_owned(path_);
}

auto RequesterOriginProofService::create(RequesterSubmissionStore &submissions,
                                         const OriginProofPolicySource &policy_source,
                                         OriginProofSigner &signer)
    -> Result<std::unique_ptr<RequesterOriginProofService>> {
    if (!is_available_to_current_process()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RequesterOriginProofService>(submissions, policy_source, signer,
                                                         ConstructionToken{});
}

auto RequesterOriginProofService::issue(const KernelPeer &peer, const OriginPreflight &preflight)
    -> Result<OriginAttestation> {
    if (!is_available_to_current_process()) {
        return std::unexpected{Error::denied};
    }
    const auto policy = policy_source_.load_current();
    if (!policy.has_value()) {
        return std::unexpected{policy.error()};
    }
    const auto admission = submissions_.lookup(preflight.request_id);
    if (!admission.has_value()) {
        return std::unexpected{admission.error()};
    }
    if (!admission->has_value() || !peer_is_original_caller(peer, **admission)) {
        return std::unexpected{Error::denied};
    }
    const RouteEnrollment *const enrollment = policy->find_route((*admission)->route_id);
    if (enrollment == nullptr ||
        !preflight_matches_submission(preflight, **admission, *policy, *enrollment)) {
        return std::unexpected{Error::denied};
    }
    const OriginAttestation unsigned_attestation{
        .route_id = preflight.route_id,
        .request_id = preflight.request_id,
        .target_nonce = preflight.target_nonce,
        .requester_caller = (*admission)->original_caller,
        .invocation_digest = (*admission)->invocation_digest,
        .requester_broker = enrollment->requester_broker,
        .signature = {},
    };
    const auto record = encode_origin_attestation_record(unsigned_attestation);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto reserved = submissions_.reserve_origin_proof(preflight.request_id);
    if (!reserved.has_value()) {
        return std::unexpected{reserved.error()};
    }
    const auto signature = signer_.sign_origin(*record);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    const auto verified = signer_.verify_origin(enrollment->requester_broker, *record, *signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    OriginAttestation result = unsigned_attestation;
    result.signature = *signature;
    return result;
}

} // namespace omarchy::privilege
