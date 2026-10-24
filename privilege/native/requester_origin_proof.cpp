#include "requester_origin_proof.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "requester_submissions.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <expected>
#include <memory>
#include <optional>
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
        return std::unexpected{Error::denied};
    }
    if (!valid_notice(notice) || !peer_is_admitted_caller(peer, notice.route_id)) {
        return std::unexpected{Error::denied};
    }
    const auto policy = policy_source_.load_current();
    if (!policy.has_value()) {
        return std::unexpected{policy.error()};
    }
    const RouteEnrollment *const enrollment = policy->find_route(notice.route_id);
    const auto digest = invocation_digest(invocation);
    if (enrollment == nullptr || !digest.has_value() ||
        digest->value != notice.invocation_digest.value ||
        notice.target_policy_generation != policy->policy_generation() ||
        std::ranges::find(enrollment->caller_uids, peer.process().uid) ==
            enrollment->caller_uids.end()) {
        return std::unexpected{Error::denied};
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
        return std::unexpected{recorded.error()};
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
        return std::unexpected{record.error()};
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return std::unexpected{Error::denied};
    }
    const auto reserved = submissions_.reserve_origin_proof(notice.request_id);
    if (!reserved.has_value()) {
        return std::unexpected{reserved.error()};
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return std::unexpected{Error::denied};
    }
    const auto signature =
        signer_.sign_origin(notice.target_policy_generation, unsigned_attestation);
    if (!signature.has_value() || signature->empty()) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return std::unexpected{Error::denied};
    }
    const auto verified = signer_.verify_origin(notice.target_policy_generation,
                                                enrollment->requester_broker, *record, *signature);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    if (!peer_is_admitted_caller(peer, notice.route_id)) {
        return std::unexpected{Error::denied};
    }
    OriginAttestation result = unsigned_attestation;
    result.signature = *signature;
    return result;
}

} // namespace omarchy::privilege
