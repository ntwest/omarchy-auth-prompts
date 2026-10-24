#include "status_owner_adapter.hpp"

#include "broker.hpp"
#include "outcomes.hpp"
#include "scope.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <expected>
#include <optional>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto owner_matches_enrollment(const RequestOwner &owner,
                                            const RouteEnrollment &enrollment) -> bool {
    return owner.requester_broker.pinned_key == enrollment.requester_broker.pinned_key &&
           owner.caller_uid != 0U &&
           std::ranges::find(enrollment.caller_uids, owner.caller_uid) !=
               enrollment.caller_uids.end();
}

[[nodiscard]] auto peer_matches_owner(const KernelPeer &peer, const RequestOwner &owner) -> bool {
    // The peer is deliberately not compared with original_caller. Recovery is valid after the
    // original shell has exited, but only from the same enrolled account.
    return peer.process().uid == owner.caller_uid;
}

} // namespace

auto OutcomeStoreStatusOwnerRecordReader::read_owner_and_outcome(const RequestId &id)
    -> Result<std::optional<DurableOwnedOutcome>> {
    return store_.read_owner_and_outcome(id);
}

auto NativeStatusPeerClassifier::classify(const KernelPeer &peer) -> Result<ScopeClassification> {
    return classify_caller(peer);
}

auto StatusOwnerAuthorityAdapter::read_authorized(const KernelPeer &peer,
                                                  const RequestId &request_id)
    -> Result<DurableOwnedOutcome> {
    const auto record = records_.read_owner_and_outcome(request_id);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    if (!record->has_value() || (*record)->execution.request_id.value != request_id.value) {
        return std::unexpected{Error::denied};
    }
    const RouteEnrollment *const enrollment = policy_.find_route((*record)->owner.route_id);
    if (enrollment == nullptr || !owner_matches_enrollment((*record)->owner, *enrollment) ||
        !peer_matches_owner(peer, (*record)->owner)) {
        return std::unexpected{Error::denied};
    }
    const auto classification = classifier_.classify(peer);
    if (!classification.has_value()) {
        return std::unexpected{classification.error()};
    }
    if (classification->disposition != ScopeDisposition::local ||
        classification->route_id.has_value()) {
        return std::unexpected{Error::denied};
    }
    return **record;
}

auto StatusOwnerAuthorityAdapter::verify_owner(const KernelPeer &peer, const RequestId &request_id)
    -> Result<RequestOwner> {
    const auto record = read_authorized(peer, request_id);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    return record->owner;
}

auto StatusOwnerAuthorityAdapter::verify_owner_and_read_outcome(const KernelPeer &peer,
                                                                const RequestId &request_id)
    -> Result<VerifiedStatusOutcome> {
    const auto record = read_authorized(peer, request_id);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    return VerifiedStatusOutcome{
        .owner = record->owner,
        .execution = record->execution,
    };
}

} // namespace omarchy::privilege
