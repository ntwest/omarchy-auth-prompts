#include "origin_preflight.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <memory>
#include <mutex>
#include <sys/random.h>
#include <sys/types.h>
#include <utility>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto nonzero(const std::array<std::byte, 16> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto nonzero(const std::array<std::byte, 32> &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_digest(const ChallengeDigest &digest) -> bool {
    return digest.value.size() == 32U;
}

[[nodiscard]] auto valid_peer(const KernelPeer &peer) -> bool {
    const ProcessIdentity &process = peer.process();
    return peer.pidfd() >= 0 && peer.transferred_descriptor_count() == 0U && process.uid != 0U &&
           process.pid > 0 && process.start_identity != 0U && peer.cgroup_identity() != 0U;
}

[[nodiscard]] auto same_peer(const KernelPeer &peer, const OriginPreflight &preflight) -> bool {
    return peer.process().uid == preflight.relay_peer.uid &&
           peer.process().pid == preflight.relay_peer.pid &&
           peer.process().start_identity == preflight.relay_peer.start_identity &&
           peer.cgroup_identity() == preflight.relay_cgroup;
}

[[nodiscard]] auto policy_matches(const RootPolicy &current, const OriginPreflightPolicy &expected)
    -> bool {
    return current.policy_generation() == expected.policy_generation &&
           current.boot_identity().value == expected.target_boot_identity.value;
}

[[nodiscard]] auto new_nonce() -> Result<Nonce> {
    Nonce nonce;
    std::size_t offset{};
    while (offset < nonce.value.size()) {
        const ssize_t received =
            ::getrandom(nonce.value.data() + offset, nonce.value.size() - offset, GRND_NONBLOCK);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(received);
    }
    return nonzero(nonce.value) ? Result<Nonce>{nonce}
                                : Result<Nonce>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto new_signing_token() -> Result<std::array<std::byte, 16>> {
    std::array<std::byte, 16> token{};
    std::size_t offset{};
    while (offset < token.size()) {
        const ssize_t received =
            ::getrandom(token.data() + offset, token.size() - offset, GRND_NONBLOCK);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(received);
    }
    return nonzero(token) ? Result<std::array<std::byte, 16>>{token}
                          : Result<std::array<std::byte, 16>>{std::unexpected{Error::unavailable}};
}

} // namespace

auto SteadyOriginPreflightClock::now() const noexcept -> std::chrono::steady_clock::time_point {
    return std::chrono::steady_clock::now();
}

auto NativeOriginAttestationVerifier::verify(const OriginAttestation &attestation,
                                             const RouteEnrollment &enrollment,
                                             const Nonce &target_nonce,
                                             const ChallengeDigest &invocation_digest) const
    -> Result<void> {
    return verify_origin_attestation(attestation, enrollment, target_nonce, invocation_digest);
}

auto NativeOriginPreflightPeerClassifier::classify(const KernelPeer &peer)
    -> Result<OriginPreflightPeerClassification> {
    const auto classification = classify_caller(peer);
    if (!classification.has_value()) {
        return std::unexpected{classification.error()};
    }
    return OriginPreflightPeerClassification{
        .disposition = classification->disposition,
        .route_id = classification->route_id,
        .cgroup_identity = peer.cgroup_identity(),
    };
}

OriginPreflightState::OriginPreflightState(OriginPreflightPolicy policy,
                                           const OriginPreflightClock &clock,
                                           const OriginAttestationVerifier &verifier,
                                           OriginPreflightPeerClassifier &classifier,
                                           ConstructionToken) noexcept
    : policy_{std::move(policy)}, clock_{clock}, verifier_{verifier}, classifier_{classifier} {}

auto OriginPreflightState::create(OriginPreflightPolicy policy, const OriginPreflightClock &clock,
                                  const OriginAttestationVerifier &verifier,
                                  OriginPreflightPeerClassifier &classifier)
    -> Result<std::unique_ptr<OriginPreflightState>> {
    if (policy.target_boot_identity.value.empty() ||
        policy.lifetime <= std::chrono::nanoseconds{} ||
        policy.lifetime > Limits::maximum_approval_duration || policy.maximum_pending == 0U ||
        policy.maximum_pending > Limits::maximum_pending_jobs_per_uid) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<OriginPreflightState>(std::move(policy), clock, verifier, classifier,
                                                  ConstructionToken{});
}

auto OriginPreflightState::prune_expired(const std::chrono::steady_clock::time_point now) -> void {
    std::erase_if(pending_, [now](const auto &entry) { return entry.second.expires_at <= now; });
    std::erase_if(verified_, [now](const auto &entry) { return entry.second.expires_at <= now; });
}

auto OriginPreflightState::classify_remote_scope(const KernelPeer &peer, const RouteId &route_id)
    -> Result<OriginPreflightPeerClassification> {
    const auto classification = classifier_.classify(peer);
    if (!classification.has_value()) {
        return std::unexpected{classification.error()};
    }
    if (classification->disposition != ScopeDisposition::remote ||
        !classification->route_id.has_value() ||
        classification->route_id->value != route_id.value ||
        classification->cgroup_identity != peer.cgroup_identity()) {
        return std::unexpected{Error::denied};
    }
    return *classification;
}

auto OriginPreflightState::same_lease(const OriginPreflightLease &left,
                                      const OriginPreflightLease &right) noexcept -> bool {
    return left.route_id.value == right.route_id.value &&
           left.cgroup_identity == right.cgroup_identity && left.generation == right.generation;
}

auto OriginPreflightState::activate_route(const KernelPeer &peer, const RootPolicy &policy,
                                          const RouteId &route_id) -> Result<OriginPreflightLease> {
    if (!valid_peer(peer) || !nonzero(route_id.value) || !policy_matches(policy, policy_) ||
        policy.find_route(route_id) == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto scope = classify_remote_scope(peer, route_id);
    if (!scope.has_value()) {
        return std::unexpected{scope.error()};
    }
    std::scoped_lock const lock{mutex_};
    prune_expired(clock_.now());
    if (next_lease_generation_ == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected{Error::unavailable};
    }
    const OriginPreflightLease lease{
        .route_id = route_id,
        .cgroup_identity = scope->cgroup_identity,
        .generation = next_lease_generation_,
    };
    ++next_lease_generation_;
    active_leases_[route_id.value] = lease;
    std::erase_if(pending_, [&route_id](const auto &entry) {
        return entry.second.preflight.route_id.value == route_id.value;
    });
    std::erase_if(verified_, [&route_id](const auto &entry) {
        return entry.second.preflight.route_id.value == route_id.value;
    });
    return lease;
}

auto OriginPreflightState::issue(const KernelPeer &peer, const RootPolicy &policy,
                                 const RequestId &request_id, const OriginPreflightLease &lease,
                                 const ChallengeDigest &invocation_digest)
    -> Result<OriginPreflight> {
    if (!valid_peer(peer) || !nonzero(request_id.value) || !nonzero(lease.route_id.value) ||
        lease.cgroup_identity == 0U || lease.generation == 0U || !valid_digest(invocation_digest) ||
        !policy_matches(policy, policy_)) {
        return std::unexpected{Error::denied};
    }
    const auto scope = classify_remote_scope(peer, lease.route_id);
    if (!scope.has_value() || scope->cgroup_identity != lease.cgroup_identity) {
        return std::unexpected{scope.has_value() ? Error::denied : scope.error()};
    }
    const RouteEnrollment *const enrollment = policy.find_route(lease.route_id);
    if (enrollment == nullptr) {
        return std::unexpected{Error::denied};
    }
    const auto nonce = new_nonce();
    if (!nonce.has_value()) {
        return std::unexpected{nonce.error()};
    }
    const auto now = clock_.now();
    const auto expiry = now + policy_.lifetime;
    std::scoped_lock const lock{mutex_};
    prune_expired(now);
    const auto active = active_leases_.find(lease.route_id.value);
    if (active == active_leases_.end() || !same_lease(active->second, lease)) {
        return std::unexpected{Error::denied};
    }
    const bool nonce_already_pending = std::ranges::any_of(pending_, [&nonce](const auto &entry) {
        return entry.second.preflight.target_nonce.value == nonce->value;
    });
    if (pending_.size() + verified_.size() >= policy_.maximum_pending ||
        pending_.contains(request_id.value) || verified_.contains(request_id.value) ||
        nonce_already_pending) {
        return std::unexpected{Error::denied};
    }
    const OriginPreflight preflight{
        .request_id = request_id,
        .route_id = lease.route_id,
        .lease = lease,
        .target_nonce = *nonce,
        .relay_peer = peer.process(),
        .relay_cgroup = peer.cgroup_identity(),
        .invocation_digest = invocation_digest,
        .target_boot_identity = policy_.target_boot_identity,
        .policy_generation = policy_.policy_generation,
    };
    const auto [unused, inserted] =
        pending_.emplace(request_id.value, Pending{
                                               .preflight = preflight,
                                               .expires_at = expiry,
                                               .requester_broker = enrollment->requester_broker,
                                           });
    return inserted ? Result<OriginPreflight>{preflight}
                    : Result<OriginPreflight>{std::unexpected{Error::unavailable}};
}

auto OriginPreflightState::claim(const KernelPeer &peer, const RootPolicy &policy,
                                 const OriginAttestation &attestation)
    -> Result<VerifiedOriginPreflight> {
    if (!valid_peer(peer) || !nonzero(attestation.request_id.value) ||
        !nonzero(attestation.target_nonce.value) || !policy_matches(policy, policy_)) {
        return std::unexpected{Error::denied};
    }
    const auto scope = classify_remote_scope(peer, attestation.route_id);
    if (!scope.has_value()) {
        return std::unexpected{scope.error()};
    }
    Pending pending{};
    {
        std::scoped_lock const lock{mutex_};
        const auto now = clock_.now();
        prune_expired(now);
        const auto found = pending_.find(attestation.request_id.value);
        if (found == pending_.end() ||
            found->second.preflight.route_id.value != attestation.route_id.value ||
            found->second.preflight.target_nonce.value != attestation.target_nonce.value ||
            !same_peer(peer, found->second.preflight)) {
            return std::unexpected{Error::denied};
        }
        const auto active = active_leases_.find(found->second.preflight.route_id.value);
        if (active == active_leases_.end() ||
            !same_lease(active->second, found->second.preflight.lease) ||
            scope->cgroup_identity != found->second.preflight.lease.cgroup_identity) {
            return std::unexpected{Error::denied};
        }
        pending = found->second;
    }
    const RouteEnrollment *const enrollment = policy.find_route(pending.preflight.route_id);
    if (enrollment == nullptr ||
        enrollment->requester_broker.pinned_key != pending.requester_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto verified = verifier_.verify(attestation, *enrollment, pending.preflight.target_nonce,
                                           pending.preflight.invocation_digest);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto origin_record = encode_origin_attestation_record(attestation);
    if (!origin_record.has_value()) {
        return std::unexpected{origin_record.error()};
    }
    const auto origin_binding = origin_proof_binding_digest(*origin_record, attestation.signature);
    if (!origin_binding.has_value()) {
        return std::unexpected{origin_binding.error()};
    }
    const auto signing_token = new_signing_token();
    if (!signing_token.has_value()) {
        return std::unexpected{signing_token.error()};
    }
    {
        std::scoped_lock const lock{mutex_};
        const auto now = clock_.now();
        prune_expired(now);
        const auto found = pending_.find(attestation.request_id.value);
        if (found == pending_.end() ||
            found->second.preflight.target_nonce.value != attestation.target_nonce.value ||
            found->second.preflight.route_id.value != attestation.route_id.value ||
            !same_peer(peer, found->second.preflight)) {
            return std::unexpected{Error::denied};
        }
        const auto active = active_leases_.find(found->second.preflight.route_id.value);
        if (active == active_leases_.end() ||
            !same_lease(active->second, found->second.preflight.lease)) {
            return std::unexpected{Error::denied};
        }
        const auto [unused, inserted] =
            verified_.emplace(found->first, VerifiedPending{
                                                .preflight = found->second.preflight,
                                                .expires_at = found->second.expires_at,
                                                .signing_token = *signing_token,
                                            });
        (void)unused;
        if (!inserted) {
            return std::unexpected{Error::unavailable};
        }
        pending_.erase(found);
    }
    return VerifiedOriginPreflight{pending.preflight,
                                   attestation.requester_caller,
                                   pending.requester_broker,
                                   attestation,
                                   *origin_record,
                                   *origin_binding,
                                   *signing_token};
}

auto OriginPreflightState::acquire_signing_lease(const RootPolicy &policy,
                                                 const VerifiedOriginPreflight &claim)
    -> Result<OriginPreflightSigningLease> {
    const RouteEnrollment *const enrollment = policy.find_route(claim.preflight().route_id);
    if (!policy_matches(policy, policy_) || enrollment == nullptr ||
        claim.preflight().target_boot_identity.value != policy.boot_identity().value ||
        claim.preflight().policy_generation != policy.policy_generation() ||
        enrollment->requester_broker.pinned_key != claim.requester_broker().pinned_key) {
        return std::unexpected{Error::denied};
    }
    std::unique_lock lock{mutex_};
    prune_expired(clock_.now());
    const auto found = verified_.find(claim.preflight().request_id.value);
    if (found == verified_.end() ||
        found->second.preflight.route_id.value != claim.preflight().route_id.value ||
        found->second.preflight.target_nonce.value != claim.preflight().target_nonce.value ||
        !same_lease(found->second.preflight.lease, claim.preflight().lease) ||
        found->second.signing_token != claim.signing_token_) {
        return std::unexpected{Error::denied};
    }
    const auto active = active_leases_.find(found->second.preflight.route_id.value);
    if (active == active_leases_.end() ||
        !same_lease(active->second, found->second.preflight.lease)) {
        return std::unexpected{Error::denied};
    }
    verified_.erase(found);
    return OriginPreflightSigningLease{std::move(lock)};
}

auto OriginPreflightState::close_route(const OriginPreflightLease &lease) -> Result<void> {
    std::unique_lock lock{mutex_, std::defer_lock};
    if (!lock.try_lock()) {
        close_waiters_.fetch_add(1U);
        lock.lock();
        close_waiters_.fetch_sub(1U);
    }
    prune_expired(clock_.now());
    const auto active = active_leases_.find(lease.route_id.value);
    if (active == active_leases_.end() || !same_lease(active->second, lease)) {
        return std::unexpected{Error::denied};
    }
    std::erase_if(pending_, [&lease](const auto &entry) {
        return same_lease(entry.second.preflight.lease, lease);
    });
    std::erase_if(verified_, [&lease](const auto &entry) {
        return same_lease(entry.second.preflight.lease, lease);
    });
    active_leases_.erase(active);
    return {};
}

} // namespace omarchy::privilege
