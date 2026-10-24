#include "status_runtime.hpp"

#include "authority_instance.hpp"
#include "broker.hpp"
#include "outcomes.hpp"
#include "scope.hpp"
#include "status_helper_crypto.hpp"
#include "status_owner_adapter.hpp"
#include "status_protocol.hpp"
#include "status_session.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <expected>
#include <memory>
#include <sys/random.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

[[nodiscard]] auto policy_matches_authority(const RootPolicy &policy,
                                            const AuthorityInstance &authority) -> bool {
    return policy.profile().value == authority.profile.value &&
           policy.policy_generation() == authority.policy_generation &&
           policy.boot_identity().value == authority.broker_boot_identity.value;
}

[[nodiscard]] auto valid_configuration(const StatusRuntimeConfiguration &configuration) -> bool {
    return configuration.policy_path.is_absolute() && !configuration.policy_path.empty() &&
           configuration.signing_key.is_absolute() && !configuration.signing_key.empty() &&
           configuration.proof_lifetime > std::chrono::nanoseconds{0} &&
           configuration.proof_lifetime <= Limits::maximum_approval_duration &&
           configuration.maximum_pending > 0U &&
           configuration.maximum_pending <= Limits::maximum_pending_jobs_per_uid;
}

} // namespace

auto RootOwnedStatusRuntimePolicyReader::load() const -> Result<RootPolicy> {
    return RootPolicy::load_root_owned(path_);
}

auto status_runtime_policy_matches(const RootPolicy &expected, const RootPolicy &current) -> bool {
    const BrokerLimits &left = expected.limits();
    const BrokerLimits &right = current.limits();
    const auto same_route = [](const RouteEnrollment &a, const RouteEnrollment &b) {
        return a.route.id.value == b.route.id.value &&
               a.route.profile.value == b.route.profile.value &&
               a.route.requester.pinned_key == b.route.requester.pinned_key &&
               a.route.target.pinned_key == b.route.target.pinned_key &&
               a.route.seat.pinned_key == b.route.seat.pinned_key &&
               a.route.selected_key.value == b.route.selected_key.value &&
               a.route.policy_generation == b.route.policy_generation &&
               a.route.remaining_lifetime == b.route.remaining_lifetime &&
               a.requester_broker.pinned_key == b.requester_broker.pinned_key &&
               a.target_broker.pinned_key == b.target_broker.pinned_key &&
               a.seat_broker.pinned_key == b.seat_broker.pinned_key &&
               a.allowed_keys.size() == b.allowed_keys.size() &&
               std::ranges::equal(
                   a.allowed_keys, b.allowed_keys,
                   [](const HardwareKeyFingerprint &left, const HardwareKeyFingerprint &right) {
                       return left.value == right.value;
                   }) &&
               a.caller_uids == b.caller_uids && a.administrator_uids == b.administrator_uids;
    };
    return expected.boot_identity().value == current.boot_identity().value &&
           expected.profile().value == current.profile().value &&
           expected.policy_generation() == current.policy_generation() &&
           left.maximum_route_lifetime == right.maximum_route_lifetime &&
           left.maximum_approval_lifetime == right.maximum_approval_lifetime &&
           left.maximum_pending_jobs_per_uid == right.maximum_pending_jobs_per_uid &&
           left.maximum_active_routes_per_uid == right.maximum_active_routes_per_uid &&
           expected.routes().size() == current.routes().size() &&
           std::ranges::equal(expected.routes(), current.routes(), same_route);
}

auto status_runtime_session_policy(const RootPolicy &policy, const RouteId &route_id,
                                   const StatusRuntimeConfiguration &configuration)
    -> Result<StatusSessionPolicy> {
    const RouteEnrollment *const route = policy.find_route(route_id);
    if (route == nullptr || !valid_configuration(configuration)) {
        return std::unexpected{Error::denied};
    }
    return StatusSessionPolicy{
        .target_boot_identity = policy.boot_identity(),
        .policy_generation = policy.policy_generation(),
        .target_broker = route->target_broker,
        .proof_lifetime = configuration.proof_lifetime,
        .maximum_pending = configuration.maximum_pending,
    };
}

auto StatusRuntimePolicyGate::ready() const -> Result<void> {
    const auto current = reader_.load();
    return current.has_value() && status_runtime_policy_matches(expected_, *current)
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto SystemStatusNonceSource::next() -> Result<Nonce> {
    Nonce nonce{};
    if (::getrandom(nonce.value.data(), nonce.value.size(), 0U) !=
        // INVARIANT: A nonce has 32 bytes, which fits in the platform's signed byte-count type.
        static_cast<ssize_t>(nonce.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    return nonce;
}

auto SteadyStatusClock::now() const noexcept -> std::chrono::nanoseconds {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch());
}

StatusRuntime::StatusRuntime(RootPolicy policy, AuthorityInstance authority, OutcomeStore &outcomes,
                             std::unique_ptr<StatusHelperCrypto> crypto,
                             std::unique_ptr<StatusRuntimePolicyReader> policy_reader,
                             StatusRuntimeConfiguration configuration, ConstructionToken) noexcept
    : policy_{std::move(policy)}, authority_{std::move(authority)}, records_{outcomes},
      owner_authority_{records_, policy_, classifier_}, crypto_{std::move(crypto)},
      policy_reader_{std::move(policy_reader)}, policy_gate_{policy_, *policy_reader_},
      configuration_{std::move(configuration)} {}

auto StatusRuntime::create(RootPolicy policy, AuthorityInstance authority, OutcomeStore &outcomes,
                           StatusRuntimeConfiguration configuration)
    -> Result<std::unique_ptr<StatusRuntime>> {
    if (::geteuid() != 0 || !valid_configuration(configuration) ||
        !policy_matches_authority(policy, authority) || !verify_instance(authority).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto crypto = StatusHelperCrypto::create({.signing_key = configuration.signing_key});
    if (!crypto.has_value()) {
        return std::unexpected{crypto.error()};
    }
    auto policy_reader =
        std::make_unique<RootOwnedStatusRuntimePolicyReader>(configuration.policy_path);
    auto runtime = std::make_unique<StatusRuntime>(
        std::move(policy), std::move(authority), outcomes, std::move(*crypto),
        std::move(policy_reader), std::move(configuration), ConstructionToken{});
    for (const RouteEnrollment &enrollment : runtime->policy_.routes()) {
        const auto session_policy = status_runtime_session_policy(
            runtime->policy_, enrollment.route.id, runtime->configuration_);
        auto session =
            session_policy.has_value()
                ? StatusSession::create(*session_policy, runtime->owner_authority_,
                                        runtime->nonces_, *runtime->crypto_, *runtime->crypto_,
                                        runtime->clock_)
                : Result<std::unique_ptr<StatusSession>>{std::unexpected{session_policy.error()}};
        if (!session.has_value() ||
            !runtime->sessions_.emplace(enrollment.route.id.value, std::move(*session)).second) {
            return std::unexpected{Error::denied};
        }
    }
    return runtime;
}

auto StatusRuntime::ready() const -> Result<void> {
    return policy_gate_.ready().has_value() && policy_matches_authority(policy_, authority_) &&
                   verify_instance(authority_).has_value()
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto StatusRuntime::session_for_route(const RouteId &route_id) -> Result<StatusSession *> {
    const auto found = sessions_.find(route_id.value);
    return found == sessions_.end() ? Result<StatusSession *>{std::unexpected{Error::denied}}
                                    : Result<StatusSession *>{found->second.get()};
}

auto StatusRuntime::issue(const KernelPeer &peer, const RequestId &request_id)
    -> Result<SignedStatusChallenge> {
    const auto available = ready();
    if (!available.has_value()) {
        return std::unexpected{available.error()};
    }
    const auto owner = owner_authority_.verify_owner(peer, request_id);
    if (!owner.has_value()) {
        return std::unexpected{owner.error()};
    }
    const auto session = session_for_route(owner->route_id);
    return session.has_value() ? (*session)->issue(peer, request_id)
                               : Result<SignedStatusChallenge>{std::unexpected{session.error()}};
}

auto StatusRuntime::answer(const KernelPeer &peer, const StatusProofSubmission &submission)
    -> Result<SignedStatusOutcome> {
    const auto available = ready();
    if (!available.has_value()) {
        return std::unexpected{available.error()};
    }
    const auto proof = decode_status_proof(submission.record);
    if (!proof.has_value()) {
        return std::unexpected{proof.error()};
    }
    const auto session = session_for_route(proof->route_id);
    return session.has_value() ? (*session)->answer(peer, submission)
                               : Result<SignedStatusOutcome>{std::unexpected{session.error()}};
}

} // namespace omarchy::privilege
