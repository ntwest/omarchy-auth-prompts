#include "status_runtime.hpp"

#include <array>
#include <chrono>
#include <expected>
#include <sys/random.h>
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
    return configuration.signing_key.is_absolute() && !configuration.signing_key.empty() &&
           configuration.proof_lifetime > std::chrono::nanoseconds{0} &&
           configuration.proof_lifetime <= Limits::maximum_approval_duration &&
           configuration.maximum_pending > 0U &&
           configuration.maximum_pending <= Limits::maximum_pending_jobs_per_uid;
}

} // namespace

auto SystemStatusNonceSource::next() -> Result<Nonce> {
    Nonce nonce{};
    if (::getrandom(nonce.value.data(), nonce.value.size(), 0U) !=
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
                             StatusRuntimeConfiguration configuration, ConstructionToken) noexcept
    : policy_{std::move(policy)}, authority_{std::move(authority)}, records_{outcomes},
      owner_authority_{records_, policy_, classifier_}, crypto_{std::move(crypto)},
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
    auto runtime = std::make_unique<StatusRuntime>(
        std::move(policy), std::move(authority), outcomes, std::move(*crypto),
        std::move(configuration), ConstructionToken{});
    for (const RouteEnrollment &enrollment : runtime->policy_.routes()) {
        const StatusSessionPolicy session_policy{
            .target_boot_identity = runtime->policy_.boot_identity(),
            .policy_generation = runtime->policy_.policy_generation(),
            .target_broker = enrollment.target_broker,
            .proof_lifetime = runtime->configuration_.proof_lifetime,
            .maximum_pending = runtime->configuration_.maximum_pending,
        };
        auto session = StatusSession::create(session_policy, runtime->owner_authority_,
                                             runtime->nonces_, *runtime->crypto_, *runtime->crypto_,
                                             runtime->clock_);
        if (!session.has_value() ||
            !runtime->sessions_.emplace(enrollment.route.id.value, std::move(*session)).second) {
            return std::unexpected{Error::denied};
        }
    }
    return runtime;
}

auto StatusRuntime::ready() const -> Result<void> {
    return policy_matches_authority(policy_, authority_) && verify_instance(authority_).has_value()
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
