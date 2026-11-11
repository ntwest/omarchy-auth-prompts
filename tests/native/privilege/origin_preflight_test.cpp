#include "broker.hpp"
#include "origin_preflight.hpp"
#include "protocol.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <optional>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

static_assert(!std::is_aggregate_v<privilege::VerifiedOriginPreflight>);
static_assert(!std::is_default_constructible_v<privilege::VerifiedOriginPreflight>);

namespace {

[[nodiscard]] auto bytes(const char *text) -> privilege::Bytes {
    privilege::Bytes result;
    while (*text != '\0') {
        result.push_back(static_cast<std::byte>(*text));
        ++text;
    }
    return result;
}

[[nodiscard]] auto id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId result{};
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto route(const std::byte first) -> privilege::RouteId {
    privilege::RouteId result{};
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto key(const std::uint8_t first) -> privilege::MachineIdentity {
    constexpr std::array<unsigned char, 19> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    privilege::MachineIdentity result;
    result.pinned_key.reserve(header.size() + 32U);
    for (const unsigned char byte : header) {
        result.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto digest(const std::byte first) -> privilege::ChallengeDigest {
    privilege::ChallengeDigest result;
    result.value.assign(32U, first);
    return result;
}

[[nodiscard]] auto policy_for(const privilege::UserId uid,
                              const privilege::PolicyGeneration generation)
    -> privilege::Result<privilege::RootPolicy> {
    const privilege::Route configured{
        .id = route(std::byte{1}),
        .profile = {.value = bytes("origin-profile")},
        .requester = {.pinned_key = bytes("requester")},
        .target = {.pinned_key = bytes("target")},
        .seat = {.pinned_key = bytes("seat")},
        .selected_key = {.value = bytes("key")},
        .policy_generation = generation,
        .remaining_lifetime = std::chrono::seconds{60},
    };
    const privilege::BrokerLimits limits{};
    return privilege::RootPolicy::create({
        .boot_identity = {.value = bytes("origin-test-boot")},
        .profile = {.value = bytes("origin-profile")},
        .policy_generation = generation,
        .limits = limits,
        .routes =
            {
                {
                    .route = configured,
                    .requester_broker = key(1U),
                    .target_broker = key(33U),
                    .seat_broker = key(65U),
                    .allowed_keys = {configured.selected_key},
                    .caller_uids = {uid},
                    .administrator_uids = {uid},
                },
            },
        .displayed_keys = {},
    });
}

[[nodiscard]] auto receive_peer(const int sender, const int receiver)
    -> privilege::Result<privilege::KernelPeer> {
    if (!privilege::KernelPeer::enable_capture(receiver).has_value()) {
        return std::unexpected{privilege::Error::unavailable};
    }
    const std::byte marker{1};
    std::array<std::byte, 1> input{};
    if (::send(sender, &marker, 1U, MSG_NOSIGNAL) != 1) {
        return std::unexpected{privilege::Error::unavailable};
    }
    auto received = privilege::KernelPeer::receive(receiver, input);
    if (!received.has_value() || received->second != 1U || input.front() != marker) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return std::move(received->first);
}

[[nodiscard]] auto local_peer() -> privilege::Result<privilege::KernelPeer> {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return std::unexpected{privilege::Error::unavailable};
    }
    auto peer = receive_peer(sockets[0], sockets[1]);
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    return peer;
}

[[nodiscard]] auto child_peer() -> privilege::Result<privilege::KernelPeer> {
    std::array<int, 2> sockets{-1, -1};
    std::array<int, 2> release{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        ::pipe2(release.data(), O_CLOEXEC) != 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        (void)::close(release[0]);
        (void)::close(release[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        (void)::close(release[0]);
        (void)::close(release[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    if (child == 0) {
        (void)::close(sockets[1]);
        (void)::close(release[1]);
        const std::byte marker{1};
        const bool sent = ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
        std::byte ignored{};
        const bool released = ::read(release[0], &ignored, 1U) >= 0;
        _exit(sent && released ? 0 : 1);
    }
    (void)::close(sockets[0]);
    (void)::close(release[0]);
    if (!privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        (void)::close(release[1]);
        (void)::close(sockets[1]);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{privilege::Error::unavailable};
    }
    std::array<std::byte, 1> input{};
    auto received = privilege::KernelPeer::receive(sockets[1], input);
    (void)::close(release[1]);
    (void)::close(sockets[1]);
    (void)::waitpid(child, nullptr, 0);
    if (!received.has_value() || received->second != 1U || input.front() != std::byte{1}) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return std::move(received->first);
}

class FixtureClock final : public privilege::OriginPreflightClock {
  public:
    [[nodiscard]] auto now() const noexcept -> std::chrono::steady_clock::time_point override {
        return current;
    }

    std::chrono::steady_clock::time_point current;
};

class FixtureVerifier final : public privilege::OriginAttestationVerifier {
  public:
    [[nodiscard]] auto verify(const privilege::OriginAttestation &attestation,
                              const privilege::RouteEnrollment &enrollment,
                              const privilege::Nonce &nonce,
                              const privilege::ChallengeDigest &expected_digest) const
        -> privilege::Result<void> override {
        ++calls;
        if (!accept || attestation.route_id.value != enrollment.route.id.value ||
            attestation.target_nonce.value != nonce.value ||
            attestation.invocation_digest.value != expected_digest.value ||
            attestation.requester_broker.pinned_key != enrollment.requester_broker.pinned_key ||
            attestation.requester_caller.uid == 0U || attestation.requester_caller.pid <= 0 ||
            attestation.requester_caller.start_identity == 0U || attestation.signature.empty()) {
            return std::unexpected{privilege::Error::denied};
        }
        return {};
    }

    mutable unsigned int calls{};
    bool accept{true};
};

class FixturePeerClassifier final : public privilege::OriginPreflightPeerClassifier {
  public:
    [[nodiscard]] auto classify(const privilege::KernelPeer &peer)
        -> privilege::Result<privilege::OriginPreflightPeerClassification> override {
        ++calls;
        return privilege::OriginPreflightPeerClassification{
            .disposition = disposition,
            .route_id = classified_route,
            .cgroup_identity = cgroup_identity.value_or(peer.cgroup_identity()),
        };
    }

    privilege::ScopeDisposition disposition{privilege::ScopeDisposition::remote};
    std::optional<privilege::RouteId> classified_route{route(std::byte{1})};
    std::optional<privilege::CgroupIdentity> cgroup_identity;
    unsigned int calls{};
};

class BlockingPeerClassifier final : public privilege::OriginPreflightPeerClassifier {
  public:
    [[nodiscard]] auto classify(const privilege::KernelPeer &peer)
        -> privilege::Result<privilege::OriginPreflightPeerClassification> override {
        std::unique_lock lock{mutex_};
        ++calls_;
        if (calls_ == 1U) {
            return classification_for(peer);
        }
        entered_ = true;
        ready_.notify_one();
        released_.wait(lock, [this] { return released_to_issue_; });
        return classification_for(peer);
    }

    auto wait_until_issue_classifies() -> void {
        std::unique_lock lock{mutex_};
        ready_.wait(lock, [this] { return entered_; });
    }

    auto release_issue() -> void {
        const std::scoped_lock lock{mutex_};
        released_to_issue_ = true;
        released_.notify_one();
    }

  private:
    [[nodiscard]] static auto classification_for(const privilege::KernelPeer &peer)
        -> privilege::OriginPreflightPeerClassification {
        return {
            .disposition = privilege::ScopeDisposition::remote,
            .route_id = route(std::byte{1}),
            .cgroup_identity = peer.cgroup_identity(),
        };
    }

    unsigned int calls_{};
    std::condition_variable ready_;
    std::condition_variable released_;
    bool entered_{};
    bool released_to_issue_{};
    std::mutex mutex_;
};

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto attestation_for(const privilege::OriginPreflight &preflight,
                                   const privilege::ProcessIdentity caller)
    -> privilege::OriginAttestation {
    return {
        .route_id = preflight.route_id,
        .request_id = preflight.request_id,
        .target_nonce = preflight.target_nonce,
        .requester_caller = caller,
        .invocation_digest = preflight.invocation_digest,
        .requester_broker = key(1U),
        .signature = bytes("fixture-signature"),
    };
}

[[nodiscard]] auto test_claim_is_one_use_and_bound() -> bool {
    const auto peer = local_peer();
    if (!peer.has_value()) {
        return false;
    }
    const auto policy = policy_for(peer->process().uid, 7U);
    if (!policy.has_value()) {
        return false;
    }
    const FixtureClock clock;
    const FixtureVerifier verifier;
    FixturePeerClassifier classifier;
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{10},
        .maximum_pending = 2U,
    };
    const auto state =
        privilege::OriginPreflightState::create(preflight_policy, clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    const auto lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!lease.has_value()) {
        return false;
    }
    const auto issued =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *lease, digest(std::byte{9}));
    if (!issued.has_value()) {
        return false;
    }
    const privilege::ProcessIdentity caller{
        .uid = peer->process().uid,
        .pid = 123,
        .start_identity = 456U,
    };
    const auto signed_origin = attestation_for(*issued, caller);
    const auto origin_record = privilege::encode_origin_attestation_record(signed_origin);
    const auto expected_binding =
        origin_record.has_value()
            ? privilege::origin_proof_binding_digest(*origin_record, signed_origin.signature)
            : privilege::Result<privilege::OriginProofBindingDigest>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto accepted = (*state)->claim(*peer, *policy, signed_origin);
    const auto replay = (*state)->claim(*peer, *policy, attestation_for(*issued, caller));
    bool signing_lease_accepted{};
    if (accepted.has_value()) {
        {
            const auto signing_lease = (*state)->acquire_signing_lease(*policy, *accepted);
            signing_lease_accepted = signing_lease.has_value();
        }
    }
    const auto signing_lease_replay =
        accepted.has_value() ? (*state)->acquire_signing_lease(*policy, *accepted)
                             : privilege::Result<privilege::OriginPreflightSigningLease>{
                                   std::unexpected{privilege::Error::denied}};
    return check(issued->target_nonce.value != privilege::Nonce{}.value, "fresh target nonce") &&
           check(accepted.has_value(), "valid attestation claimed") &&
           check(accepted->original_caller().pid == caller.pid, "attested caller retained") &&
           check(accepted->attestation().signature == signed_origin.signature,
                 "exact signed POR sidecar retained for v2 challenge binding") &&
           check(origin_record.has_value() && accepted->origin_record() == *origin_record,
                 "canonical signed POR record retained for seat transfer") &&
           check(expected_binding.has_value() &&
                     accepted->origin_proof_binding().value == expected_binding->value,
                 "verified POR signature determines the v2 binding") &&
           check(signing_lease_accepted, "verified claim receives one signing lease") &&
           check(!signing_lease_replay.has_value(),
                 "claim cannot receive a second signing lease") &&
           check(!replay.has_value(), "successful attestation is one use") &&
           check(verifier.calls == 1U, "replay does not reverify removed preflight");
}

[[nodiscard]] auto test_mismatches_expiry_and_close_refuse() -> bool {
    const auto peer = local_peer();
    const auto other = child_peer();
    if (!peer.has_value() || !other.has_value()) {
        return false;
    }
    const auto policy = policy_for(peer->process().uid, 7U);
    const auto drifted = policy_for(peer->process().uid, 8U);
    if (!policy.has_value() || !drifted.has_value()) {
        return false;
    }
    FixtureClock clock;
    const FixtureVerifier verifier;
    FixturePeerClassifier classifier;
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{5},
        .maximum_pending = 2U,
    };
    const auto state =
        privilege::OriginPreflightState::create(preflight_policy, clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    const privilege::ProcessIdentity caller{
        .uid = peer->process().uid,
        .pid = 123,
        .start_identity = 456U,
    };
    const auto lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!lease.has_value()) {
        return false;
    }
    const auto first =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *lease, digest(std::byte{9}));
    if (!first.has_value()) {
        return false;
    }
    const auto second_pending =
        (*state)->issue(*peer, *policy, id(std::byte{2}), *lease, digest(std::byte{9}));
    const auto over_capacity =
        (*state)->issue(*peer, *policy, id(std::byte{3}), *lease, digest(std::byte{9}));
    if (!second_pending.has_value()) {
        return false;
    }
    auto changed_digest = attestation_for(*first, caller);
    changed_digest.invocation_digest = digest(std::byte{8});
    auto changed_caller = attestation_for(*first, caller);
    changed_caller.requester_caller.pid = 0;
    auto changed_route = attestation_for(*first, caller);
    changed_route.route_id = route(std::byte{2});
    auto changed_request = attestation_for(*first, caller);
    changed_request.request_id = id(std::byte{4});
    const auto wrong_digest = (*state)->claim(*peer, *policy, changed_digest);
    const auto wrong_caller = (*state)->claim(*peer, *policy, changed_caller);
    const auto wrong_route = (*state)->claim(*peer, *policy, changed_route);
    const auto wrong_request = (*state)->claim(*peer, *policy, changed_request);
    const auto wrong_peer = (*state)->claim(*other, *policy, attestation_for(*first, caller));
    const auto drift = (*state)->claim(*peer, *drifted, attestation_for(*first, caller));
    clock.current += std::chrono::seconds{5};
    const auto expired = (*state)->claim(*peer, *policy, attestation_for(*first, caller));
    const auto second =
        (*state)->issue(*peer, *policy, id(std::byte{2}), *lease, digest(std::byte{9}));
    if (!second.has_value()) {
        return false;
    }
    const auto closed_route = (*state)->close_route(*lease);
    const auto closed = (*state)->claim(*peer, *policy, attestation_for(*second, caller));
    return check(!wrong_digest.has_value(), "changed invocation digest refused") &&
           check(!wrong_caller.has_value(), "changed original caller refused") &&
           check(!wrong_route.has_value(), "changed route refused") &&
           check(!wrong_request.has_value(), "changed request refused") &&
           check(!over_capacity.has_value(), "pending preflight capacity enforced") &&
           check(!wrong_peer.has_value(), "different live peer refused") &&
           check(!drift.has_value(), "policy generation drift refused") &&
           check(!expired.has_value(), "expired preflight refused") &&
           check(closed_route.has_value(), "active route closes") &&
           check(!closed.has_value(), "route close retires preflights") &&
           check(verifier.calls == 2U, "only complete mismatches reached verifier");
}

[[nodiscard]] auto test_verified_claim_expiry_and_close_refuse_signing_lease() -> bool {
    const auto peer = local_peer();
    if (!peer.has_value()) {
        return false;
    }
    const auto policy = policy_for(peer->process().uid, 7U);
    if (!policy.has_value()) {
        return false;
    }
    FixtureClock clock;
    const FixtureVerifier verifier;
    FixturePeerClassifier classifier;
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{5},
        .maximum_pending = 1U,
    };
    const auto state =
        privilege::OriginPreflightState::create(preflight_policy, clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    const privilege::ProcessIdentity caller{
        .uid = peer->process().uid,
        .pid = 123,
        .start_identity = 456U,
    };
    const auto first_lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!first_lease.has_value()) {
        return false;
    }
    const auto first =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *first_lease, digest(std::byte{9}));
    const auto expired_claim =
        first.has_value() ? (*state)->claim(*peer, *policy, attestation_for(*first, caller))
                          : privilege::Result<privilege::VerifiedOriginPreflight>{
                                std::unexpected{privilege::Error::denied}};
    clock.current += std::chrono::seconds{5};
    const auto expired_signing_lease =
        expired_claim.has_value() ? (*state)->acquire_signing_lease(*policy, *expired_claim)
                                  : privilege::Result<privilege::OriginPreflightSigningLease>{
                                        std::unexpected{privilege::Error::denied}};

    const auto second_lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!second_lease.has_value()) {
        return false;
    }
    const auto second =
        (*state)->issue(*peer, *policy, id(std::byte{2}), *second_lease, digest(std::byte{9}));
    const auto closed_claim =
        second.has_value() ? (*state)->claim(*peer, *policy, attestation_for(*second, caller))
                           : privilege::Result<privilege::VerifiedOriginPreflight>{
                                 std::unexpected{privilege::Error::denied}};
    const auto closed_route = (*state)->close_route(*second_lease);
    const auto closed_signing_lease =
        closed_claim.has_value() ? (*state)->acquire_signing_lease(*policy, *closed_claim)
                                 : privilege::Result<privilege::OriginPreflightSigningLease>{
                                       std::unexpected{privilege::Error::denied}};
    const auto third_lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    const auto third = third_lease.has_value() ? (*state)->issue(*peer, *policy, id(std::byte{3}),
                                                                 *third_lease, digest(std::byte{9}))
                                               : privilege::Result<privilege::OriginPreflight>{
                                                     std::unexpected{privilege::Error::denied}};
    const auto guarded_claim =
        third.has_value() ? (*state)->claim(*peer, *policy, attestation_for(*third, caller))
                          : privilege::Result<privilege::VerifiedOriginPreflight>{
                                std::unexpected{privilege::Error::denied}};
    auto acquired_guard = guarded_claim.has_value()
                              ? (*state)->acquire_signing_lease(*policy, *guarded_claim)
                              : privilege::Result<privilege::OriginPreflightSigningLease>{
                                    std::unexpected{privilege::Error::denied}};
    if (!third_lease.has_value() || !third.has_value() || !guarded_claim.has_value() ||
        !acquired_guard.has_value()) {
        return false;
    }
    std::optional<privilege::OriginPreflightSigningLease> signing_guard;
    signing_guard.emplace(std::move(*acquired_guard));
    std::atomic<bool> close_completed_before_guard_release{};
    std::atomic<bool> guard_released{};
    std::optional<privilege::Result<void>> close_result;
    std::thread closer{[state_pointer = state->get(), lease_pointer = &*third_lease,
                        completed_before_release_pointer = &close_completed_before_guard_release,
                        released_pointer = &guard_released, result_pointer = &close_result] {
        result_pointer->emplace(state_pointer->close_route(*lease_pointer));
        completed_before_release_pointer->store(!released_pointer->load());
    }};
    while ((*state)->waiting_close_count() == 0U) {
        std::this_thread::yield();
    }
    guard_released.store(true);
    signing_guard.reset();
    closer.join();
    return check(expired_claim.has_value(), "verified claim exists before its deadline") &&
           check(!expired_signing_lease.has_value(), "expired claim cannot authorize signing") &&
           check(closed_claim.has_value(), "second verified claim exists before close") &&
           check(closed_route.has_value(), "target route close succeeds") &&
           check(!closed_signing_lease.has_value(), "closed route cannot authorize signing") &&
           check(acquired_guard.has_value(), "live verified claim receives signing guard") &&
           check((*state)->waiting_close_count() == 0U,
                 "close waiter drains after signing guard releases") &&
           check(!close_completed_before_guard_release.load(),
                 "route close cannot complete while signing guard is live") &&
           check(close_result.has_value() && close_result->has_value(),
                 "route close completes after signing guard releases");
}

[[nodiscard]] auto test_remote_scope_and_lease_activation_refuse() -> bool {
    const auto peer = local_peer();
    if (!peer.has_value()) {
        return false;
    }
    const auto policy = policy_for(peer->process().uid, 7U);
    if (!policy.has_value()) {
        return false;
    }
    const FixtureClock clock;
    const FixtureVerifier verifier;
    FixturePeerClassifier classifier;
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{10},
        .maximum_pending = 2U,
    };
    const auto state =
        privilege::OriginPreflightState::create(preflight_policy, clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    classifier.disposition = privilege::ScopeDisposition::local;
    classifier.classified_route.reset();
    const auto local = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    classifier.disposition = privilege::ScopeDisposition::remote;
    classifier.classified_route = route(std::byte{2});
    const auto wrong_route = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    classifier.classified_route = route(std::byte{1});
    classifier.cgroup_identity = peer->cgroup_identity() + 1U;
    const auto wrong_cgroup = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    classifier.cgroup_identity.reset();
    const auto first = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!first.has_value()) {
        return false;
    }
    classifier.disposition = privilege::ScopeDisposition::local;
    classifier.classified_route.reset();
    const auto local_issue =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *first, digest(std::byte{9}));
    classifier.disposition = privilege::ScopeDisposition::remote;
    classifier.classified_route = route(std::byte{2});
    const auto wrong_route_issue =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *first, digest(std::byte{9}));
    classifier.classified_route = route(std::byte{1});
    classifier.cgroup_identity = peer->cgroup_identity() + 1U;
    const auto wrong_cgroup_issue =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *first, digest(std::byte{9}));
    classifier.cgroup_identity.reset();
    const auto pending =
        (*state)->issue(*peer, *policy, id(std::byte{1}), *first, digest(std::byte{9}));
    if (!pending.has_value()) {
        return false;
    }
    const auto closed = (*state)->close_route(*first);
    const auto reopened = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!reopened.has_value()) {
        return false;
    }
    const auto stale_close = (*state)->close_route(*first);
    const auto stale_issue =
        (*state)->issue(*peer, *policy, id(std::byte{2}), *first, digest(std::byte{9}));
    const auto new_issue =
        (*state)->issue(*peer, *policy, id(std::byte{2}), *reopened, digest(std::byte{9}));
    return check(!local.has_value(), "local peer cannot activate a remote preflight lease") &&
           check(!wrong_route.has_value(), "wrong remote route cannot activate a lease") &&
           check(!wrong_cgroup.has_value(), "classifier cgroup must match the live peer") &&
           check(!local_issue.has_value(), "local peer cannot issue a remote preflight") &&
           check(!wrong_route_issue.has_value(), "wrong route cannot issue a preflight") &&
           check(!wrong_cgroup_issue.has_value(), "wrong cgroup cannot issue a preflight") &&
           check(closed.has_value(), "active lease closes") &&
           check(reopened->generation != first->generation, "reopen receives a new generation") &&
           check(!stale_close.has_value(), "stale close cannot affect a reopened route") &&
           check(!stale_issue.has_value(), "closed lease cannot issue a preflight") &&
           check(new_issue.has_value(), "explicitly reopened lease can issue a preflight");
}

[[nodiscard]] auto test_close_serializes_against_issue() -> bool {
    const auto peer = local_peer();
    if (!peer.has_value()) {
        return false;
    }
    const auto policy = policy_for(peer->process().uid, 7U);
    if (!policy.has_value()) {
        return false;
    }
    const FixtureClock clock;
    const FixtureVerifier verifier;
    BlockingPeerClassifier classifier;
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{10},
        .maximum_pending = 2U,
    };
    const auto state =
        privilege::OriginPreflightState::create(preflight_policy, clock, verifier, classifier);
    if (!state.has_value()) {
        return false;
    }
    const auto lease = (*state)->activate_route(*peer, *policy, route(std::byte{1}));
    if (!lease.has_value()) {
        return false;
    }
    std::optional<privilege::Result<privilege::OriginPreflight>> issue_result;
    std::thread issuer{[state_pointer = state->get(), peer_pointer = &*peer,
                        policy_pointer = &*policy, lease_pointer = &*lease,
                        result_pointer = &issue_result] {
        result_pointer->emplace(state_pointer->issue(*peer_pointer, *policy_pointer,
                                                     id(std::byte{1}), *lease_pointer,
                                                     digest(std::byte{9})));
    }};
    classifier.wait_until_issue_classifies();
    const auto closed = (*state)->close_route(*lease);
    classifier.release_issue();
    issuer.join();
    return check(closed.has_value(), "close accepts the active lease") &&
           check(issue_result.has_value() && !issue_result->has_value(),
                 "close prevents an issue already waiting to enter state");
}

} // namespace

auto main() -> int {
    return test_claim_is_one_use_and_bound() && test_mismatches_expiry_and_close_refuse() &&
                   test_verified_claim_expiry_and_close_refuse_signing_lease() &&
                   test_remote_scope_and_lease_activation_refuse() &&
                   test_close_serializes_against_issue()
               ? 0
               : 1;
}
