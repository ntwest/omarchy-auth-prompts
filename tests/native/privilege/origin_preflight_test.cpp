#include "broker.hpp"
#include "origin_preflight.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <iostream>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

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
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{10},
        .maximum_pending = 2U,
    };
    const auto state = privilege::OriginPreflightState::create(preflight_policy, clock, verifier);
    if (!state.has_value()) {
        return false;
    }
    const auto issued = (*state)->issue(*peer, *policy, id(std::byte{1}), route(std::byte{1}),
                                        digest(std::byte{9}));
    if (!issued.has_value()) {
        return false;
    }
    const privilege::ProcessIdentity caller{
        .uid = peer->process().uid,
        .pid = 123,
        .start_identity = 456U,
    };
    const auto accepted = (*state)->claim(*peer, *policy, attestation_for(*issued, caller));
    const auto replay = (*state)->claim(*peer, *policy, attestation_for(*issued, caller));
    return check(issued->target_nonce.value != privilege::Nonce{}.value, "fresh target nonce") &&
           check(accepted.has_value(), "valid attestation claimed") &&
           check(accepted->original_caller.pid == caller.pid, "attested caller retained") &&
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
    const privilege::OriginPreflightPolicy preflight_policy{
        .target_boot_identity = policy->boot_identity(),
        .policy_generation = 7U,
        .lifetime = std::chrono::seconds{5},
        .maximum_pending = 2U,
    };
    const auto state = privilege::OriginPreflightState::create(preflight_policy, clock, verifier);
    if (!state.has_value()) {
        return false;
    }
    const privilege::ProcessIdentity caller{
        .uid = peer->process().uid,
        .pid = 123,
        .start_identity = 456U,
    };
    const auto first = (*state)->issue(*peer, *policy, id(std::byte{1}), route(std::byte{1}),
                                       digest(std::byte{9}));
    if (!first.has_value()) {
        return false;
    }
    const auto second_pending = (*state)->issue(*peer, *policy, id(std::byte{2}),
                                                route(std::byte{1}), digest(std::byte{9}));
    const auto over_capacity = (*state)->issue(*peer, *policy, id(std::byte{3}),
                                               route(std::byte{1}), digest(std::byte{9}));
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
    const auto second = (*state)->issue(*peer, *policy, id(std::byte{2}), route(std::byte{1}),
                                        digest(std::byte{9}));
    if (!second.has_value()) {
        return false;
    }
    (*state)->close_route(route(std::byte{1}));
    const auto closed = (*state)->claim(*peer, *policy, attestation_for(*second, caller));
    return check(!wrong_digest.has_value(), "changed invocation digest refused") &&
           check(!wrong_caller.has_value(), "changed original caller refused") &&
           check(!wrong_route.has_value(), "changed route refused") &&
           check(!wrong_request.has_value(), "changed request refused") &&
           check(!over_capacity.has_value(), "pending preflight capacity enforced") &&
           check(!wrong_peer.has_value(), "different live peer refused") &&
           check(!drift.has_value(), "policy generation drift refused") &&
           check(!expired.has_value(), "expired preflight refused") &&
           check(!closed.has_value(), "route close retires preflights") &&
           check(verifier.calls == 2U, "only complete mismatches reached verifier");
}

} // namespace

auto main() -> int {
    return test_claim_is_one_use_and_bound() && test_mismatches_expiry_and_close_refuse() ? 0 : 1;
}
