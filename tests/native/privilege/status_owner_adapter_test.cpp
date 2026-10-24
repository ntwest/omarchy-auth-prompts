#include "broker.hpp"
#include "outcomes.hpp"
#include "scope.hpp"
#include "status_owner_adapter.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <limits>
#include <optional>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <variant>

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

[[nodiscard]] auto route_id(const std::byte first) -> privilege::RouteId {
    privilege::RouteId result{};
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto request_id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId result{};
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto broker_identity(const std::uint8_t first) -> privilege::MachineIdentity {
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

[[nodiscard]] auto policy_for(const privilege::UserId uid)
    -> privilege::Result<privilege::RootPolicy> {
    const privilege::Route route{
        .id = route_id(std::byte{1}),
        .profile = {.value = bytes("status-profile")},
        .requester = {.pinned_key = bytes("requester-host")},
        .target = {.pinned_key = bytes("target-host")},
        .seat = {.pinned_key = bytes("seat-host")},
        .selected_key = {.value = bytes("SHA256:fixture-0406")},
        .policy_generation = 1U,
        .remaining_lifetime = std::chrono::seconds{60},
    };
    const privilege::RouteEnrollment enrollment{
        .route = route,
        .requester_broker = broker_identity(1U),
        .target_broker = broker_identity(33U),
        .seat_broker = broker_identity(65U),
        .allowed_keys = {route.selected_key},
        .caller_uids = {uid},
        .administrator_uids = {uid},
    };
    const privilege::BrokerLimits limits{};
    return privilege::RootPolicy::create({
        .boot_identity = {.value = bytes("boot-identity")},
        .profile = {.value = bytes("status-profile")},
        .policy_generation = 1U,
        .limits = limits,
        .routes = {enrollment},
    });
}

[[nodiscard]] auto peer() -> privilege::Result<privilege::KernelPeer> {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0 ||
        !privilege::KernelPeer::enable_capture(sockets[1]).has_value()) {
        (void)::close(sockets[0]);
        (void)::close(sockets[1]);
        return std::unexpected{privilege::Error::unavailable};
    }
    const std::byte marker{1};
    std::array<std::byte, 1> payload{};
    const bool sent = ::send(sockets[0], &marker, 1U, MSG_NOSIGNAL) == 1;
    auto received = sent ? privilege::KernelPeer::receive(sockets[1], payload)
                         : privilege::Result<std::pair<privilege::KernelPeer, std::size_t>>{
                               std::unexpected{privilege::Error::unavailable}};
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    if (!received.has_value() || received->second != 1U || payload.front() != marker) {
        return std::unexpected{privilege::Error::unavailable};
    }
    return std::move(received->first);
}

class FixtureRecords final : public privilege::StatusOwnerRecordReader {
  public:
    [[nodiscard]] auto read_owner_and_outcome(const privilege::RequestId &id)
        -> privilege::Result<std::optional<privilege::DurableOwnedOutcome>> override {
        ++reads;
        if (!record.has_value() || record->execution.request_id.value != id.value) {
            return std::nullopt;
        }
        return record;
    }

    unsigned int reads{};
    std::optional<privilege::DurableOwnedOutcome> record;
};

class FixtureClassifier final : public privilege::StatusPeerClassifier {
  public:
    [[nodiscard]] auto classify(const privilege::KernelPeer &)
        -> privilege::Result<privilege::ScopeClassification> override {
        ++calls;
        return classification;
    }

    unsigned int calls{};
    privilege::ScopeClassification classification{
        .disposition = privilege::ScopeDisposition::local,
        .route_id = std::nullopt,
    };
};

[[nodiscard]] auto owner_for(const privilege::KernelPeer &kernel) -> privilege::RequestOwner {
    return {
        .route_id = route_id(std::byte{1}),
        .scope_id = request_id(std::byte{2}),
        .scope_cgroup = kernel.cgroup_identity(),
        .requester_broker = broker_identity(1U),
        .caller_uid = kernel.process().uid,
        // The original caller may be gone. A later peer from the same enrolled account is valid.
        .original_caller = {.uid = kernel.process().uid, .pid = 99'999, .start_identity = 1U},
    };
}

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

[[nodiscard]] auto accepts_same_uid_later_peer_and_returns_exact_outcome() -> bool {
    auto kernel = peer();
    if (!kernel.has_value()) {
        return false;
    }
    auto policy = policy_for(kernel->process().uid);
    if (!policy.has_value()) {
        return false;
    }
    FixtureRecords records;
    records.record = privilege::DurableOwnedOutcome{
        .owner = owner_for(*kernel),
        .execution = {.request_id = request_id(std::byte{3}), .outcome = privilege::Committed{}},
    };
    FixtureClassifier classifier;
    privilege::StatusOwnerAuthorityAdapter adapter{records, *policy, classifier};
    const auto result = adapter.verify_owner_and_read_outcome(*kernel, request_id(std::byte{3}));
    return check(result.has_value(), "same UID peer accepted") &&
           check(std::holds_alternative<privilege::Committed>(result->execution.outcome),
                 "committed outcome returned without reinterpretation") &&
           check(result->owner.original_caller.pid == 99'999,
                 "original caller need not remain alive") &&
           check(records.reads == 1U && classifier.calls == 1U,
                 "one authority read and classification");
}

[[nodiscard]] auto rejects_caller_spoofing_and_nonlocal_classification() -> bool {
    auto kernel = peer();
    if (!kernel.has_value()) {
        return false;
    }
    const privilege::UserId spoofed =
        kernel->process().uid == std::numeric_limits<privilege::UserId>::max()
            ? kernel->process().uid - 1U
            : kernel->process().uid + 1U;
    auto policy = policy_for(spoofed);
    if (!policy.has_value()) {
        return false;
    }
    FixtureRecords records;
    auto owner = owner_for(*kernel);
    owner.caller_uid = spoofed;
    owner.original_caller.uid = spoofed;
    records.record = privilege::DurableOwnedOutcome{
        .owner = owner,
        .execution = {.request_id = request_id(std::byte{4}), .outcome = privilege::Unknown{}},
    };
    FixtureClassifier classifier;
    privilege::StatusOwnerAuthorityAdapter adapter{records, *policy, classifier};
    const auto spoofed_result = adapter.verify_owner(*kernel, request_id(std::byte{4}));
    auto admitted_policy = policy_for(kernel->process().uid);
    if (!admitted_policy.has_value()) {
        return false;
    }
    privilege::StatusOwnerAuthorityAdapter admitted_adapter{records, *admitted_policy, classifier};
    owner = owner_for(*kernel);
    owner.requester_broker = broker_identity(2U);
    records.record->owner = std::move(owner);
    const auto substituted_requester_result =
        admitted_adapter.verify_owner(*kernel, request_id(std::byte{4}));
    classifier.classification = {
        .disposition = privilege::ScopeDisposition::remote,
        .route_id = route_id(std::byte{1}),
    };
    owner = owner_for(*kernel);
    records.record->owner = std::move(owner);
    const auto remote_result = admitted_adapter.verify_owner(*kernel, request_id(std::byte{4}));
    classifier.classification = {
        .disposition = privilege::ScopeDisposition::local,
        .route_id = route_id(std::byte{1}),
    };
    const auto scoped_local_result =
        admitted_adapter.verify_owner(*kernel, request_id(std::byte{4}));
    return check(!spoofed_result.has_value() && spoofed_result.error() == privilege::Error::denied,
                 "caller UID spoofing rejected") &&
           check(!substituted_requester_result.has_value() &&
                     substituted_requester_result.error() == privilege::Error::denied,
                 "unenrolled requester identity rejected") &&
           check(!remote_result.has_value() && remote_result.error() == privilege::Error::denied,
                 "remote scope rejected") &&
           check(!scoped_local_result.has_value() &&
                     scoped_local_result.error() == privilege::Error::denied,
                 "scoped local classification rejected");
}

[[nodiscard]] auto rereads_replaced_owner_and_transitioned_outcome() -> bool {
    auto kernel = peer();
    if (!kernel.has_value()) {
        return false;
    }
    auto policy = policy_for(kernel->process().uid);
    if (!policy.has_value()) {
        return false;
    }
    FixtureRecords records;
    const auto first_owner = owner_for(*kernel);
    records.record = privilege::DurableOwnedOutcome{
        .owner = first_owner,
        .execution = {.request_id = request_id(std::byte{5}), .outcome = privilege::Unknown{}},
    };
    FixtureClassifier classifier;
    privilege::StatusOwnerAuthorityAdapter adapter{records, *policy, classifier};
    const auto prepared = adapter.verify_owner_and_read_outcome(*kernel, request_id(std::byte{5}));
    auto replacement = owner_for(*kernel);
    replacement.scope_id = request_id(std::byte{6});
    records.record = privilege::DurableOwnedOutcome{
        .owner = replacement,
        .execution =
            {
                .request_id = request_id(std::byte{5}),
                .outcome = privilege::Finished{privilege::Exited{.status = 23}},
            },
    };
    const auto finished = adapter.verify_owner_and_read_outcome(*kernel, request_id(std::byte{5}));
    const auto *const terminal =
        finished.has_value() ? std::get_if<privilege::Finished>(&finished->execution.outcome)
                             : nullptr;
    const auto *const exited =
        terminal == nullptr ? nullptr : std::get_if<privilege::Exited>(&terminal->termination());
    return check(prepared.has_value() &&
                     std::holds_alternative<privilege::Unknown>(prepared->execution.outcome),
                 "prepared remains unknown") &&
           check(finished.has_value() &&
                     finished->owner.scope_id.value == replacement.scope_id.value,
                 "adapter does not retain replaced owner") &&
           check(exited != nullptr && exited->status == 23, "terminal transition is truthful") &&
           check(records.reads == 2U, "every status answer reads the durable source");
}

} // namespace

auto main() -> int {
    return accepts_same_uid_later_peer_and_returns_exact_outcome() &&
                   rejects_caller_spoofing_and_nonlocal_classification() &&
                   rereads_replaced_owner_and_transitioned_outcome()
               ? 0
               : 1;
}
