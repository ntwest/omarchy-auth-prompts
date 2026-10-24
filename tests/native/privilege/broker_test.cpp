#include "broker.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>
#include <system_error>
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

[[nodiscard]] auto route_id(const std::byte value) -> privilege::RouteId {
    privilege::RouteId result;
    result.value.front() = value;
    return result;
}

[[nodiscard]] auto key(const char *value) -> privilege::HardwareKeyFingerprint {
    return {.value = bytes(value)};
}

[[nodiscard]] auto identity(const char *value) -> privilege::MachineIdentity {
    return {.pinned_key = bytes(value)};
}

[[nodiscard]] auto enrollment(const std::byte identifier) -> privilege::RouteEnrollment {
    const auto selected_key = key("SHA256:fixture-0406");
    return {
        .route =
            {
                .id = route_id(identifier),
                .profile = {.value = bytes("profile-v1")},
                .requester = identity("requester-host"),
                .target = identity("target-host"),
                .seat = identity("seat-host"),
                .selected_key = selected_key,
                .policy_generation = 1U,
                .remaining_lifetime = std::chrono::seconds{600},
            },
        .requester_broker = identity("requester-broker"),
        .target_broker = identity("target-broker"),
        .seat_broker = identity("seat-broker"),
        .allowed_keys = {selected_key, key("SHA256:fixture-0407")},
        .caller_uids = {1'000U},
        .administrator_uids = {1'000U},
    };
}

[[nodiscard]] auto configuration() -> privilege::RootPolicyConfiguration {
    privilege::RootPolicyConfiguration result;
    result.boot_identity = {.value = bytes("boot-identity")};
    result.profile = {.value = bytes("profile-v1")};
    result.policy_generation = 1U;
    result.routes = {enrollment(std::byte{0x01}), enrollment(std::byte{0x02})};
    return result;
}

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto policy_accepts_enrolled_routes() -> bool {
    auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "valid root policy accepted");
    }
    const auto *first = policy->find_route(route_id(std::byte{0x01}));
    const auto *missing = policy->find_route(route_id(std::byte{0x0F}));
    return check(first != nullptr, "route lookup") &&
           check(missing == nullptr, "unknown route refused") &&
           check(privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:fixture-0406")),
                 "enrolled 0406 admitted") &&
           check(privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:fixture-0407")),
                 "enrolled 0407 admitted") &&
           check(!privilege::route_enrollment_allows(*first, 1'001U, key("SHA256:fixture-0406")),
                 "caller UID cannot be supplied") &&
           check(!privilege::route_enrollment_allows(*first, 1'000U, key("SHA256:untrusted")),
                 "key cannot be substituted");
}

[[nodiscard]] auto policy_refuses_invalid_enrollment() -> bool {
    auto duplicate = configuration();
    duplicate.routes[1].route.id = duplicate.routes[0].route.id;
    auto excess_route_lifetime = configuration();
    excess_route_lifetime.routes[0].route.remaining_lifetime = std::chrono::hours{25};
    auto missing_key = configuration();
    missing_key.routes[0].allowed_keys.clear();
    auto mismatched_profile = configuration();
    mismatched_profile.routes[0].route.profile.value = bytes("another-profile");
    auto excessive_pending = configuration();
    excessive_pending.limits.maximum_pending_jobs_per_uid =
        privilege::Limits::maximum_pending_jobs_per_uid + 1U;
    return check(!privilege::RootPolicy::create(std::move(duplicate)).has_value(),
                 "duplicate route IDs refused") &&
           check(!privilege::RootPolicy::create(std::move(excess_route_lifetime)).has_value(),
                 "route lifetime cap enforced") &&
           check(!privilege::RootPolicy::create(std::move(missing_key)).has_value(),
                 "route without enrolled keys refused") &&
           check(!privilege::RootPolicy::create(std::move(mismatched_profile)).has_value(),
                 "route profile replacement refused") &&
           check(!privilege::RootPolicy::create(std::move(excessive_pending)).has_value(),
                 "pending cap enforced");
}

[[nodiscard]] auto request_operation_is_closed() -> bool {
    const privilege::Request matching{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{600},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    const privilege::Request mismatched{
        .operation = privilege::BrokerOperation::approve,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x01}),
                .requested_lifetime = std::chrono::seconds{600},
                .selected_key = key("SHA256:fixture-0406"),
            },
    };
    return check(privilege::request_payload_matches_operation(matching),
                 "matching typed operation accepted") &&
           check(!privilege::request_payload_matches_operation(mismatched),
                 "arbitrary operation/payload pairing refused");
}

[[nodiscard]] auto policy_text() -> privilege::Bytes {
    return bytes(
        R"json({"version":1,"boot_identity":"boot","profile":"profile-v1","policy_generation":1,"limits":{"maximum_route_seconds":600,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[{"id":"01000000000000000000000000000000","requester":"requester-host","target":"target-host","seat":"seat-host","requester_broker":"requester-broker","target_broker":"target-broker","seat_broker":"seat-broker","selected_key":"SHA256:fixture-0406","allowed_keys":["SHA256:fixture-0406","SHA256:fixture-0407"],"caller_uids":[1000],"administrator_uids":[1000],"route_seconds":600}]})json");
}

[[nodiscard]] auto policy_parser_and_secure_file_admission() -> bool {
    const auto parsed = privilege::parse_root_policy_document(policy_text());
    const auto duplicate = privilege::parse_root_policy_document(
        bytes(R"json({"version":1,"version":1,"boot_identity":"boot"})json"));
    const auto template_policy =
        privilege::parse_root_policy_document(bytes(R"json({"version":1,"note":"template"})json"));
    const auto unknown_field =
        privilege::parse_root_policy_document(bytes(R"json({"version":1,"unexpected":1})json"));
    const auto excessive_duration = privilege::parse_root_policy_document(bytes(
        R"json({"version":1,"boot_identity":"boot","profile":"profile-v1","policy_generation":1,"limits":{"maximum_route_seconds":999999999999999999999,"maximum_approval_seconds":120,"maximum_pending_jobs_per_uid":16,"maximum_active_routes_per_uid":8},"routes":[]})json"));
    const std::filesystem::path fixture = "/tmp/omarchy-privilege-policy-untrusted.json";
    {
        std::ofstream output{fixture};
        output << R"json({"version":1})json";
    }
    const auto untrusted = privilege::RootPolicy::load_root_owned(fixture);
    std::error_code remove_error;
    std::filesystem::remove(fixture, remove_error);
    return check(parsed.has_value(), "explicit enrolled policy parses") &&
           check(!duplicate.has_value(), "duplicate policy field refused") &&
           check(!template_policy.has_value(), "template policy refused") &&
           check(!unknown_field.has_value(), "unknown policy field refused") &&
           check(!excessive_duration.has_value(), "raw duration cap enforced before conversion") &&
           check(!untrusted.has_value(), "non-root policy file refused");
}

[[nodiscard]] auto origin_and_commit_ordering() -> bool {
    const auto policy = privilege::RootPolicy::create(configuration());
    if (!policy.has_value()) {
        return check(false, "policy for origin test");
    }
    const auto *route = policy->find_route(route_id(std::byte{0x01}));
    if (route == nullptr) {
        return check(false, "route for origin test");
    }
    privilege::OriginAttestation forged;
    forged.route_id = route->route.id;
    forged.requester_caller = {.uid = 1'000U, .pid = 1, .start_identity = 1U};
    forged.invocation_digest = {.value = bytes("digest")};
    forged.requester_broker = identity("untrusted-broker");
    forged.signature = bytes("forged");
    privilege::CommitmentSequencer sequencer;
    const privilege::RequestId cancelled{};
    auto committed_id = cancelled;
    committed_id.value.front() = std::byte{1};
    const auto prepared_cancelled = sequencer.prepare(cancelled);
    const auto cancelled_result = sequencer.observe(cancelled, privilege::TargetEvent::seat_locked);
    const auto cancelled_commit = sequencer.commit(cancelled);
    const auto prepared_committed = sequencer.prepare(committed_id);
    const auto committed_result = sequencer.commit(committed_id);
    const auto late_cancel =
        sequencer.observe(committed_id, privilege::TargetEvent::transport_lost);
    const privilege::Nonce nonce;
    const privilege::ChallengeDigest digest{.value = bytes("digest")};
    auto unauthorized = forged;
    unauthorized.requester_broker = route->requester_broker;
    unauthorized.requester_caller.uid = 1'001U;
    return check(!privilege::verify_origin_attestation(forged, *route, nonce, digest).has_value(),
                 "untrusted origin broker refused before signature helper") &&
           check(!privilege::verify_origin_attestation(unauthorized, *route, nonce, digest)
                      .has_value(),
                 "signed but unauthorized caller refused before helper") &&
           check(prepared_cancelled.has_value(), "pending request created") &&
           check(cancelled_result.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(cancelled_result->outcome),
                 "target-observed precommit event records not-started") &&
           check(cancelled_commit.has_value() &&
                     std::holds_alternative<privilege::NotStarted>(cancelled_commit->outcome),
                 "processed event wins over later commit") &&
           check(prepared_committed.has_value() && committed_result.has_value() &&
                     std::holds_alternative<privilege::Committed>(committed_result->outcome),
                 "commit records possible execution") &&
           check(late_cancel.has_value() &&
                     std::holds_alternative<privilege::Committed>(late_cancel->outcome),
                 "postcommit event never promises nonexecution");
}
} // namespace

auto main() -> int {
    return policy_accepts_enrolled_routes() && policy_refuses_invalid_enrollment() &&
                   request_operation_is_closed() && policy_parser_and_secure_file_admission() &&
                   origin_and_commit_ordering()
               ? 0
               : 1;
}
