#include "launcher.hpp"
#include "origin_preflight.hpp"
#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace omarchy::privilege {
class DirectQueuedPrecommitWatch;
}

using ThrowingObserver = std::function<void(const privilege::HeldProcessPair &)>;
static_assert(!std::is_invocable_v<decltype(&privilege::Launcher::commit_job),
                                   privilege::Launcher &, privilege::OwnedJob &,
                                   const privilege::ApprovalReceipt &, ThrowingObserver>);

template <typename T>
concept PublicCommitNoticeSender =
    requires(T &handoff, const privilege::RequestId &job) { handoff.send_committed(job); };
static_assert(!PublicCommitNoticeSender<privilege::ProcessHandoff>);
static_assert(std::is_trivially_copyable_v<privilege::DurableCommitNotice>);

template <typename Sources>
concept DirectQueuedWatchSources = requires(const int seat_lock_eventfd, const int root_transport,
                                            privilege::DirectQueuedPrecommitWatch &&watch) {
    {
        Sources::create(seat_lock_eventfd, root_transport, std::move(watch))
    } -> std::same_as<privilege::Result<Sources>>;
};

template <typename T>
concept SplitCommitLauncher =
    requires(T &launcher, privilege::OwnedJob &job, const privilege::ApprovalReceipt &receipt) {
        {
            launcher.begin_commit(job, receipt)
        } -> std::same_as<privilege::Result<privilege::ExecutionResult>>;
        {
            launcher.poll_committed_job(job)
        } -> std::same_as<privilege::Result<std::optional<privilege::ExecutionResult>>>;
    };

static_assert(SplitCommitLauncher<privilege::Launcher>);

template <typename T>
concept LegacyLauncherCreation =
    requires(const privilege::AuthorityInstance &instance, const privilege::Route &route,
             privilege::OutcomeStore &outcomes, const std::filesystem::path &enrollment) {
        T::create(instance, route, outcomes, enrollment);
    };

template <typename T>
concept EnrolledBrokerLauncherCreation =
    requires(const privilege::AuthorityInstance &instance, const privilege::Route &route,
             const privilege::MachineIdentity &requester_broker, privilege::OutcomeStore &outcomes,
             const std::filesystem::path &enrollment) {
        T::create(instance, route, requester_broker, outcomes, enrollment);
    };

static_assert(!LegacyLauncherCreation<privilege::Launcher>);
static_assert(EnrolledBrokerLauncherCreation<privilege::Launcher>);
static_assert(requires(const privilege::ChallengeV2 &challenge, const privilege::Approval &approval,
                       const privilege::Route &route, const privilege::ByteView key,
                       const std::chrono::steady_clock::time_point deadline) {
    privilege::OfflineApprovalVerifier::verify(challenge, approval, key, route, deadline);
});

template <typename T>
concept V2OnwardLauncher =
    requires(T &launcher, const privilege::Invocation &invocation, const privilege::Scope &scope,
             const privilege::VerifiedOriginPreflight &preflight,
             const privilege::VerifiedRuntimeEligibility *eligibility,
             const privilege::OnwardKeyChoice &keys, const privilege::RequestId &request_id) {
        launcher.prepare_onward_job(invocation, scope, preflight, eligibility, keys);
        launcher.approval_challenge_v2(request_id);
        launcher.origin_proof_sidecar(request_id);
    };

static_assert(V2OnwardLauncher<privilege::Launcher>);

// Onward preparation takes the whole key choice. A bare key would skip the v4 decision.
template <typename T>
concept BareKeyOnwardLauncher =
    requires(T &launcher, const privilege::Invocation &invocation, const privilege::Scope &scope,
             const privilege::VerifiedOriginPreflight &preflight,
             const privilege::VerifiedRuntimeEligibility *eligibility,
             const privilege::HardwareKeyFingerprint &selected_key) {
        launcher.prepare_onward_job(invocation, scope, preflight, eligibility, selected_key);
    };

static_assert(!BareKeyOnwardLauncher<privilege::Launcher>);

// Production preparation takes the key of the route lease explicitly. A call that leaves the key
// out would fall back to the route default, so none may compile.
template <typename T>
concept ImplicitKeyOnwardLauncher =
    requires(T &launcher, const privilege::Invocation &invocation, const privilege::Scope &scope,
             const privilege::VerifiedOriginPreflight &preflight,
             const privilege::VerifiedRuntimeEligibility *eligibility) {
        launcher.prepare_onward_job(invocation, scope, preflight, eligibility);
    };

template <typename T>
concept ImplicitKeyOwnedLauncher =
    requires(T &launcher, const privilege::Invocation &invocation, const privilege::Scope &scope,
             const privilege::RequestId &request_id, const privilege::VerifiedRequestOwner &owner) {
        launcher.prepare_job(invocation, scope, owner);
        launcher.prepare_job(invocation, scope, request_id, owner);
    };

template <typename T>
concept ExplicitKeyOwnedLauncher =
    requires(T &launcher, const privilege::Invocation &invocation, const privilege::Scope &scope,
             const privilege::RequestId &request_id, const privilege::VerifiedRequestOwner &owner,
             const privilege::HardwareKeyFingerprint &selected_key) {
        {
            launcher.prepare_job(invocation, scope, owner, selected_key)
        } -> std::same_as<privilege::Result<privilege::OwnedJob>>;
        {
            launcher.prepare_job(invocation, scope, request_id, owner, selected_key)
        } -> std::same_as<privilege::Result<privilege::OwnedJob>>;
    };

static_assert(!ImplicitKeyOnwardLauncher<privilege::Launcher>);
static_assert(!ImplicitKeyOwnedLauncher<privilege::Launcher>);
static_assert(ExplicitKeyOwnedLauncher<privilege::Launcher>);
static_assert(!std::is_aggregate_v<privilege::VerifiedOriginPreflight>);
static_assert(!std::is_default_constructible_v<privilege::VerifiedOriginPreflight>);

namespace {
auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

auto bytes(const char *text) -> privilege::Bytes {
    privilege::Bytes result;
    while (*text != '\0') {
        result.push_back(static_cast<std::byte>(*text));
        ++text;
    }
    return result;
}

auto valid_invocation() -> privilege::Invocation {
    privilege::Invocation invocation;
    invocation.argv = {bytes("/usr/bin/id"), bytes("-u")};
    invocation.executable.path = bytes("/usr/bin/id");
    invocation.working_directory = bytes("/");
    invocation.environment_policy.digest.assign(32U, std::byte{0x42});
    invocation.output_recipient.machine.pinned_key = bytes("fixture-key");
    invocation.output_recipient.uid = 1000U;
    return invocation;
}

auto synthetic_sk_blob() -> privilege::Bytes {
    constexpr std::string_view hex =
        "0000001a736b2d7373682d65643235353139406f70656e7373682e636f6d00000020"
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "000000077373683a6e7477";
    const auto nibble = [](const char digit) -> unsigned int {
        if (digit >= '0' && digit <= '9') {
            return static_cast<unsigned int>(digit - '0');
        }
        return static_cast<unsigned int>(digit - 'a' + 10);
    };
    privilege::Bytes result;
    result.reserve(hex.size() / 2U);
    for (std::size_t index{}; index < hex.size(); index += 2U) {
        result.push_back(
            static_cast<std::byte>((nibble(hex[index]) << 4U) | nibble(hex[index + 1U])));
    }
    return result;
}

auto wire_challenge() -> privilege::Challenge {
    privilege::Challenge result;
    result.protocol_version = 1U;
    result.purpose = privilege::SignedPurpose::approval;
    result.caller = {.uid = 1000U, .pid = 100, .start_identity = 1U};
    result.approval_deadline = std::chrono::seconds{120};
    result.broker_boot_identity.value = bytes("boot");
    result.requester.pinned_key = bytes("requester");
    result.target.pinned_key = bytes("target");
    result.seat.pinned_key = bytes("seat");
    result.administrator_policy.digest = bytes("1000");
    result.invocation = valid_invocation();
    result.invocation.executable.file_identity = bytes("1:2:3");
    return result;
}

auto wire_challenge_v2() -> privilege::ChallengeV2 {
    privilege::ChallengeV2 result;
    result.protocol_version = 2U;
    result.purpose = privilege::SignedPurpose::challenge_v2;
    result.request_id.value[0] = std::byte{1};
    result.target_nonce.value[0] = std::byte{2};
    result.route_id.value[0] = std::byte{3};
    result.policy_generation = 1U;
    result.attested_original_caller = {.uid = 1000U, .pid = 100, .start_identity = 1U};
    result.approval_deadline = std::chrono::seconds{120};
    result.broker_boot_identity.value = bytes("boot");
    result.requester.pinned_key = bytes("requester");
    result.target.pinned_key = bytes("target");
    result.seat.pinned_key = bytes("seat");
    result.selected_key.value = bytes("SHA256:fixture");
    result.administrator_policy.digest = bytes("1000");
    result.origin_proof_binding.value.assign(32U, std::byte{0x24});
    result.invocation = valid_invocation();
    result.invocation.executable.file_identity = bytes("1:2:3");
    return result;
}

auto v2_verifier_boundary_test() -> bool {
    const auto challenge = wire_challenge_v2();
    const auto expected = privilege::approval_record_v2_for_challenge(challenge);
    const privilege::Route route{
        .id = challenge.route_id,
        .profile = {.value = bytes("fixture-profile")},
        .requester = challenge.requester,
        .target = challenge.target,
        .seat = challenge.seat,
        .selected_key = challenge.selected_key,
        .policy_generation = challenge.policy_generation,
    };
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{1};
    privilege::Approval legacy_approval{};
    legacy_approval.protocol_version = 1U;
    legacy_approval.purpose = privilege::SignedPurpose::approval;
    const bool v1_refused =
        !privilege::OfflineApprovalVerifier::verify(challenge, legacy_approval, {}, route, deadline)
             .has_value();
    privilege::Approval v2_approval{};
    v2_approval.protocol_version = 2U;
    v2_approval.purpose = privilege::SignedPurpose::approval_v2;
    v2_approval.request_id = challenge.request_id;
    v2_approval.route_id = challenge.route_id;
    v2_approval.nonce = challenge.target_nonce;
    v2_approval.selected_key = challenge.selected_key;
    v2_approval.user_present = true;
    v2_approval.user_verified = true;
    if (!expected.has_value()) {
        return check(false, "PAP2 record encodes from a valid V2 challenge");
    }
    v2_approval.challenge_digest = expected->challenge_digest;
    const bool missing_signature_refused =
        !privilege::OfflineApprovalVerifier::verify(challenge, v2_approval, {}, route, deadline)
             .has_value();
    v2_approval.signature = bytes("not-a-signature");
    v2_approval.user_verified = false;
    const bool missing_uv_refused =
        !privilege::OfflineApprovalVerifier::verify(challenge, v2_approval, {}, route, deadline)
             .has_value();
    return check(v1_refused, "V1 approval cannot pass V2 verifier") &&
           check(missing_signature_refused, "unsigned PAP2 approval refused") &&
           check(missing_uv_refused, "PAP2 approval without UV refused");
}

auto helper_response_fixtures_accept_both_approval_versions() -> bool;

auto approval_verifier_boundary_tests() -> bool {
    const privilege::Challenge unsigned_challenge{};
    const privilege::Route unsigned_route{};
    const privilege::Approval no_approval{};
    const auto unsigned_receipt = privilege::OfflineApprovalVerifier::verify(
        unsigned_challenge, no_approval, {}, unsigned_route, std::chrono::steady_clock::now());
    return check(!unsigned_receipt.has_value(), "unsigned approval rejected") &&
           v2_verifier_boundary_test() && helper_response_fixtures_accept_both_approval_versions();
}

auto helper_response_fixtures_accept_both_approval_versions() -> bool {
    const auto key = bytes("fixture-key");
    const auto frame = bytes("PAP2-record");
    const auto response = [key, frame](const std::byte purpose) {
        privilege::Bytes result{
            std::byte{'P'}, std::byte{'V'},
            std::byte{'F'}, std::byte{'Y'},
            std::byte{1},   purpose,
            std::byte{},    std::byte{},
            std::byte{},    static_cast<std::byte>(key.size()),
        };
        result.insert(result.end(), key.begin(), key.end());
        result.insert(result.end(), {
                                        std::byte{},
                                        std::byte{},
                                        std::byte{},
                                        static_cast<std::byte>(frame.size()),
                                    });
        result.insert(result.end(), frame.begin(), frame.end());
        return result;
    };
    return check(privilege::OfflineApprovalVerifier::helper_response_matches_for_test(
                     response(std::byte{4}), key, frame, std::byte{4}),
                 "PVFY approval response accepted") &&
           check(privilege::OfflineApprovalVerifier::helper_response_matches_for_test(
                     response(std::byte{7}), key, frame, std::byte{7}),
                 "PVFY approval-v2 response accepted") &&
           check(!privilege::OfflineApprovalVerifier::helper_response_matches_for_test(
                     response(std::byte{4}), key, frame, std::byte{7}),
                 "PVFY purpose cannot cross approval versions");
}

auto fingerprint_wire_test() -> bool {
    bool valid = true;
    const auto blob = synthetic_sk_blob();
    auto wire = wire_challenge();
    wire.selected_key.value = blob;
    valid = check(!privilege::encode_challenge(wire).has_value(),
                  "binary public blob cannot be a Challenge field") &&
            valid;
    const auto fingerprint = privilege::fingerprint_public_key_blob(blob);
    valid =
        check(fingerprint.has_value() &&
                  fingerprint->value == bytes("SHA256:c5xuPELJWLQ3sbrgTGLFLQ+mbZGgomY1mIIGeeSax78"),
              "canonical synthetic SK fingerprint") &&
        valid;
    if (fingerprint.has_value()) {
        wire.selected_key = *fingerprint;
        valid = check(privilege::encode_challenge(wire).has_value(),
                      "fingerprint Challenge encoding") &&
                valid;
        valid = check(privilege::public_key_matches_fingerprint(blob, *fingerprint) &&
                          !privilege::public_key_matches_fingerprint(
                              blob, {.value = bytes("SHA256:wrong")}),
                      "wrong enrolled fingerprint refused") &&
                valid;
    }
    const auto trusted = privilege::measure_executable_identity(
        bytes("/usr/bin/id"), static_cast<privilege::UserId>(::getuid()));
    if (trusted.has_value() && fingerprint.has_value()) {
        valid = check(std::ranges::find(trusted->file_identity, std::byte{}) ==
                          trusted->file_identity.end(),
                      "executable identity contains no wire NUL") &&
                valid;
        wire.invocation.executable.file_identity = trusted->file_identity;
        valid = check(privilege::encode_challenge(wire).has_value(),
                      "measured executable identity encodes in Challenge") &&
                valid;
    }
    const privilege::BootIdentity raw_boot{
        .value =
            {
                std::byte{0x00}, std::byte{0xff}, std::byte{0x80}, std::byte{0x01}, std::byte{0x02},
                std::byte{0x03}, std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07},
                std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b}, std::byte{0x0c},
                std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
                std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16},
                std::byte{0x17}, std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b},
                std::byte{0x1c}, std::byte{0x1d},
            },
    };
    wire.broker_boot_identity = raw_boot;
    valid = check(!privilege::encode_challenge(wire).has_value(),
                  "raw boot digest cannot be a Challenge field") &&
            valid;
    const auto wire_boot = privilege::canonical_wire_boot_identity(raw_boot);
    valid = check(wire_boot.has_value(), "canonical boot digest exists") && valid;
    if (wire_boot.has_value()) {
        auto v2 = wire_challenge_v2();
        v2.broker_boot_identity = *wire_boot;
        valid = check(wire_boot->value == raw_boot.value &&
                          privilege::encode_challenge_v2(v2).has_value(),
                      "canonical raw boot digest encodes in ChallengeV2") &&
                valid;
    }
    wire.broker_boot_identity.value =
        bytes("0000000000000000000000000000000000000000000000000000000000000000");
    valid = check(privilege::encode_challenge(wire).has_value(), "V1 boot identity remains text") &&
            valid;
    return valid;
}

auto process_handoff_test() -> bool {
    bool valid = check(!privilege::ProcessHandoff::create(-1).has_value(),
                       "invalid process handoff descriptor refused");
    std::array<int, 2> pipe_descriptors{};
    if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        return false;
    }
    valid = check(!privilege::ProcessHandoff::create(pipe_descriptors[0]).has_value(),
                  "pipe cannot be process handoff") &&
            valid;
    (void)::close(pipe_descriptors[0]);
    (void)::close(pipe_descriptors[1]);
    std::array<int, 2> sockets{};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    auto handoff = privilege::ProcessHandoff::create(sockets[0]);
    (void)::close(sockets[0]);
    (void)::close(sockets[1]);
    valid = check(handoff.has_value(), "connected seqpacket handoff accepted") && valid;
    const int pidfd = static_cast<int>(::syscall(SYS_pidfd_open, ::getpid(), 0U));
    const privilege::ProcessIdentity self{
        .uid = static_cast<privilege::UserId>(::getuid()),
        .pid = static_cast<privilege::ProcessId>(::getpid()),
        .start_identity = 1U,
    };
    const privilege::HeldProcessPair pair{
        .parent = self,
        .child = self,
        .parent_pidfd = pidfd,
        .child_pidfd = pidfd,
    };
    const privilege::RequestId job{};
    valid = check(pidfd >= 0 && handoff.has_value() && !handoff->send(job, pair),
                  "closed peer refuses handoff") &&
            valid;
    if (pidfd >= 0) {
        (void)::close(pidfd);
    }
    return valid;
}

auto precommit_sources_test() -> bool {
    const int seat = ::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
    std::array<int, 2> transport{};
    if (seat < 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, transport.data()) != 0) {
        if (seat >= 0) {
            (void)::close(seat);
        }
        return false;
    }
    auto sources = privilege::PrecommitSources::create(seat, transport[0]);
    bool valid = check(sources.has_value() && sources->live(), "live seat and transport admitted");
    valid = check(!privilege::PrecommitSources::create(STDIN_FILENO, transport[0]).has_value(),
                  "non-eventfd seat refused") &&
            valid;
    const std::uint64_t locked = 1U;
    valid = check(std::cmp_equal(::write(seat, &locked, sizeof(locked)), sizeof(locked)),
                  "seat lock signaled") &&
            valid;
    valid = check(sources.has_value() && !sources->live(), "seat lock closes precommit window") &&
            valid;
    valid = check(!privilege::PrecommitSources::create(seat, transport[0]).has_value(),
                  "already locked seat cannot bind") &&
            valid;
    (void)::close(seat);
    (void)::close(transport[0]);
    (void)::close(transport[1]);

    const int fresh_seat = ::eventfd(0U, EFD_CLOEXEC | EFD_NONBLOCK);
    std::array<int, 2> disconnected{};
    if (fresh_seat < 0 ||
        ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, disconnected.data()) != 0) {
        if (fresh_seat >= 0) {
            (void)::close(fresh_seat);
        }
        return false;
    }
    auto transport_sources = privilege::PrecommitSources::create(fresh_seat, disconnected[0]);
    valid =
        check(transport_sources.has_value() && transport_sources->live(), "fresh transport live") &&
        valid;
    (void)::close(disconnected[1]);
    valid = check(transport_sources.has_value() && !transport_sources->live(),
                  "peer disconnect closes precommit window") &&
            valid;
    valid = check(!privilege::PrecommitSources::create(fresh_seat, disconnected[0]).has_value(),
                  "disconnected peer cannot bind") &&
            valid;
    (void)::close(disconnected[0]);
    (void)::close(fresh_seat);
    return valid;
}

auto direct_queued_watch_api_test() -> bool {
    // Typed API RED only: no root capability or OutcomeStore is fabricated here. The later
    // sealed-watch fixtures must use real kernel FDs and remain responsible for loss behavior.
    return check(DirectQueuedWatchSources<privilege::PrecommitSources>,
                 "RED: PrecommitSources must retain a sealed direct queued watch");
}

auto job_key_decisions_test() -> bool {
    const privilege::HardwareKeyFingerprint default_key{.value = bytes("SHA256:fixture-0407")};
    const privilege::HardwareKeyFingerprint other_key{.value = bytes("SHA256:fixture-0406")};
    const privilege::HardwareKeyFingerprint empty_key{};

    privilege::Challenge v1;
    v1.selected_key = other_key;
    privilege::ChallengeV2 v2_value;
    v2_value.selected_key = other_key;
    const std::optional<privilege::ChallengeV2> v2{v2_value};
    const std::optional<privilege::ChallengeV2> no_v2;
    // A V2 job keeps the V1 member at its default, so the V2 key alone must decide.
    const privilege::Challenge unused_v1;

    privilege::Challenge default_v1;
    default_v1.selected_key = default_key;

    return check(privilege::job_key_is_usable(other_key), "non-default job key is usable") &&
           check(!privilege::job_key_is_usable(empty_key), "empty job key is refused") &&
           check(&privilege::job_challenge_key(v1, no_v2) == &v1.selected_key,
                 "V1 job takes the V1 challenge key") &&
           check(&privilege::job_challenge_key(unused_v1, v2) == &v2->selected_key,
                 "V2 job takes the V2 challenge key") &&
           check(privilege::receipt_key_matches_job(other_key, v1, no_v2),
                 "V1 receipt for the job's non-default key is accepted") &&
           check(privilege::receipt_key_matches_job(other_key, unused_v1, v2),
                 "V2 receipt for the job's non-default key is accepted") &&
           check(!privilege::receipt_key_matches_job(default_key, v1, no_v2),
                 "V1 default-key receipt on a non-default job is refused") &&
           check(!privilege::receipt_key_matches_job(default_key, unused_v1, v2),
                 "V2 default-key receipt on a non-default job is refused") &&
           check(privilege::receipt_key_matches_job(default_key, default_v1, no_v2),
                 "default-key job still accepts the default-key receipt") &&
           check(!privilege::receipt_key_matches_job(other_key, default_v1, no_v2),
                 "default-key job refuses the other key's receipt") &&
           check(!privilege::receipt_key_matches_job(empty_key, unused_v1, no_v2),
                 "empty receipt key never matches an empty job key") &&
           check(!privilege::receipt_key_matches_job(other_key, unused_v1, no_v2),
                 "job without a key refuses every receipt");
}

auto onward_key(const char *value) -> privilege::HardwareKeyFingerprint {
    return {.value = bytes(value)};
}

// The fields prepare_onward_job sets before the key choice is applied, with the lease key as the
// v2 selected key, exactly as the launcher built every onward challenge before key choice.
auto prepared_onward_fixture(const privilege::HardwareKeyFingerprint &lease_key)
    -> privilege::ChallengeV2 {
    auto challenge = wire_challenge_v2();
    challenge.selected_key = lease_key;
    return challenge;
}

auto from_hex(const std::string_view hex) -> privilege::Bytes {
    const auto nibble = [](const char digit) -> unsigned int {
        if (digit >= '0' && digit <= '9') {
            return static_cast<unsigned int>(digit - '0');
        }
        return static_cast<unsigned int>(digit - 'a' + 10);
    };
    privilege::Bytes result;
    result.reserve(hex.size() / 2U);
    for (std::size_t index{}; index + 1U < hex.size(); index += 2U) {
        result.push_back(
            static_cast<std::byte>((nibble(hex[index]) << 4U) | nibble(hex[index + 1U])));
    }
    return result;
}

// The exact CHG2 frame base 0764ea6 encoded for prepared_onward_fixture with lease key 0407,
// captured by building that commit's protocol.cpp. A change to the v2 key fields or the v2
// encoder changes these bytes.
constexpr std::string_view pre_key_choice_v2_frame =
    "0000013d000000020601000000000000000000000000000000020000000000000000000000000000"
    "000000000000000000000000000000000000000004626f6f74000000000000000103000000000000"
    "0000000000000000000000001bf08eb0000000000972657175657374657200000006746172676574"
    "0000000473656174000003e800000064000000000000000100000000000000135348413235363a66"
    "6978747572652d303430370000000431303030242424242424242424242424242424242424242424"
    "2424242424242424242424000000020000000b2f7573722f62696e2f6964000000022d750000000b"
    "2f7573722f62696e2f696400000005313a323a33000000012f000000204242424242424242424242"
    "424242424242424242424242424242424242424242000000000b666978747572652d6b6579000003"
    "e8";

auto flag_off_prepares_v2_exactly_as_before() -> bool {
    const auto lease_key = onward_key("SHA256:fixture-0407");
    const auto expected = from_hex(pre_key_choice_v2_frame);
    auto challenge = prepared_onward_fixture(lease_key);
    const auto applied =
        privilege::set_onward_challenge_keys(challenge, {.hint = lease_key, .allowed = {}});
    const auto after = privilege::encode_challenge_v2(challenge);
    return check(expected.size() == 321U && applied.has_value() && after.has_value() &&
                     *after == expected && challenge.protocol_version == 2U &&
                     challenge.purpose == privilege::SignedPurpose::challenge_v2 &&
                     challenge.selected_key.value == lease_key.value &&
                     challenge.allowed_keys.empty() && challenge.hint_key.value.empty(),
                 "flag off prepares the v2 challenge bytes exactly as before");
}

auto onward_v4_challenge_test() -> bool {
    const auto first = onward_key("SHA256:fixture-0406");
    const auto second = onward_key("SHA256:fixture-0407");
    auto challenge = prepared_onward_fixture(second);
    const auto applied = privilege::set_onward_challenge_keys(
        challenge, {.hint = second, .allowed = {first, second}});
    const auto encoded = privilege::encode_challenge_v2(challenge);
    const auto decoded =
        encoded.has_value()
            ? privilege::decode_challenge_v2(*encoded)
            : privilege::Result<privilege::ChallengeV2>{std::unexpected{privilege::Error::denied}};
    const bool v4 = applied.has_value() && challenge.protocol_version == 4U &&
                    challenge.purpose == privilege::SignedPurpose::challenge_v4 &&
                    privilege::is_challenge_v4(challenge) && challenge.selected_key.value.empty() &&
                    challenge.allowed_keys.size() == 2U &&
                    challenge.allowed_keys[0].value == first.value &&
                    challenge.allowed_keys[1].value == second.value &&
                    challenge.hint_key.value == second.value && decoded.has_value() &&
                    decoded->allowed_keys.size() == 2U && decoded->hint_key.value == second.value;

    auto single = prepared_onward_fixture(first);
    const auto single_applied =
        privilege::set_onward_challenge_keys(single, {.hint = first, .allowed = {first}});
    const bool selected_only =
        single_applied.has_value() && single.protocol_version == 4U &&
        single.allowed_keys.size() == 1U && single.allowed_keys.front().value == first.value &&
        single.hint_key.value == first.value && privilege::encode_challenge_v2(single).has_value();

    // A v4 job carries no selected key, so its empty selected key is never usable and never
    // matches a receipt. Its receipts match by membership in the listed keys instead.
    const privilege::Challenge unused_v1;
    const std::optional<privilege::ChallengeV2> v4_job{challenge};
    const bool empty_key_refused =
        !privilege::job_key_is_usable(challenge.selected_key) &&
        !privilege::receipt_key_matches_job(challenge.selected_key, unused_v1, v4_job);
    return check(v4, "flag on prepares a v4 challenge with the listed keys and the hint") &&
           check(selected_only, "a selected-only choice prepares a single-key v4 list") &&
           check(empty_key_refused, "v4 job's empty selected key never matches a receipt");
}

// A sorted pair of listed keys, each the fingerprint of its own public-key blob.
struct ListedKeyFixture final {
    privilege::Bytes first_blob;
    privilege::Bytes second_blob;
    privilege::Bytes outsider_blob;
    privilege::HardwareKeyFingerprint first;
    privilege::HardwareKeyFingerprint second;
    privilege::HardwareKeyFingerprint outsider;
};

auto listed_key_fixture() -> std::optional<ListedKeyFixture> {
    auto first_blob = bytes("fixture-public-key-0406");
    auto second_blob = bytes("fixture-public-key-0407");
    const auto outsider_blob = bytes("fixture-public-key-0408");
    auto first = privilege::fingerprint_public_key_blob(first_blob);
    auto second = privilege::fingerprint_public_key_blob(second_blob);
    const auto outsider = privilege::fingerprint_public_key_blob(outsider_blob);
    if (!first.has_value() || !second.has_value() || !outsider.has_value()) {
        return std::nullopt;
    }
    if (!std::ranges::lexicographical_compare(first->value, second->value)) {
        std::swap(first, second);
        std::swap(first_blob, second_blob);
    }
    return ListedKeyFixture{
        .first_blob = first_blob,
        .second_blob = second_blob,
        .outsider_blob = outsider_blob,
        .first = *first,
        .second = *second,
        .outsider = *outsider,
    };
}

auto listed_v4_challenge(const ListedKeyFixture &keys) -> privilege::ChallengeV2 {
    auto challenge = prepared_onward_fixture(keys.second);
    const auto applied = privilege::set_onward_challenge_keys(
        challenge, {.hint = keys.second, .allowed = {keys.first, keys.second}});
    if (!applied.has_value()) {
        return {};
    }
    return challenge;
}

auto route_for(const privilege::ChallengeV2 &challenge,
               const privilege::HardwareKeyFingerprint &key) -> privilege::Route {
    return {
        .id = challenge.route_id,
        .profile = {.value = bytes("fixture-profile")},
        .requester = challenge.requester,
        .target = challenge.target,
        .seat = challenge.seat,
        .selected_key = key,
        .policy_generation = challenge.policy_generation,
    };
}

// The approval a seat sends for a challenge signed with key, built the way the target wire
// decoder builds it from the hardware-signed record.
auto approval_for(const privilege::ChallengeV2 &challenge,
                  const privilege::HardwareKeyFingerprint &key) -> privilege::Approval {
    const auto record = privilege::approval_record_for_onward_challenge(challenge, key);
    privilege::Approval approval{};
    approval.protocol_version = challenge.protocol_version;
    approval.purpose = privilege::is_challenge_v4(challenge)
                           ? privilege::SignedPurpose::approval_v4
                           : privilege::SignedPurpose::approval_v2;
    approval.request_id = challenge.request_id;
    approval.route_id = challenge.route_id;
    approval.nonce = challenge.target_nonce;
    approval.selected_key = key;
    approval.challenge_digest =
        record.has_value() ? record->challenge_digest : privilege::ChallengeDigest{};
    approval.signature = bytes("fixture-signature");
    approval.user_present = true;
    approval.user_verified = true;
    return approval;
}

auto encoded_onward_record(const privilege::ChallengeV2 &challenge,
                           const privilege::HardwareKeyFingerprint &key)
    -> std::optional<privilege::Bytes> {
    const auto record = privilege::approval_record_for_onward_challenge(challenge, key);
    const auto encoded =
        record.has_value()
            ? privilege::encode_approval_record_v2(*record)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    return encoded.has_value() ? std::optional{*encoded} : std::nullopt;
}

auto v4_receipt_key_membership_and_held_record_per_listed_key(const ListedKeyFixture &keys)
    -> bool {
    const auto challenge = listed_v4_challenge(keys);
    const privilege::Challenge unused_v1;
    const std::optional<privilege::ChallengeV2> job{challenge};
    bool valid = check(privilege::is_challenge_v4(challenge), "listed v4 fixture prepares");
    for (const auto *const key : {&keys.first, &keys.second}) {
        const auto frame = privilege::approval_frame_for_job(unused_v1, job, *key);
        const auto expected = encoded_onward_record(challenge, *key);
        // receipt_key_equals_record_used_key: the key the launcher holds the receipt to is the
        // used key inside the hardware-signed PAP 0x04 record it commits.
        const auto decoded = frame.has_value()
                                 ? privilege::decode_approval_record_v2(*frame)
                                 : privilege::Result<privilege::ApprovalRecordV2>{
                                       std::unexpected{privilege::Error::invalid_input}};
        valid = check(privilege::receipt_key_matches_job(*key, unused_v1, job),
                      "v4 receipt from a listed key matches the job") &&
                check(frame.has_value() && expected.has_value() && *frame == *expected,
                      "v4 job holds the PAP 0x04 record bound to the receipt's key") &&
                check(frame.has_value() && frame->at(3U) == std::byte{4},
                      "v4 job's held record carries the PAP 0x04 magic") &&
                check(decoded.has_value() && decoded->protocol_version == 4U &&
                          decoded->selected_key.value == key->value,
                      "receipt key equals the committed record's used key") &&
                valid;
    }
    return valid;
}

auto v4_receipt_key_outside_list_refuses(const ListedKeyFixture &keys) -> bool {
    const auto challenge = listed_v4_challenge(keys);
    const privilege::Challenge unused_v1;
    const std::optional<privilege::ChallengeV2> job{challenge};
    const privilege::HardwareKeyFingerprint empty_key{};
    return check(!privilege::receipt_key_matches_job(keys.outsider, unused_v1, job),
                 "v4 receipt from an unlisted key does not match the job") &&
           check(!privilege::approval_frame_for_job(unused_v1, job, keys.outsider).has_value(),
                 "v4 job derives no record for an unlisted key") &&
           check(!privilege::receipt_key_matches_job(empty_key, unused_v1, job),
                 "v4 receipt with an empty key does not match the job") &&
           check(!privilege::approval_frame_for_job(unused_v1, job, empty_key).has_value(),
                 "v4 job derives no record for an empty key");
}

auto launcher_refuses_cross_version_and_replayed_records(const ListedKeyFixture &keys) -> bool {
    const auto v4 = listed_v4_challenge(keys);
    auto v2 = prepared_onward_fixture(keys.second);
    const privilege::Challenge unused_v1;
    const std::optional<privilege::ChallengeV2> v4_job{v4};
    const std::optional<privilege::ChallengeV2> v2_job{v2};
    const auto v4_frame = privilege::approval_frame_for_job(unused_v1, v4_job, keys.second);
    const auto v2_frame = privilege::approval_frame_for_job(unused_v1, v2_job, keys.second);
    const auto v2_expected = privilege::approval_record_v2_for_challenge(v2);
    const auto v2_expected_bytes =
        v2_expected.has_value()
            ? privilege::encode_approval_record_v2(*v2_expected)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    // A v2 job ignores the receipt key when it derives its record: the challenge fixes the key,
    // and receipt_key_matches_job refuses any other key before the record is compared.
    const auto v2_frame_other_key =
        privilege::approval_frame_for_job(unused_v1, v2_job, keys.first);

    auto other_route = v4;
    other_route.route_id.value[1] = std::byte{0x7e};
    auto other_nonce = v4;
    other_nonce.target_nonce.value[1] = std::byte{0x7e};
    const auto replayed_route = encoded_onward_record(other_route, keys.second);
    const auto replayed_nonce = encoded_onward_record(other_nonce, keys.second);
    return check(v4_frame.has_value() && v2_frame.has_value() && *v4_frame != *v2_frame,
                 "v4 and v2 jobs hold different records for the same key") &&
           check(v2_frame.has_value() && v2_expected_bytes.has_value() &&
                     *v2_frame == *v2_expected_bytes && v2_frame->at(3U) == std::byte{2},
                 "v2 job holds the PAP 0x02 record exactly as before") &&
           check(v2_frame_other_key.has_value() && v2_frame.has_value() &&
                     *v2_frame_other_key == *v2_frame,
                 "v2 job's held record is fixed by its challenge") &&
           check(!privilege::receipt_key_matches_job(keys.first, unused_v1, v2_job),
                 "v2 job still refuses a receipt from another listed key") &&
           check(replayed_route.has_value() && v4_frame.has_value() && *replayed_route != *v4_frame,
                 "v4 record for another route never equals the job's record") &&
           check(replayed_nonce.has_value() && v4_frame.has_value() && *replayed_nonce != *v4_frame,
                 "v4 record for another nonce never equals the job's record");
}

auto verifier_preflight_accepts_listed_keys(const ListedKeyFixture &keys) -> bool {
    const auto challenge = listed_v4_challenge(keys);
    const auto v2 = prepared_onward_fixture(keys.second);
    return check(privilege::onward_approval_preflight_matches(
                     challenge, approval_for(challenge, keys.first), keys.first_blob,
                     route_for(challenge, keys.first)),
                 "v4 verifier preflight accepts the first listed key") &&
           check(privilege::onward_approval_preflight_matches(
                     challenge, approval_for(challenge, keys.second), keys.second_blob,
                     route_for(challenge, keys.second)),
                 "v4 verifier preflight accepts the second listed key") &&
           check(privilege::onward_approval_preflight_matches(v2, approval_for(v2, keys.second),
                                                              keys.second_blob,
                                                              route_for(v2, keys.second)),
                 "v2 verifier preflight still accepts the challenge's key");
}

auto verifier_preflight_refuses_v4_key_mismatches(const ListedKeyFixture &keys) -> bool {
    const auto challenge = listed_v4_challenge(keys);
    const auto approval = approval_for(challenge, keys.first);
    auto outsider_approval = approval;
    outsider_approval.selected_key = keys.outsider;
    auto empty_key_approval = approval;
    empty_key_approval.selected_key = {};
    auto empty_list = challenge;
    empty_list.allowed_keys.clear();
    auto with_selected = challenge;
    with_selected.selected_key = keys.first;
    return check(!privilege::onward_approval_preflight_matches(challenge, outsider_approval,
                                                               keys.outsider_blob,
                                                               route_for(challenge, keys.outsider)),
                 "v4 preflight refuses a used key outside the list") &&
           check(!privilege::onward_approval_preflight_matches(
                     challenge, empty_key_approval, keys.first_blob, route_for(challenge, {})),
                 "v4 preflight refuses an empty used key") &&
           check(!privilege::onward_approval_preflight_matches(challenge, approval, keys.first_blob,
                                                               route_for(challenge, keys.second)),
                 "v4 preflight refuses a used key other than the route's key") &&
           check(!privilege::onward_approval_preflight_matches(
                     challenge, approval, keys.second_blob, route_for(challenge, keys.first)),
                 "v4 preflight refuses an enrolled public key of another listed key") &&
           check(!privilege::onward_approval_preflight_matches(
                     empty_list, approval, keys.first_blob, route_for(challenge, keys.first)),
                 "v4 preflight refuses a challenge with no listed keys") &&
           check(!privilege::onward_approval_preflight_matches(
                     with_selected, approval, keys.first_blob, route_for(challenge, keys.first)),
                 "v4 preflight refuses a challenge that also names a selected key");
}

auto verifier_preflight_refuses_downgrade_and_replay(const ListedKeyFixture &keys) -> bool {
    const auto v4 = listed_v4_challenge(keys);
    const auto v2 = prepared_onward_fixture(keys.second);
    const auto v4_route = route_for(v4, keys.second);
    const auto v2_route = route_for(v2, keys.second);
    const auto v4_approval = approval_for(v4, keys.second);
    const auto v2_approval = approval_for(v2, keys.second);
    // The purpose alone and the version alone are each enough to refuse.
    auto v4_version_v2_purpose = v4_approval;
    v4_version_v2_purpose.purpose = privilege::SignedPurpose::approval_v2;
    auto v2_version_v4_purpose = v2_approval;
    v2_version_v4_purpose.purpose = privilege::SignedPurpose::approval_v4;
    auto other_route = v4_approval;
    other_route.route_id.value[1] = std::byte{0x7e};
    auto other_nonce = v4_approval;
    other_nonce.nonce.value[1] = std::byte{0x7e};
    auto other_request = v4_approval;
    other_request.request_id.value[1] = std::byte{0x7e};
    auto no_presence = v4_approval;
    no_presence.user_present = false;
    auto no_verification = v4_approval;
    no_verification.user_verified = false;
    return check(!privilege::onward_approval_preflight_matches(v2, v4_approval, keys.second_blob,
                                                               v2_route),
                 "v4 receipt against a v2 challenge refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, v2_approval, keys.second_blob,
                                                               v4_route),
                 "v2 receipt against a v4 challenge refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, v4_version_v2_purpose,
                                                               keys.second_blob, v4_route),
                 "v4 version under the v2 approval purpose refuses") &&
           check(!privilege::onward_approval_preflight_matches(v2, v2_version_v4_purpose,
                                                               keys.second_blob, v2_route),
                 "v2 version under the v4 approval purpose refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, other_route, keys.second_blob,
                                                               v4_route),
                 "v4 record replayed under another route refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, other_nonce, keys.second_blob,
                                                               v4_route),
                 "v4 record replayed under another nonce refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, other_request, keys.second_blob,
                                                               v4_route),
                 "v4 record replayed under another request refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, no_presence, keys.second_blob,
                                                               v4_route),
                 "v4 approval without user presence refuses") &&
           check(!privilege::onward_approval_preflight_matches(v4, no_verification,
                                                               keys.second_blob, v4_route),
                 "v4 approval without user verification refuses");
}

// The verifier's purpose name to byte table must equal approval-helper.c's, which parses the same
// names in purpose_for and sign_approval. Both copies are pinned here so neither can drift.
auto approval_helper_purpose_table_matches_the_helper() -> bool {
    const std::filesystem::path test_source{__FILE__};
    const auto repository =
        test_source.parent_path().parent_path().parent_path().parent_path().lexically_normal();
    std::ifstream input{repository / "privilege/crypto/approval-helper.c"};
    const std::string helper{std::istreambuf_iterator<char>{input},
                             std::istreambuf_iterator<char>{}};
    if (!check(!helper.empty(), "approval-helper.c is readable")) {
        return false;
    }
    struct Pair final {
        std::string_view name;
        unsigned int value;
    };
    constexpr std::array<Pair, 3> pairs{
        {
            {.name = "approval", .value = 4U},
            {.name = "approval-v2", .value = 7U},
            {.name = "approval-v4", .value = 9U},
        },
    };
    bool valid = true;
    for (const auto &pair : pairs) {
        const auto native =
            privilege::OfflineApprovalVerifier::approval_helper_purpose_byte_for_test(pair.name);
        const std::string verify_form = "!strcmp(name, \"" + std::string{pair.name} +
                                        "\")) *out = " + std::to_string(pair.value) + ";";
        const std::string sign_form = "!strcmp(name, \"" + std::string{pair.name} +
                                      "\")) purpose = " + std::to_string(pair.value) + ";";
        valid = check(native.has_value() && std::to_integer<unsigned int>(*native) == pair.value,
                      "verifier maps each approval purpose name to its pinned byte") &&
                check(helper.contains(verify_form),
                      "approval-helper.c purpose_for maps the name to the same byte") &&
                check(helper.contains(sign_form),
                      "approval-helper.c sign_approval maps the name to the same byte") &&
                valid;
    }
    for (const std::string_view unknown : {"", "approval-v3", "approval_v4", "route", "broker"}) {
        valid = check(!privilege::OfflineApprovalVerifier::approval_helper_purpose_byte_for_test(
                           unknown)
                           .has_value(),
                      "verifier has no byte for any other purpose name") &&
                valid;
    }
    return valid;
}

auto onward_v4_receipt_test() -> bool {
    const auto fixture = listed_key_fixture();
    if (!fixture.has_value()) {
        return check(false, "listed key fixture fingerprints its blobs");
    }
    const ListedKeyFixture &keys = *fixture;
    bool valid = v4_receipt_key_membership_and_held_record_per_listed_key(keys);
    valid = approval_helper_purpose_table_matches_the_helper() && valid;
    valid = v4_receipt_key_outside_list_refuses(keys) && valid;
    valid = launcher_refuses_cross_version_and_replayed_records(keys) && valid;
    valid = verifier_preflight_accepts_listed_keys(keys) && valid;
    valid = verifier_preflight_refuses_v4_key_mismatches(keys) && valid;
    return verifier_preflight_refuses_downgrade_and_replay(keys) && valid;
}

auto onward_key_choice_form_is_checked() -> bool {
    const auto first = onward_key("SHA256:fixture-0406");
    const auto second = onward_key("SHA256:fixture-0407");
    const auto outsider = onward_key("SHA256:fixture-0408");
    const privilege::HardwareKeyFingerprint empty_key{};
    const auto refused = [&first](const privilege::OnwardKeyChoice &keys) {
        auto challenge = prepared_onward_fixture(first);
        const auto before = challenge;
        const auto applied = privilege::set_onward_challenge_keys(challenge, keys);
        const auto unchanged = privilege::encode_challenge_v2(challenge);
        const auto original = privilege::encode_challenge_v2(before);
        return !applied.has_value() && applied.error() == privilege::Error::denied &&
               unchanged.has_value() && original.has_value() && *unchanged == *original;
    };
    std::vector<privilege::HardwareKeyFingerprint> nine;
    for (char index = '1'; index <= '9'; ++index) {
        const std::string label = std::string{"SHA256:fixture-"} + index;
        nine.push_back(onward_key(label.c_str()));
    }
    std::vector<privilege::HardwareKeyFingerprint> eight{nine.begin(), nine.end() - 1};
    auto eight_challenge = prepared_onward_fixture(eight.front());
    const bool eight_accepted = privilege::set_onward_challenge_keys(
                                    eight_challenge, {.hint = eight.front(), .allowed = eight})
                                    .has_value() &&
                                eight_challenge.allowed_keys.size() == 8U;
    return check(refused({.hint = nine.front(), .allowed = nine}),
                 "nine allowed keys refuse to prepare") &&
           check(eight_accepted, "eight allowed keys prepare") &&
           check(refused({.hint = empty_key, .allowed = {}}), "empty v2 hint refuses to prepare") &&
           check(refused({.hint = empty_key, .allowed = {first, second}}),
                 "empty v4 hint refuses to prepare") &&
           check(refused({.hint = outsider, .allowed = {first, second}}),
                 "unlisted v4 hint refuses to prepare") &&
           check(refused({.hint = first, .allowed = {second, first}}),
                 "unsorted v4 list refuses to prepare") &&
           check(refused({.hint = first, .allowed = {first, first}}),
                 "duplicate v4 list refuses to prepare");
}

auto onward_challenge_keys_test() -> bool {
    const bool v2_unchanged = flag_off_prepares_v2_exactly_as_before();
    const bool v4_prepared = onward_v4_challenge_test();
    const bool form_checked = onward_key_choice_form_is_checked();
    return onward_v4_receipt_test() && v2_unchanged && v4_prepared && form_checked;
}

auto resource_boundary_test() -> bool {
    const bool required_by_default =
        check(privilege::LauncherOptions{}.controller_requirement ==
                  privilege::LauncherOptions::ControllerRequirement::required,
              "managed remote controllers required by default");
    return process_handoff_test() && precommit_sources_test() && direct_queued_watch_api_test() &&
           job_key_decisions_test() && onward_challenge_keys_test() && required_by_default;
}
} // namespace

auto main() -> int {
    bool valid = true;
    valid = approval_verifier_boundary_tests() && valid;
    valid = fingerprint_wire_test() && valid;
    valid = resource_boundary_test() && valid;
    auto invocation = valid_invocation();
    valid =
        check(privilege::validate_invocation_form(invocation).has_value(), "valid invocation") &&
        valid;

    invocation.executable.path = bytes("usr/bin/id");
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "relative path") &&
            valid;

    invocation = valid_invocation();
    invocation.argv.front() = bytes("/usr/bin/other");
    valid =
        check(!privilege::validate_invocation_form(invocation).has_value(), "argv path mismatch") &&
        valid;

    invocation = valid_invocation();
    invocation.working_directory = bytes("/tmp");
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "non-root cwd") &&
            valid;

    invocation = valid_invocation();
    invocation.argv.emplace_back(privilege::Limits::maximum_argument_bytes + 1U, std::byte{'x'});
    valid =
        check(!privilege::validate_invocation_form(invocation).has_value(), "oversized argument") &&
        valid;

    invocation = valid_invocation();
    invocation.argv[1].push_back(std::byte{0});
    valid = check(!privilege::validate_invocation_form(invocation).has_value(), "NUL argument") &&
            valid;

    const auto trusted = privilege::measure_executable_identity(
        bytes("/usr/bin/id"), static_cast<privilege::UserId>(::getuid()));
    valid = check(trusted.has_value() && !trusted->file_identity.empty(), "trusted executable") &&
            valid;

    const std::filesystem::path writable = std::filesystem::temp_directory_path() /
                                           ("privilege-admission-" + std::to_string(::getpid()));
    {
        std::ofstream output{writable};
        output << "test";
    }
    const auto refused = privilege::measure_executable_identity(
        bytes(writable.c_str()), static_cast<privilege::UserId>(::getuid()));
    valid = check(!refused.has_value(), "requester writable path") && valid;
    std::filesystem::remove(writable);

    const auto now = std::chrono::steady_clock::time_point{std::chrono::seconds{10'000}};
    const auto scope = now + std::chrono::seconds{100};
    const auto deadline =
        privilege::derive_target_deadline(now, scope.time_since_epoch(), std::chrono::seconds{120});
    valid = check(deadline.has_value() && *deadline == scope, "absolute uptime over 600 seconds") &&
            valid;
    const auto short_scope = privilege::derive_target_deadline(
        now, (now + std::chrono::seconds{45}).time_since_epoch(), std::chrono::seconds{120});
    valid = check(short_scope.has_value() && *short_scope == now + std::chrono::seconds{45},
                  "current route lease expiry") &&
            valid;
    const auto configured = privilege::derive_target_deadline(
        now, (now + std::chrono::seconds{500}).time_since_epoch(), std::chrono::seconds{300});
    valid = check(configured.has_value() && *configured == now + std::chrono::seconds{300},
                  "configured pending approval timeout") &&
            valid;
    const auto zero_policy = privilege::derive_target_deadline(now, scope.time_since_epoch(),
                                                               std::chrono::nanoseconds{0});
    valid = check(!zero_policy.has_value(), "zero pending timeout") && valid;
    const auto excessive_policy =
        privilege::derive_target_deadline(now, scope.time_since_epoch(), std::chrono::seconds{601});
    valid = check(!excessive_policy.has_value(), "pending timeout above cap") && valid;
    const auto expired = privilege::derive_target_deadline(
        now, (now - std::chrono::nanoseconds{1}).time_since_epoch(), std::chrono::seconds{120});
    valid = check(!expired.has_value(), "expired absolute scope") && valid;
    const auto at_boundary =
        privilege::derive_target_deadline(now, now.time_since_epoch(), std::chrono::seconds{120});
    valid = check(!at_boundary.has_value(), "scope expiry at exact monotonic boundary") && valid;
    const auto one_tick = privilege::derive_target_deadline(
        now, (now + std::chrono::nanoseconds{1}).time_since_epoch(), std::chrono::seconds{120});
    valid = check(one_tick.has_value() && *one_tick == now + std::chrono::nanoseconds{1},
                  "one nanosecond of scope lifetime remains") &&
            valid;
    return valid ? 0 : 1;
}
