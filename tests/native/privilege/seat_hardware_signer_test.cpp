#include "seat_hardware_signer.hpp"

#include "approval_verification.hpp"
#include "broker.hpp"
#include "protocol.hpp"
#include "root_seat_admission_controller.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;
namespace {

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

class Guard final : public privilege::SeatHardwareApprovalGuard {
  public:
    [[nodiscard]] auto check() const -> privilege::Result<void> override {
        ++checks;
        return checks <= allow_checks
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::cancelled}};
    }
    mutable unsigned int checks{};
    unsigned int allow_checks{1'000U};
};

// A subprocess fixture, never an authenticator. It checks the actual dedicated descriptor
// protocol and the sterile environment before returning a recognisable response.
[[nodiscard]] auto child(const int count, char *const *arguments) -> int {
    const char *const ssh_sk_helper = ::getenv("SSH_SK_HELPER");
    const bool touch = count == 15 && std::string_view{arguments[13]} == "--verification" &&
                       std::string_view{arguments[14]} == "touch";
    if ((count != 13 && !touch) || std::string_view{arguments[1]} != "--purpose" ||
        std::string_view{arguments[2]} != "approval-v2" ||
        std::string_view{arguments[3]} != "--handle" ||
        std::string_view{arguments[5]} != "--provider" ||
        std::string_view{arguments[6]} != "builtin" ||
        std::string_view{arguments[7]} != "--admission-fd" ||
        std::string_view{arguments[8]} != "3" || std::string_view{arguments[9]} != "--pin-fd" ||
        std::string_view{arguments[10]} != "4" ||
        std::string_view{arguments[11]} != "--diagnostic-fd" ||
        std::string_view{arguments[12]} != "5" || ::getenv("HOME") != nullptr ||
        ::getenv("SSH_AUTH_SOCK") != nullptr || ssh_sk_helper == nullptr ||
        std::string_view{ssh_sk_helper} != "/usr/lib/ssh/ssh-sk-helper") {
        return 64;
    }
    char admission{};
    std::array<char, 32U> pin{};
    std::array<char, 64U> record{};
    const bool pin_matches = touch ? ::read(4, pin.data(), 1U) == 0
                                   : ::read(4, pin.data(), pin.size()) == 6 &&
                                         std::string_view{pin.data(), 6U} == "123456";
    if (::read(3, &admission, 1U) != 1 || admission != 'A' || !pin_matches ||
        ::read(STDIN_FILENO, record.data(), record.size()) != 4 ||
        std::string_view{record.data(), 4U} != "PAP2") {
        return 65;
    }
    const std::string_view mode{arguments[4]};
    constexpr std::string_view diagnostic{"provider diagnostic"};
    if (::write(STDERR_FILENO, diagnostic.data(), diagnostic.size()) !=
        static_cast<ssize_t>(diagnostic.size())) {
        return 66;
    }
    if (mode == "stall") {
        static_cast<void>(::poll(nullptr, 0U, 10'000));
    }
    if (mode == "refuse") {
        constexpr std::array<char, 9U> diagnostic_record{
            'P', 'H', 'D', '\x01', '\x07', '\0', '\0', '\0', '\x01',
        };
        if (::write(5, diagnostic_record.data(), diagnostic_record.size()) !=
            static_cast<ssize_t>(diagnostic_record.size())) {
            return 67;
        }
        return 1;
    }
    if (mode == "oversized") {
        const std::array<char, 1'024U> chunk{};
        for (unsigned int index{}; index < 70U; ++index) {
            if (::write(STDOUT_FILENO, chunk.data(), chunk.size()) !=
                static_cast<ssize_t>(chunk.size())) {
                return 1;
            }
        }
        return 0;
    }
    constexpr std::string_view signature{"fixture-signature"};
    return ::write(STDOUT_FILENO, signature.data(), signature.size()) ==
                   static_cast<ssize_t>(signature.size())
               ? 0
               : 1;
}

[[nodiscard]] auto tests(const std::filesystem::path &executable) -> bool {
    const Guard guard;
    const auto success = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "fixture", bytes("PAP2"), bytes("123456"), guard, std::chrono::seconds{1});
    if (!check(success.has_value() && *success == bytes("fixture-signature"),
               "PAP2, PIN, admission and purpose travel through separate descriptors")) {
        return false;
    }
    for (const std::string_view mode : {"refuse", "oversized", "stall"}) {
        const Guard refusal_guard;
        const auto started = std::chrono::steady_clock::now();
        const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
            executable, mode, bytes("PAP2"), bytes("123456"), refusal_guard,
            std::chrono::milliseconds{100});
        if (!check(!result.has_value() &&
                       std::chrono::steady_clock::now() - started < std::chrono::seconds{2},
                   "refusal, oversized output and deadline terminate the helper")) {
            return false;
        }
    }
    Guard cancelled;
    cancelled.allow_checks = 2U;
    const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "stall", bytes("PAP2"), bytes("123456"), cancelled, std::chrono::seconds{5});
    if (!check(!result.has_value() && result.error() == privilege::Error::cancelled,
               "live cancellation stops pending hardware before its normal deadline")) {
        return false;
    }
    const auto touch = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "fixture", bytes("PAP2"), {}, guard, std::chrono::seconds{1},
        privilege::ApprovalVerification::touch);
    return check(touch.has_value() && *touch == bytes("fixture-signature"),
                 "touch signing appends --verification touch and sends no PIN");
}

[[nodiscard]] auto closed_stdin_keeps_stderr_private(const std::filesystem::path &executable)
    -> bool {
    const int saved = ::fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 30);
    if (saved < 0 || ::close(STDIN_FILENO) != 0) {
        return false;
    }
    const Guard guard;
    const auto result = privilege::detail::run_seat_hardware_helper_for_testing(
        executable, "fixture", bytes("PAP2"), bytes("123456"), guard, std::chrono::seconds{1});
    const bool restored = ::dup2(saved, STDIN_FILENO) == STDIN_FILENO;
    static_cast<void>(::close(saved));
    return check(restored && result.has_value() && *result == bytes("fixture-signature"),
                 "closed standard input cannot replace the helper's private stderr sink");
}

[[nodiscard]] auto key(const char letter) -> privilege::HardwareKeyFingerprint {
    std::string text{"SHA256:"};
    text.append(43U, letter);
    return {.value = bytes(text)};
}

// A valid v4 challenge listing keys A, B and C with B as the hint. With one device the loop
// order is therefore B, A, C: the hint first, then the rest in list order.
[[nodiscard]] auto v4_challenge() -> privilege::ChallengeV2 {
    return {
        .protocol_version = 4U,
        .purpose = privilege::SignedPurpose::challenge_v4,
        .request_id =
            {
                .value =
                    {
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                        std::byte{2},
                    },
            },
        .target_nonce = {.value = {}},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = 7U,
        .route_id =
            {
                .value =
                    {
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                        std::byte{1},
                    },
            },
        .approval_deadline = std::chrono::seconds{30},
        .requester = {.pinned_key = bytes("main")},
        .target = {.pinned_key = bytes("basement")},
        .seat = {.pinned_key = bytes("laptop")},
        .attested_original_caller = {.uid = 1000U, .pid = 44, .start_identity = 55U},
        .execution_uid = 0U,
        .selected_key = {.value = {}},
        .allowed_keys = {key('A'), key('B'), key('C')},
        .hint_key = key('B'),
        .administrator_policy = {.digest = bytes("1000")},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{5})},
        .invocation =
            {
                .argv = {bytes("/usr/bin/id")},
                .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("inode")},
                .working_directory = bytes("/"),
                .environment_policy = {.digest = bytes("environment")},
                .output_recipient = {.machine = {.pinned_key = bytes("main")}, .uid = 1000U},
            },
    };
}

[[nodiscard]] auto with_nonce(privilege::ChallengeV2 challenge) -> privilege::ChallengeV2 {
    challenge.target_nonce.value.fill(std::byte{3});
    return challenge;
}

[[nodiscard]] auto signed_by(const std::string_view signature) -> privilege::SeatHelperOutcome {
    return {.signature = bytes(signature), .diagnostic = std::nullopt};
}

[[nodiscard]] auto refused(const std::uint8_t stage, const std::int32_t error)
    -> privilege::SeatHelperOutcome {
    return {
        .signature = std::unexpected{privilege::Error::denied},
        .diagnostic = privilege::SeatHelperDiagnostic{.stage = stage, .error = error},
    };
}

[[nodiscard]] auto refused_without_diagnostic() -> privilege::SeatHelperOutcome {
    return {.signature = std::unexpected{privilege::Error::denied}, .diagnostic = std::nullopt};
}

using Outcomes = std::vector<privilege::SeatHelperOutcome>;

// Fakes for the loop's four dependencies. Each try's outcome comes from outcomes in order;
// a try beyond the script fails the test by returning an unexpected signature.
struct LoopScript final {
    explicit LoopScript(std::vector<privilege::SeatHelperOutcome> scripted)
        : outcomes{std::move(scripted)} {}
    std::vector<privilege::SeatHelperOutcome> outcomes;
    std::size_t device_count{1U};
    std::chrono::nanoseconds left{std::chrono::seconds{60}};
    // The census check that first reports a change, counted from 1; 0 never changes.
    unsigned int change_at_census{};
    unsigned int census_checks{};
    std::vector<privilege::ApprovalRecordV2> seen;
    std::vector<std::chrono::milliseconds> timeouts;
};

[[nodiscard]] auto run_loop(LoopScript &script, const privilege::SeatHardwareApprovalGuard &guard)
    -> privilege::Result<privilege::SignedSeatKeyApproval> {
    const auto challenge = with_nonce(v4_challenge());
    return privilege::detail::sign_trying_keys(
        challenge, script.device_count,
        [&script](const privilege::ApprovalRecordV2 &record,
                  const std::chrono::milliseconds timeout) {
            const std::size_t index = script.seen.size();
            script.seen.push_back(record);
            script.timeouts.push_back(timeout);
            return index < script.outcomes.size() ? script.outcomes[index]
                                                  : signed_by("unscripted-try");
        },
        [&script] -> privilege::Result<void> {
            ++script.census_checks;
            return script.change_at_census != 0U && script.census_checks >= script.change_at_census
                       ? privilege::Result<void>{std::unexpected{privilege::Error::denied}}
                       : privilege::Result<void>{};
        },
        guard, [&script] { return script.left; });
}

[[nodiscard]] auto seen_keys(const LoopScript &script) -> std::vector<privilege::Bytes> {
    std::vector<privilege::Bytes> keys;
    keys.reserve(script.seen.size());
    for (const auto &record : script.seen) {
        keys.push_back(record.selected_key.value);
    }
    return keys;
}

[[nodiscard]] auto hint_key_is_tried_first() -> bool {
    LoopScript script{Outcomes{signed_by("first")}};
    const Guard guard;
    const auto result = run_loop(script, guard);
    const auto expected =
        privilege::approval_record_for_onward_challenge(with_nonce(v4_challenge()), key('B'));
    const auto encoded = result.has_value() ? privilege::encode_approval_record_v2(result->record)
                                            : privilege::Result<privilege::Bytes>{};
    const auto expected_encoded = expected.has_value()
                                      ? privilege::encode_approval_record_v2(*expected)
                                      : privilege::Result<privilege::Bytes>{};
    return check(seen_keys(script) == std::vector<privilege::Bytes>{key('B').value},
                 "the hint key is the first and only try when it signs") &&
           check(result.has_value() && result->tries == 1U && result->signature == bytes("first") &&
                     encoded.has_value() && expected_encoded.has_value() &&
                     *encoded == *expected_encoded,
                 "the returned PAP4 record names the hint key and binds the challenge");
}

[[nodiscard]] auto stage7_minus4_tries_next_listed_key() -> bool {
    LoopScript second{Outcomes{refused(7U, -4), signed_by("second")}};
    LoopScript none{Outcomes{refused(7U, -4), refused(7U, -4), refused(7U, -4)}};
    const Guard guard;
    const auto signed_second = run_loop(second, guard);
    const auto exhausted = run_loop(none, guard);
    return check(seen_keys(second) == std::vector<privilege::Bytes>{key('B').value, key('A').value},
                 "stage 7 error -4 moves from the hint to the next listed key") &&
           check(signed_second.has_value() && signed_second->tries == 2U &&
                     signed_second->record.selected_key.value == key('A').value,
                 "the record names the key that signed, after two tries") &&
           check(seen_keys(none) ==
                     std::vector<privilege::Bytes>{key('B').value, key('A').value, key('C').value},
                 "every listed key is tried once, the hint first, then in list order") &&
           check(!exhausted.has_value() && exhausted.error() == privilege::Error::denied,
                 "no key holding the credential is a denial");
}

[[nodiscard]] auto wrong_pin_minus43_stops_after_one_try() -> bool {
    LoopScript script{Outcomes{refused(7U, -43), signed_by("never")}};
    const Guard guard;
    const auto result = run_loop(script, guard);
    return check(script.seen.size() == 1U && !result.has_value() &&
                     result.error() == privilege::Error::denied,
                 "a wrong PIN stops after one try and never spends a second PIN try");
}

[[nodiscard]] auto other_stage_or_code_stops() -> bool {
    LoopScript stage{Outcomes{refused(6U, -4), signed_by("never")}};
    LoopScript code{Outcomes{refused(7U, -5), signed_by("never")}};
    LoopScript positive{Outcomes{refused(7U, 4), signed_by("never")}};
    const Guard guard;
    const auto by_stage = run_loop(stage, guard);
    const auto by_code = run_loop(code, guard);
    const auto by_sign = run_loop(positive, guard);
    return check(stage.seen.size() == 1U && !by_stage.has_value() && code.seen.size() == 1U &&
                     !by_code.has_value() && positive.seen.size() == 1U && !by_sign.has_value(),
                 "only stage 7 with error -4 moves on; other stages and codes stop");
}

[[nodiscard]] auto missing_diagnostic_stops() -> bool {
    LoopScript script{Outcomes{refused_without_diagnostic(), signed_by("never")}};
    const Guard guard;
    const auto result = run_loop(script, guard);
    return check(script.seen.size() == 1U && !result.has_value() &&
                     result.error() == privilege::Error::denied,
                 "a helper failure without a diagnostic stops instead of trying another key");
}

[[nodiscard]] auto cancel_between_tries_stops() -> bool {
    LoopScript script{Outcomes{refused(7U, -4), signed_by("never")}};
    Guard guard;
    guard.allow_checks = 1U;
    const auto result = run_loop(script, guard);
    return check(script.seen.size() == 1U && !result.has_value() &&
                     result.error() == privilege::Error::cancelled,
                 "a cancel between tries stops before the next helper run");
}

[[nodiscard]] auto at_most_one_signature() -> bool {
    LoopScript script{Outcomes{signed_by("first"), signed_by("second")}};
    const Guard guard;
    const auto result = run_loop(script, guard);
    return check(script.seen.size() == 1U && result.has_value() &&
                     result->signature == bytes("first"),
                 "the first signature ends the loop, so at most one signature exists");
}

[[nodiscard]] auto helper_timeout_is_min_120s_and_time_left() -> bool {
    LoopScript long_left{Outcomes{signed_by("one")}};
    long_left.left = std::chrono::seconds{300};
    LoopScript short_left{Outcomes{signed_by("one")}};
    short_left.left = std::chrono::milliseconds{45'500} + std::chrono::nanoseconds{7};
    const Guard guard;
    const auto first = run_loop(long_left, guard);
    const auto second = run_loop(short_left, guard);
    return check(first.has_value() && long_left.timeouts.size() == 1U &&
                     long_left.timeouts.front() == std::chrono::seconds{120},
                 "the helper never gets more than 120 s") &&
           check(second.has_value() && short_left.timeouts.size() == 1U &&
                     short_left.timeouts.front() == std::chrono::milliseconds{45'500},
                 "the helper never gets more than the approval time left");
}

[[nodiscard]] auto under_10s_left_returns_expired_without_running() -> bool {
    LoopScript script{Outcomes{signed_by("never")}};
    script.left = std::chrono::seconds{10} - std::chrono::nanoseconds{1};
    const Guard guard;
    const auto result = run_loop(script, guard);
    return check(script.seen.empty() && script.census_checks == 0U && guard.checks == 0U &&
                     !result.has_value() && result.error() == privilege::Error::expired,
                 "under 10 s left expires before the census, the guard or a helper run");
}

[[nodiscard]] auto device_change_before_second_try_fails_closed_without_running() -> bool {
    LoopScript script{Outcomes{refused(7U, -4), signed_by("never")}};
    script.change_at_census = 2U;
    const Guard guard;
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = run_loop(script, guard);
    std::cerr.rdbuf(previous);
    return check(script.seen.size() == 1U && script.census_checks == 2U && !result.has_value() &&
                     result.error() == privilege::Error::denied,
                 "a census change before the second try stops before any PIN reaches a device") &&
           check(captured.str() == "omarchy-privilege seat-hardware stage=22 error=2 exit=0\n",
                 "a census change logs stage 22 and nothing else");
}

[[nodiscard]] auto device_change_after_successful_helper_refuses_signature() -> bool {
    LoopScript script{Outcomes{signed_by("must-not-return")}};
    script.change_at_census = 2U;
    const Guard guard;
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto result = run_loop(script, guard);
    std::cerr.rdbuf(previous);
    return check(script.seen.size() == 1U && script.census_checks == 2U && !result.has_value() &&
                     result.error() == privilege::Error::denied,
                 "a census change during a successful helper refuses its signature") &&
           check(captured.str() == "omarchy-privilege seat-hardware stage=22 error=2 exit=0\n",
                 "a post-helper census change logs stage 22 and nothing else");
}

[[nodiscard]] auto two_devices_try_only_the_hint() -> bool {
    LoopScript two{Outcomes{refused(7U, -4), signed_by("never")}};
    two.device_count = 2U;
    LoopScript none{Outcomes{refused(7U, -4), signed_by("never")}};
    none.device_count = 0U;
    const Guard guard;
    const auto with_two = run_loop(two, guard);
    const auto with_none = run_loop(none, guard);
    return check(seen_keys(two) == std::vector<privilege::Bytes>{key('B').value} &&
                     !with_two.has_value(),
                 "with two devices only the hint is tried") &&
           check(seen_keys(none) == std::vector<privilege::Bytes>{key('B').value} &&
                     !with_none.has_value(),
                 "with no device only the hint is tried");
}

[[nodiscard]] auto malformed_challenges_never_run() -> bool {
    LoopScript unlisted{Outcomes{signed_by("never")}};
    auto challenge = with_nonce(v4_challenge());
    challenge.hint_key = key('D');
    const Guard guard;
    const auto refused_hint = privilege::detail::sign_trying_keys(
        challenge, 1U,
        [&unlisted](const privilege::ApprovalRecordV2 &record, std::chrono::milliseconds) {
            unlisted.seen.push_back(record);
            return signed_by("never");
        },
        [] { return privilege::Result<void>{}; }, guard,
        [] { return std::chrono::nanoseconds{std::chrono::seconds{60}}; });
    return check(unlisted.seen.empty() && !refused_hint.has_value() &&
                     refused_hint.error() == privilege::Error::invalid_input,
                 "a hint outside the list never reaches a helper");
}

[[nodiscard]] auto broker(const std::uint8_t first) -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    for (const unsigned char value : header) {
        result.pinned_key.push_back(static_cast<std::byte>(value));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto signer_policy() -> std::optional<privilege::RootPolicy> {
    privilege::RouteEnrollment route{
        .route =
            {
                .id = {.value = with_nonce(v4_challenge()).route_id.value},
                .profile = {.value = bytes("profile")},
                .requester = {.pinned_key = bytes("main")},
                .target = {.pinned_key = bytes("basement")},
                .seat = {.pinned_key = bytes("laptop")},
                .selected_key = key('B'),
                .policy_generation = 7U,
                .remaining_lifetime = std::chrono::seconds{60},
            },
        .requester_broker = broker(1U),
        .target_broker = broker(40U),
        .seat_broker = broker(80U),
        .allowed_keys = {key('A'), key('B')},
        .caller_uids = {1000U},
        .administrator_uids = {1000U},
    };
    auto policy = privilege::RootPolicy::create({
        .boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
        .profile = {.value = bytes("profile")},
        .policy_generation = 7U,
        .limits = {.maximum_approval_lifetime = std::chrono::seconds{120}},
        .routes = {route},
        .displayed_keys =
            {
                {.label = bytes("0406"), .fingerprint = key('A'), .public_key = {}},
                {.label = bytes("0407"), .fingerprint = key('B'), .public_key = {}},
            },
    });
    return policy.has_value() ? std::optional<privilege::RootPolicy>{std::move(*policy)}
                              : std::nullopt;
}

// Unprivileged, both entry points refuse at the root precheck, after taking the hardware lock.
// A lock left held by an earlier failure would log the busy refusal (error=5) instead.
[[nodiscard]] auto mutex_released_after_failure_allows_next_sign() -> bool {
    if (::geteuid() == 0) {
        return check(false, "the signer test must not run as root");
    }
    auto policy = signer_policy();
    if (!policy.has_value()) {
        return check(false, "signer policy fixture constructs");
    }
    privilege::RootSeatHardwareSigner signer{std::move(*policy)};
    const Guard guard;
    const auto challenge = with_nonce(v4_challenge());
    const auto record = privilege::approval_record_for_onward_challenge(challenge, key('B'));
    if (!check(record.has_value(), "signer record fixture derives")) {
        return false;
    }
    const std::ostringstream captured;
    auto *const previous = std::cerr.rdbuf(captured.rdbuf());
    const auto first =
        signer.sign_listed(challenge, bytes("123456"), guard, std::chrono::seconds{60},
                           privilege::ApprovalVerification::pin, nullptr, {});
    const auto second =
        signer.sign_listed(challenge, bytes("123456"), guard, std::chrono::seconds{60},
                           privilege::ApprovalVerification::pin, nullptr, {});
    const auto fixed = signer.sign(*record, bytes("123456"), guard);
    const auto third =
        signer.sign_listed(challenge, bytes("123456"), guard, std::chrono::seconds{60},
                           privilege::ApprovalVerification::pin, nullptr, {});
    std::cerr.rdbuf(previous);
    const std::string precheck{"omarchy-privilege seat-hardware stage=9 error=2 exit=0\n"};
    return check(!first.has_value() && !second.has_value() && !fixed.has_value() &&
                     !third.has_value() && guard.checks == 0U,
                 "an unprivileged signer refuses before the guard or any helper") &&
           check(captured.str() == precheck + precheck + precheck + precheck,
                 "each call after a failure takes the hardware lock again");
}

[[nodiscard]] auto loop_tests() -> bool {
    return hint_key_is_tried_first() && stage7_minus4_tries_next_listed_key() &&
           wrong_pin_minus43_stops_after_one_try() && other_stage_or_code_stops() &&
           missing_diagnostic_stops() && cancel_between_tries_stops() && at_most_one_signature() &&
           helper_timeout_is_min_120s_and_time_left() &&
           under_10s_left_returns_expired_without_running() &&
           device_change_before_second_try_fails_closed_without_running() &&
           device_change_after_successful_helper_refuses_signature() &&
           two_devices_try_only_the_hint() && malformed_challenges_never_run() &&
           mutex_released_after_failure_allows_next_sign();
}

} // namespace

int main(int count, char *const *arguments) {
    return count > 1 ? child(count, arguments)
                     : (tests(arguments[0]) && closed_stdin_keeps_stderr_private(arguments[0]) &&
                                loop_tests()
                            ? 0
                            : 1);
}
