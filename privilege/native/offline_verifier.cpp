#include "launcher.hpp"

#include "approval_verification.hpp"
#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <expected>
#include <fcntl.h>
#include <limits>
#include <openssl/evp.h>
#include <optional>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {
constexpr char helper_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr std::size_t maximum_signature_bytes = 65'536U;
constexpr std::size_t maximum_key_bytes = 8'192U;
constexpr std::size_t maximum_response_bytes =
    Limits::maximum_frame_bytes + maximum_key_bytes + 32U;

auto report_verification_stage(const char *const stage) -> void {
    if (::access("/etc/omarchy-privilege-lab-guest", F_OK) != 0) {
        return;
    }
    (void)::fputs("privilege_verifier stage=", stderr);
    (void)::fputs(stage, stderr);
    (void)::fputc('\n', stderr);
}

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&) = delete;
    auto operator=(Descriptor &&) -> Descriptor & = delete;
    ~Descriptor() {
        if (value_ >= 0) {
            (void)::close(value_);
        }
    }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    auto reset() noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = -1;
    }

  private:
    int value_;
};

auto append_u32(Bytes &target, const std::size_t value) -> bool {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto narrow = static_cast<std::uint32_t>(value);
    for (int shift = 24; shift >= 0; shift -= 8) {
        target.push_back(static_cast<std::byte>(narrow >> static_cast<unsigned int>(shift)));
    }
    return true;
}

auto append_field(Bytes &target, const ByteView source) -> bool {
    if (!append_u32(target, source.size())) {
        return false;
    }
    target.insert(target.end(), source.begin(), source.end());
    return true;
}

auto write_exact(const int descriptor, const ByteView data) -> bool {
    std::size_t position{};
    while (position < data.size()) {
        const auto count = ::write(descriptor, data.data() + position, data.size() - position);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        position += static_cast<std::size_t>(count);
    }
    return true;
}

auto read_response(const int descriptor) -> Result<Bytes> {
    Bytes response;
    response.reserve(4096U);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{5};
    std::array<std::byte, 4096> chunk{};
    for (;;) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds{0}) {
            return std::unexpected{Error::unavailable};
        }
        struct pollfd ready{.fd = descriptor, .events = POLLIN, .revents = 0};
        const auto polled = ::poll(&ready, 1U, static_cast<int>(remaining.count()));
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        if (polled <= 0) {
            return std::unexpected{Error::unavailable};
        }
        const auto count = ::read(descriptor, chunk.data(), chunk.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 ||
            response.size() + static_cast<std::size_t>(count) > maximum_response_bytes) {
            return std::unexpected{Error::denied};
        }
        if (count == 0) {
            return response;
        }
        response.insert(response.end(), chunk.begin(),
                        chunk.begin() + static_cast<std::ptrdiff_t>(count));
    }
}

auto verified_output_matches(const ByteView response, const ByteView key, const ByteView frame,
                             const std::byte expected_purpose) -> bool {
    constexpr std::array<std::byte, 5> prefix{
        std::byte{'P'}, std::byte{'V'}, std::byte{'F'}, std::byte{'Y'}, std::byte{1},
    };
    if (response.size() != prefix.size() + 1U + 8U + key.size() + frame.size() ||
        !std::ranges::equal(response.first(prefix.size()), prefix)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    if (response[cursor++] != expected_purpose) {
        return false;
    }
    const auto parse_field = [&response, &cursor](const ByteView expected) -> bool {
        std::uint32_t size{};
        for (unsigned int position{}; position < 4U; ++position) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (size != expected.size()) {
            return false;
        }
        const bool equal = std::ranges::equal(response.subspan(cursor, size), expected);
        cursor += size;
        return equal;
    };
    return parse_field(key) && parse_field(frame) && cursor == response.size();
}

// The privilege-verify purpose names and their wire bytes, as approval-helper.c parses them.
[[nodiscard]] auto approval_helper_purpose_byte(const std::string_view name)
    -> std::optional<std::byte> {
    if (name == "approval") {
        return std::byte{4};
    }
    if (name == "approval-v2") {
        return std::byte{7};
    }
    if (name == "approval-v4") {
        return std::byte{9};
    }
    return std::nullopt;
}

auto call_offline_helper(const ByteView request, const ByteView key, const ByteView frame,
                         const std::string_view purpose_name,
                         const ApprovalVerification verification) -> Result<void> {
    const auto expected_purpose = approval_helper_purpose_byte(purpose_name);
    if (!expected_purpose.has_value() || request.size() < 6U || request[5U] != *expected_purpose) {
        report_verification_stage("purpose");
        return std::unexpected{Error::denied};
    }
    std::array<int, 2> input{};
    std::array<int, 2> output{};
    if (::pipe2(input.data(), O_CLOEXEC) != 0) {
        report_verification_stage("input_pipe");
        return std::unexpected{Error::unavailable};
    }
    Descriptor input_read{input[0]};
    Descriptor input_write{input[1]};
    if (::pipe2(output.data(), O_CLOEXEC) != 0) {
        report_verification_stage("output_pipe");
        return std::unexpected{Error::unavailable};
    }
    Descriptor output_read{output[0]};
    Descriptor output_write{output[1]};
    posix_spawn_file_actions_t actions{};
    if (::posix_spawn_file_actions_init(&actions) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto actions_ready =
        ::posix_spawn_file_actions_adddup2(&actions, input_read.get(), STDIN_FILENO) == 0 &&
        ::posix_spawn_file_actions_adddup2(&actions, output_write.get(), STDOUT_FILENO) == 0 &&
        ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ==
            0 &&
        ::posix_spawn_file_actions_addclosefrom_np(&actions, 3) == 0;
    int child{};
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    char role_option[] = "--role";
    char role[] = "approval";
    char purpose_option[] = "--purpose";
    std::string purpose_argument{purpose_name};
    char verification_option[] = "--verification";
    char touch_value[] = "touch";
    // PIN mode ends at the purpose so a helper still sees the five-argument command.
    std::array<char *, 8> arguments{
        executable, role_option, role,    purpose_option, purpose_argument.data(),
        nullptr,    nullptr,     nullptr,
    };
    if (verification == ApprovalVerification::touch) {
        arguments[5] = verification_option;
        arguments[6] = touch_value;
    }
    char *const environment[] = {nullptr};
    const auto started = actions_ready && ::posix_spawn(&child, helper_path, &actions, nullptr,
                                                        arguments.data(), environment) == 0;
    (void)::posix_spawn_file_actions_destroy(&actions);
    if (!started) {
        report_verification_stage("spawn");
        return std::unexpected{Error::unavailable};
    }
    input_read.reset();
    output_write.reset();
    const bool sent = write_exact(input_write.get(), request);
    input_write.reset();
    auto response = sent ? read_response(output_read.get())
                         : Result<Bytes>{std::unexpected{Error::unavailable}};
    output_read.reset();
    if (!response.has_value()) {
        (void)::syscall(SYS_kill, child, 9);
    }
    int status{};
    if (::waitpid(child, &status, 0) != child) {
        report_verification_stage("wait");
        return std::unexpected{Error::denied};
    }
    if (!sent) {
        report_verification_stage("send");
        return std::unexpected{Error::denied};
    }
    if (!response.has_value()) {
        report_verification_stage("read");
        return std::unexpected{Error::denied};
    }
    if (status != 0) {
        report_verification_stage("helper_refused");
        return std::unexpected{Error::denied};
    }
    if (!verified_output_matches(*response, key, frame, *expected_purpose)) {
        report_verification_stage("echo_mismatch");
        return std::unexpected{Error::denied};
    }
    return {};
}
} // namespace

auto fingerprint_public_key_blob(const ByteView public_key_blob) -> Result<HardwareKeyFingerprint> {
    if (public_key_blob.empty() || public_key_blob.size() > maximum_key_bytes) {
        return std::unexpected{Error::denied};
    }
    std::vector<unsigned char> input;
    input.reserve(public_key_blob.size());
    for (const auto value : public_key_blob) {
        input.push_back(std::to_integer<unsigned char>(value));
    }
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_size{};
    if (EVP_Digest(input.data(), input.size(), digest.data(), &digest_size, EVP_sha256(),
                   nullptr) != 1 ||
        digest_size != 32U) {
        return std::unexpected{Error::unavailable};
    }
    std::array<unsigned char, 45> encoded{};
    if (EVP_EncodeBlock(encoded.data(), digest.data(), static_cast<int>(digest_size)) != 44) {
        return std::unexpected{Error::unavailable};
    }
    HardwareKeyFingerprint fingerprint{.value = {}};
    constexpr std::string_view prefix{"SHA256:"};
    fingerprint.value.reserve(prefix.size() + 43U);
    for (const char character : prefix) {
        fingerprint.value.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    for (std::size_t index{}; index < 43U; ++index) {
        fingerprint.value.push_back(static_cast<std::byte>(encoded[index]));
    }
    return fingerprint;
}

auto public_key_matches_fingerprint(const ByteView public_key_blob,
                                    const HardwareKeyFingerprint &fingerprint) -> bool {
    const auto computed = fingerprint_public_key_blob(public_key_blob);
    return computed.has_value() && computed->value == fingerprint.value;
}

auto OfflineApprovalVerifier::verify(const Challenge &target_challenge, const Approval &approval,
                                     const ByteView enrolled_public_key, const Route &route,
                                     const std::chrono::steady_clock::time_point target_deadline)
    -> Result<ApprovalReceipt> {
    const auto now = std::chrono::steady_clock::now();
    if (::geteuid() != 0 || target_challenge.protocol_version != 1U ||
        target_challenge.purpose != SignedPurpose::challenge ||
        target_challenge.execution_uid != 0U || target_challenge.caller.uid != 1000U ||
        target_challenge.route_id.value != route.id.value ||
        target_challenge.policy_generation != route.policy_generation ||
        target_challenge.requester.pinned_key != route.requester.pinned_key ||
        target_challenge.target.pinned_key != route.target.pinned_key ||
        target_challenge.seat.pinned_key != route.seat.pinned_key ||
        target_challenge.selected_key.value != route.selected_key.value ||
        !public_key_matches_fingerprint(enrolled_public_key, route.selected_key) ||
        approval.protocol_version != 1U || approval.purpose != SignedPurpose::approval ||
        approval.request_id.value != target_challenge.request_id.value ||
        approval.route_id.value != target_challenge.route_id.value ||
        approval.nonce.value != target_challenge.nonce.value ||
        approval.selected_key.value != target_challenge.selected_key.value ||
        !approval.user_present || !approval.user_verified || approval.signature.empty() ||
        approval.signature.size() > maximum_signature_bytes || enrolled_public_key.empty() ||
        enrolled_public_key.size() > maximum_key_bytes ||
        target_challenge.approval_deadline <= std::chrono::nanoseconds{0} ||
        target_challenge.approval_deadline > Limits::maximum_approval_duration ||
        target_deadline <= now || target_deadline - now > Limits::maximum_approval_duration) {
        report_verification_stage("preflight");
        return std::unexpected{Error::denied};
    }
    const auto expected_record = approval_record_for_challenge(target_challenge);
    if (!expected_record.has_value() ||
        approval.challenge_digest.value != expected_record->challenge_digest.value) {
        report_verification_stage("approval_binding");
        return std::unexpected{Error::denied};
    }
    auto approval_record = encode_approval_record(*expected_record);
    Bytes helper_bytes;
    helper_bytes.reserve(sizeof(helper_path) - 1U);
    for (const char value : std::string_view{helper_path}) {
        helper_bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    if (!approval_record.has_value()) {
        report_verification_stage("approval_record");
        return std::unexpected{Error::denied};
    }
    if (!measure_executable_identity(helper_bytes, 1000U).has_value()) {
        report_verification_stage("helper_path");
        return std::unexpected{Error::denied};
    }
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1}, std::byte{4},
    };
    if (!append_field(request, enrolled_public_key) || !append_field(request, *approval_record) ||
        !append_field(request, approval.signature)) {
        report_verification_stage("request");
        return std::unexpected{Error::denied};
    }
    const auto verification = approval_verification_from_shell_toml(
        std::filesystem::path{approval_verification_shell_path});
    if (!call_offline_helper(request, enrolled_public_key, *approval_record, "approval",
                             verification)
             .has_value()) {
        return std::unexpected{Error::denied};
    }
    return ApprovalReceipt{target_challenge.request_id,
                           target_challenge.nonce,
                           route.id,
                           route.profile,
                           route.selected_key,
                           target_challenge.invocation,
                           std::move(*approval_record),
                           target_deadline};
}

auto onward_approval_preflight_matches(const ChallengeV2 &target_challenge,
                                       const Approval &approval, const ByteView enrolled_public_key,
                                       const Route &route) -> bool {
    const bool shared =
        target_challenge.execution_uid == 0U &&
        target_challenge.attested_original_caller.uid == 1000U &&
        target_challenge.attested_original_caller.pid > 0 &&
        target_challenge.attested_original_caller.start_identity != 0U &&
        target_challenge.route_id.value == route.id.value &&
        target_challenge.policy_generation == route.policy_generation &&
        target_challenge.requester.pinned_key == route.requester.pinned_key &&
        target_challenge.target.pinned_key == route.target.pinned_key &&
        target_challenge.seat.pinned_key == route.seat.pinned_key &&
        approval.request_id.value == target_challenge.request_id.value &&
        approval.route_id.value == target_challenge.route_id.value &&
        approval.nonce.value == target_challenge.target_nonce.value && approval.user_present &&
        approval.user_verified && !approval.signature.empty() &&
        approval.signature.size() <= maximum_signature_bytes && !enrolled_public_key.empty() &&
        enrolled_public_key.size() <= maximum_key_bytes &&
        target_challenge.approval_deadline > std::chrono::nanoseconds{0} &&
        target_challenge.approval_deadline <= Limits::maximum_approval_duration;
    if (!shared) {
        return false;
    }
    if (!is_challenge_v4(target_challenge)) {
        return target_challenge.protocol_version == 2U &&
               target_challenge.purpose == SignedPurpose::challenge_v2 &&
               target_challenge.selected_key.value == route.selected_key.value &&
               public_key_matches_fingerprint(enrolled_public_key, route.selected_key) &&
               approval.protocol_version == 2U && approval.purpose == SignedPurpose::approval_v2 &&
               approval.selected_key.value == target_challenge.selected_key.value;
    }
    // The used key is the one the PAP4 record names. It must be listed, be the key the target
    // looked up for this approval, and be the key the enrolled public key fingerprints to.
    const HardwareKeyFingerprint &used = approval.selected_key;
    const bool listed = std::ranges::any_of(
        target_challenge.allowed_keys,
        [&used](const HardwareKeyFingerprint &key) { return key.value == used.value; });
    return target_challenge.purpose == SignedPurpose::challenge_v4 &&
           target_challenge.selected_key.value.empty() &&
           valid_allowed_keys(target_challenge.allowed_keys) && !used.value.empty() && listed &&
           used.value == route.selected_key.value &&
           public_key_matches_fingerprint(enrolled_public_key, used) &&
           approval.protocol_version == 4U && approval.purpose == SignedPurpose::approval_v4;
}

auto OfflineApprovalVerifier::verify(const ChallengeV2 &target_challenge, const Approval &approval,
                                     const ByteView enrolled_public_key, const Route &route,
                                     const std::chrono::steady_clock::time_point target_deadline)
    -> Result<ApprovalReceipt> {
    const auto now = std::chrono::steady_clock::now();
    const bool v4 = is_challenge_v4(target_challenge);
    if (::geteuid() != 0 ||
        !onward_approval_preflight_matches(target_challenge, approval, enrolled_public_key,
                                           route) ||
        target_deadline <= now || target_deadline - now > Limits::maximum_approval_duration) {
        report_verification_stage(v4 ? "preflight_v4" : "preflight_v2");
        return std::unexpected{Error::denied};
    }
    // The preflight fixed the used key: the challenge's key for v2, a listed key for v4.
    const auto expected_record =
        approval_record_for_onward_challenge(target_challenge, approval.selected_key);
    if (!expected_record.has_value() ||
        expected_record->protocol_version != target_challenge.protocol_version ||
        expected_record->selected_key.value != route.selected_key.value ||
        approval.challenge_digest.value != expected_record->challenge_digest.value) {
        report_verification_stage(v4 ? "approval_binding_v4" : "approval_binding_v2");
        return std::unexpected{Error::denied};
    }
    auto approval_record = encode_approval_record_v2(*expected_record);
    Bytes helper_bytes;
    helper_bytes.reserve(sizeof(helper_path) - 1U);
    for (const char value : std::string_view{helper_path}) {
        helper_bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    if (!approval_record.has_value()) {
        report_verification_stage(v4 ? "approval_record_v4" : "approval_record_v2");
        return std::unexpected{Error::denied};
    }
    if (!measure_executable_identity(helper_bytes, 1000U).has_value()) {
        report_verification_stage(v4 ? "helper_path_v4" : "helper_path_v2");
        return std::unexpected{Error::denied};
    }
    const std::string_view purpose_name{onward_approval_helper_purpose(*expected_record)};
    const auto approval_purpose = approval_helper_purpose_byte(purpose_name);
    if (!approval_purpose.has_value()) {
        report_verification_stage(v4 ? "purpose_v4" : "purpose_v2");
        return std::unexpected{Error::denied};
    }
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'},
        std::byte{'Q'}, std::byte{1},   *approval_purpose,
    };
    if (!append_field(request, enrolled_public_key) || !append_field(request, *approval_record) ||
        !append_field(request, approval.signature)) {
        report_verification_stage(v4 ? "request_v4" : "request_v2");
        return std::unexpected{Error::denied};
    }
    const auto verification = approval_verification_from_shell_toml(
        std::filesystem::path{approval_verification_shell_path});
    if (!call_offline_helper(request, enrolled_public_key, *approval_record, purpose_name,
                             verification)
             .has_value()) {
        return std::unexpected{Error::denied};
    }
    return ApprovalReceipt{target_challenge.request_id,
                           target_challenge.target_nonce,
                           route.id,
                           route.profile,
                           route.selected_key,
                           target_challenge.invocation,
                           std::move(*approval_record),
                           target_deadline};
}

auto OfflineApprovalVerifier::helper_response_matches_for_test(const ByteView response,
                                                               const ByteView key,
                                                               const ByteView frame,
                                                               const std::byte expected_purpose)
    -> bool {
    return verified_output_matches(response, key, frame, expected_purpose);
}

auto OfflineApprovalVerifier::approval_helper_purpose_byte_for_test(const std::string_view name)
    -> std::optional<std::byte> {
    return approval_helper_purpose_byte(name);
}

} // namespace omarchy::privilege
