#include "protocol.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

static_assert(static_cast<std::uint8_t>(privilege::SignedPurpose::challenge_v2) + 1U == 6U);
static_assert(static_cast<std::uint8_t>(privilege::SignedPurpose::approval_v2) + 1U == 7U);

auto bytes(std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const auto character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

auto stock_pkexec_environment_digest() -> privilege::Bytes {
    return {
        std::byte{0x3b}, std::byte{0xd2}, std::byte{0x8f}, std::byte{0xfc}, std::byte{0x33},
        std::byte{0xf5}, std::byte{0x78}, std::byte{0x29}, std::byte{0x61}, std::byte{0x16},
        std::byte{0xb2}, std::byte{0x80}, std::byte{0x92}, std::byte{0x00}, std::byte{0x79},
        std::byte{0x31}, std::byte{0x3b}, std::byte{0x69}, std::byte{0x21}, std::byte{0x22},
        std::byte{0x46}, std::byte{0xcc}, std::byte{0xb3}, std::byte{0x7b}, std::byte{0xc4},
        std::byte{0xa2}, std::byte{0x43}, std::byte{0x8e}, std::byte{0x6c}, std::byte{0x78},
        std::byte{0x99}, std::byte{0xbb},
    };
}

auto challenge() -> privilege::Challenge {
    privilege::RequestId request_id{};
    privilege::RouteId route_id{};
    privilege::Nonce nonce{};
    for (std::size_t index = 0; index < request_id.value.size(); ++index) {
        request_id.value[index] = static_cast<std::byte>(index);
        route_id.value[index] = static_cast<std::byte>(index + 16U);
    }
    for (std::size_t index = 0; index < nonce.value.size(); ++index) {
        nonce.value[index] = static_cast<std::byte>(index);
    }
    return {
        .protocol_version = 1U,
        .purpose = privilege::SignedPurpose::challenge,
        .request_id = request_id,
        .nonce = nonce,
        .broker_boot_identity = {bytes("boot-identity")},
        .policy_generation = 7U,
        .route_id = route_id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = {bytes("requester-key")},
        .target = {bytes("target-key")},
        .seat = {bytes("seat-key")},
        .caller =
            {
                .uid = 1'000U,
                .pid = 4'242,
                .start_identity = 123'456U,
            },
        .execution_uid = 0U,
        .selected_key = {bytes("SHA256:selected")},
        .administrator_policy = {bytes("admin-policy")},
        .invocation =
            {
                .argv = {bytes("/usr/bin/id"), bytes("--user")},
                .executable =
                    {
                        .path = bytes("/usr/bin/id"),
                        .file_identity = bytes("dev:ino:mode"),
                    },
                .working_directory = bytes("/"),
                .environment_policy = {bytes("stock-pkexec-v1")},
                .stdin_policy = privilege::StdinPolicy::closed,
                .output_recipient =
                    {
                        .machine = {bytes("requester-key")},
                        .uid = 1'000U,
                    },
            },
    };
}

auto hex(const privilege::Bytes &data) -> std::string {
    constexpr std::array digits{
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string result;
    result.reserve(data.size() * 2U);
    for (const auto byte : data) {
        const auto value = std::to_integer<unsigned int>(byte);
        result.push_back(digits[value >> 4U]);
        result.push_back(digits[value & 0x0FU]);
    }
    return result;
}

[[nodiscard]] auto v2_challenge() -> std::optional<privilege::ChallengeV2>;

[[nodiscard]] auto approval_vector_from_schema() -> std::optional<std::string> {
    const std::filesystem::path test_source{__FILE__};
    const auto repository =
        test_source.parent_path().parent_path().parent_path().parent_path().lexically_normal();
    std::ifstream input{repository / "privilege/protocol-v1.json"};
    if (!input) {
        return std::nullopt;
    }
    const std::string document{std::istreambuf_iterator<char>{input},
                               std::istreambuf_iterator<char>{}};
    constexpr std::string_view section_marker{"\"approval_record\""};
    constexpr std::string_view vector_marker{R"("golden_vector_hex": ")"};
    const auto section = document.find(section_marker);
    const auto section_end = document.find('}', section);
    const auto vector = document.find(vector_marker, section);
    if (section == std::string::npos || section_end == std::string::npos ||
        vector == std::string::npos || vector > section_end) {
        return std::nullopt;
    }
    const auto begin = vector + vector_marker.size();
    const auto end = document.find('"', begin);
    if (end == std::string::npos || end > section_end) {
        return std::nullopt;
    }
    return document.substr(begin, end - begin);
}

[[nodiscard]] auto invocation_digest_is_canonical(const privilege::Invocation &original) -> bool {
    constexpr std::string_view golden{
        "5a1b74b836bce0492478c71b105ca5a0783cd1999a7efcb8fcdbd71b5e1740b5"};
    const auto encoded = privilege::encode_invocation_record(original);
    if (!encoded.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_invocation_record(*encoded);
    if (!decoded.has_value() || decoded->argv != original.argv ||
        decoded->executable.path != original.executable.path ||
        decoded->executable.file_identity != original.executable.file_identity ||
        decoded->working_directory != original.working_directory ||
        decoded->environment_policy.digest != original.environment_policy.digest ||
        decoded->stdin_policy != original.stdin_policy ||
        decoded->output_recipient.machine.pinned_key !=
            original.output_recipient.machine.pinned_key ||
        decoded->output_recipient.uid != original.output_recipient.uid) {
        return false;
    }
    const auto digest = privilege::invocation_digest(original);
    if (!digest.has_value() || hex(digest->value) != golden) {
        return false;
    }
    auto changed = original;
    changed.output_recipient.uid = 1'001U;
    const auto changed_digest = privilege::invocation_digest(changed);
    if (!changed_digest.has_value() || changed_digest->value == digest->value) {
        return false;
    }
    auto malformed = original;
    malformed.executable.path.clear();
    if (privilege::encode_invocation_record(malformed).has_value() ||
        privilege::invocation_digest(malformed).has_value()) {
        return false;
    }
    auto unsupported_stdin = original;
    // INVARIANT: this fixture deliberately supplies a value outside StdinPolicy's
    // supported domain.
    unsupported_stdin.stdin_policy = static_cast<privilege::StdinPolicy>(1U);
    if (privilege::encode_invocation_record(unsupported_stdin).has_value() ||
        privilege::invocation_digest(unsupported_stdin).has_value()) {
        return false;
    }
    auto trailing = *encoded;
    trailing.push_back(std::byte{});
    auto wrong_magic = *encoded;
    wrong_magic.front() = std::byte{};
    return !privilege::decode_invocation_record(trailing).has_value() &&
           !privilege::decode_invocation_record(wrong_magic).has_value();
}

[[nodiscard]] auto binary_environment_digest_round_trips() -> bool {
    auto v1 = challenge();
    v1.invocation.environment_policy.digest = stock_pkexec_environment_digest();
    const auto invocation = privilege::encode_invocation_record(v1.invocation);
    const auto decoded_invocation = invocation.has_value()
                                        ? privilege::decode_invocation_record(*invocation)
                                        : privilege::Result<privilege::Invocation>{
                                              std::unexpected{privilege::Error::invalid_input}};
    const auto v1_frame = privilege::encode_challenge(v1);
    const auto decoded_v1 = v1_frame.has_value()
                                ? privilege::decode_challenge(*v1_frame)
                                : privilege::Result<privilege::Challenge>{
                                      std::unexpected{privilege::Error::invalid_input}};
    const auto v2 = v2_challenge();
    if (!v2.has_value()) {
        return false;
    }
    auto target = *v2;
    target.invocation.environment_policy.digest = stock_pkexec_environment_digest();
    const auto target_frame = privilege::encode_challenge_v2(target);
    const auto decoded_target = target_frame.has_value()
                                    ? privilege::decode_challenge_v2(*target_frame)
                                    : privilege::Result<privilege::ChallengeV2>{
                                          std::unexpected{privilege::Error::invalid_input}};
    return decoded_invocation.has_value() &&
           decoded_invocation->environment_policy.digest ==
               v1.invocation.environment_policy.digest &&
           decoded_v1.has_value() &&
           decoded_v1->invocation.environment_policy.digest ==
               v1.invocation.environment_policy.digest &&
           decoded_target.has_value() &&
           decoded_target->invocation.environment_policy.digest ==
               target.invocation.environment_policy.digest;
}

[[nodiscard]] auto v2_challenge() -> std::optional<privilege::ChallengeV2> {
    const privilege::Challenge source = challenge();
    const privilege::Bytes origin_record{
        std::byte{'P'}, std::byte{'O'}, std::byte{'R'}, std::byte{1}, std::byte{0},
        std::byte{1},   std::byte{2},   std::byte{3},   std::byte{4},
    };
    const privilege::Bytes origin_signature{
        std::byte{0}, std::byte{0xF1}, std::byte{0x8A}, std::byte{0x42}, std::byte{0},
    };
    const auto binding = privilege::origin_proof_binding_digest(origin_record, origin_signature);
    if (!binding.has_value()) {
        return std::nullopt;
    }
    return privilege::ChallengeV2{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = source.request_id,
        .target_nonce = source.nonce,
        .broker_boot_identity = source.broker_boot_identity,
        .policy_generation = source.policy_generation,
        .route_id = source.route_id,
        .approval_deadline = source.approval_deadline,
        .requester = source.requester,
        .target = source.target,
        .seat = source.seat,
        .attested_original_caller = source.caller,
        .execution_uid = source.execution_uid,
        .selected_key = source.selected_key,
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = source.administrator_policy,
        .origin_proof_binding = *binding,
        .invocation = source.invocation,
    };
}

[[nodiscard]] auto v2_records_are_canonical() -> bool {
    constexpr std::string_view binding_golden{
        "2938ec19a32c7045d0a8dcc48d3e4956a152396885fc75e540857794a6d70819"};
    constexpr std::string_view challenge_golden{
        "000001520000000206000102030405060708090a0b0c0d0e0f000102030405060708090a"
        "0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000d626f6f742d6964656e7469"
        "74"
        "790000000000000007101112131415161718191a1b1c1d1e1f0000001bf08eb000000000"
        "0d72"
        "65717565737465722d6b65790000000a7461726765742d6b657900000008736561742d6b"
        "6579"
        "000003e800001092000000000001e240000000000000000f5348413235363a73656c6563"
        "746564"
        "0000000c61646d696e2d706f6c6963792938ec19a32c7045d0a8dcc48d3e4956a1523968"
        "85fc75"
        "e540857794a6d70819000000020000000b2f7573722f62696e2f6964000000062d2d7573"
        "657200"
        "00000b2f7573722f62696e2f69640000000c6465763a696e6f3a6d6f6465000000012f00"
        "00000f"
        "73746f636b2d706b657865632d7631000000000d7265717565737465722d6b6579000003"
        "e8"};
    constexpr std::string_view approval_golden{
        "5041500200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
        "1c1d1e"
        "1f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000000"
        "0f5348"
        "413235363a73656c6563746564c6c233e24db1af37508e41ee7a43145e6d6eca54357048"
        "d37a2b"
        "8a8dc01f4dd2"};
    const auto original = v2_challenge();
    if (!original.has_value() || hex(original->origin_proof_binding.value) != binding_golden) {
        return false;
    }
    const auto encoded = privilege::encode_challenge_v2(*original);
    if (!encoded.has_value() || hex(*encoded) != challenge_golden) {
        return false;
    }
    const auto decoded = privilege::decode_challenge_v2(*encoded);
    if (!decoded.has_value() || decoded->protocol_version != original->protocol_version ||
        decoded->purpose != original->purpose ||
        decoded->request_id.value != original->request_id.value ||
        decoded->target_nonce.value != original->target_nonce.value ||
        decoded->broker_boot_identity.value != original->broker_boot_identity.value ||
        decoded->policy_generation != original->policy_generation ||
        decoded->route_id.value != original->route_id.value ||
        decoded->approval_deadline != original->approval_deadline ||
        decoded->requester.pinned_key != original->requester.pinned_key ||
        decoded->target.pinned_key != original->target.pinned_key ||
        decoded->seat.pinned_key != original->seat.pinned_key ||
        decoded->attested_original_caller.uid != original->attested_original_caller.uid ||
        decoded->attested_original_caller.pid != original->attested_original_caller.pid ||
        decoded->attested_original_caller.start_identity !=
            original->attested_original_caller.start_identity ||
        decoded->origin_proof_binding.value != original->origin_proof_binding.value ||
        decoded->invocation.argv != original->invocation.argv) {
        return false;
    }
    auto trailing = *encoded;
    trailing.push_back(std::byte{0});
    if (privilege::decode_challenge_v2(trailing).has_value() ||
        privilege::decode_challenge(*encoded).has_value()) {
        return false;
    }
    auto wrong_v2_purpose = *encoded;
    wrong_v2_purpose.at(8U) = std::byte{7};
    if (privilege::decode_challenge_v2(wrong_v2_purpose).has_value()) {
        return false;
    }
    const auto v1 = privilege::encode_challenge(challenge());
    if (!v1.has_value() || privilege::decode_challenge_v2(*v1).has_value()) {
        return false;
    }
    auto zero_nonce = *original;
    zero_nonce.target_nonce = {};
    if (privilege::encode_challenge_v2(zero_nonce).has_value()) {
        return false;
    }
    auto oversized = *original;
    oversized.invocation.executable.path =
        privilege::Bytes{privilege::Limits::maximum_frame_bytes, std::byte{1}};
    if (privilege::encode_challenge_v2(oversized).has_value()) {
        return false;
    }
    auto changed_origin = *original;
    changed_origin.origin_proof_binding.value.front() ^= std::byte{0x01};
    const auto bound = privilege::approval_record_v2_for_challenge(*original);
    const auto changed = privilege::approval_record_v2_for_challenge(changed_origin);
    if (!bound.has_value() || !changed.has_value() ||
        bound->challenge_digest.value == changed->challenge_digest.value) {
        return false;
    }
    const auto approval = privilege::encode_approval_record_v2(*bound);
    if (!approval.has_value() || hex(*approval) != approval_golden) {
        return false;
    }
    const auto decoded_approval = privilege::decode_approval_record_v2(*approval);
    if (!decoded_approval.has_value() ||
        decoded_approval->request_id.value != bound->request_id.value ||
        decoded_approval->route_id.value != bound->route_id.value ||
        decoded_approval->target_nonce.value != bound->target_nonce.value ||
        decoded_approval->selected_key.value != bound->selected_key.value ||
        decoded_approval->challenge_digest.value != bound->challenge_digest.value ||
        privilege::decode_approval_record(*approval).has_value()) {
        return false;
    }
    auto trailing_approval = *approval;
    trailing_approval.push_back(std::byte{0});
    if (privilege::decode_approval_record_v2(trailing_approval).has_value()) {
        return false;
    }
    const auto v1_approval = privilege::approval_record_for_challenge(challenge());
    if (!v1_approval.has_value()) {
        return false;
    }
    const auto v1_approval_bytes = privilege::encode_approval_record(*v1_approval);
    return v1_approval_bytes.has_value() &&
           !privilege::decode_approval_record_v2(*v1_approval_bytes).has_value();
}

[[nodiscard]] auto binary_v2_boot_identity_round_trips() -> bool {
    auto source = v2_challenge();
    if (!source.has_value()) {
        return false;
    }
    source->broker_boot_identity.value = {
        std::byte{0x00}, std::byte{0xff}, std::byte{0x80}, std::byte{0x01}, std::byte{0x02},
        std::byte{0x03}, std::byte{0x04}, std::byte{0x05}, std::byte{0x06}, std::byte{0x07},
        std::byte{0x08}, std::byte{0x09}, std::byte{0x0a}, std::byte{0x0b}, std::byte{0x0c},
        std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f}, std::byte{0x10}, std::byte{0x11},
        std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16},
        std::byte{0x17}, std::byte{0x18}, std::byte{0x19}, std::byte{0x1a}, std::byte{0x1b},
        std::byte{0x1c}, std::byte{0x1d},
    };
    const auto encoded = privilege::encode_challenge_v2(*source);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_challenge_v2(*encoded)
                             : privilege::Result<privilege::ChallengeV2>{
                                   std::unexpected{privilege::Error::invalid_input}};
    auto v1 = challenge();
    v1.broker_boot_identity = source->broker_boot_identity;
    return encoded.has_value() && decoded.has_value() &&
           decoded->broker_boot_identity.value == source->broker_boot_identity.value &&
           !privilege::encode_challenge(v1).has_value();
}

// The v4 vectors file is a fixed-layout document. These helpers read only the
// keys the test needs and ignore the rest on purpose, so a new descriptive key
// does not break the build.
[[nodiscard]] auto v4_vectors_from_schema() -> std::optional<std::string> {
    const std::filesystem::path test_source{__FILE__};
    const auto repository =
        test_source.parent_path().parent_path().parent_path().parent_path().lexically_normal();
    std::ifstream input{repository / "privilege/protocol-v4.json"};
    if (!input) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

// Returns the text from the first `marker` at or after `from` to the end of
// `document`.
[[nodiscard]] auto section_after(const std::string_view document, const std::string_view marker,
                                 const std::size_t from = 0U) -> std::optional<std::size_t> {
    const auto found = document.find(marker, from);
    return found == std::string_view::npos ? std::nullopt : std::optional<std::size_t>{found};
}

// Reads the quoted string value of `"name": "..."` at or after `from`, bounded
// by `limit`.
[[nodiscard]] auto string_value(const std::string_view document, const std::string_view name,
                                const std::size_t from, const std::size_t limit = std::string::npos)
    -> std::optional<std::string> {
    const std::string marker = "\"" + std::string{name} + "\": \"";
    const auto found = section_after(document, marker, from);
    if (!found.has_value() || *found >= limit) {
        return std::nullopt;
    }
    const auto begin = *found + marker.size();
    const auto end = document.find('"', begin);
    if (end == std::string_view::npos || end > limit) {
        return std::nullopt;
    }
    return std::string{document.substr(begin, end - begin)};
}

[[nodiscard]] auto number_value(const std::string_view document, const std::string_view name,
                                const std::size_t from, const std::size_t limit = std::string::npos)
    -> std::optional<std::size_t> {
    const std::string marker = "\"" + std::string{name} + "\": ";
    const auto found = section_after(document, marker, from);
    if (!found.has_value() || *found >= limit) {
        return std::nullopt;
    }
    std::size_t position = *found + marker.size();
    std::size_t value{};
    bool any{};
    while (position < document.size() && document[position] >= '0' && document[position] <= '9') {
        value = value * 10U + static_cast<std::size_t>(document[position] - '0');
        any = true;
        ++position;
    }
    return any ? std::optional<std::size_t>{value} : std::nullopt;
}

[[nodiscard]] auto string_array(const std::string_view document, const std::string_view name,
                                const std::size_t from) -> std::optional<std::vector<std::string>> {
    const std::string marker = "\"" + std::string{name} + "\": [";
    const auto found = section_after(document, marker, from);
    if (!found.has_value()) {
        return std::nullopt;
    }
    const auto end = document.find(']', *found);
    if (end == std::string_view::npos) {
        return std::nullopt;
    }
    std::vector<std::string> result;
    std::size_t position = *found + marker.size();
    while (true) {
        const auto open = document.find('"', position);
        if (open == std::string_view::npos || open > end) {
            return result;
        }
        const auto close = document.find('"', open + 1U);
        if (close == std::string_view::npos || close > end) {
            return std::nullopt;
        }
        result.emplace_back(document.substr(open + 1U, close - open - 1U));
        position = close + 1U;
    }
}

[[nodiscard]] auto from_hex(const std::string_view text) -> std::optional<privilege::Bytes> {
    const auto nibble = [](const char character) -> int {
        if (character >= '0' && character <= '9') {
            return character - '0';
        }
        return character >= 'a' && character <= 'f' ? character - 'a' + 10 : -1;
    };
    if (text.size() % 2U != 0U) {
        return std::nullopt;
    }
    privilege::Bytes result;
    result.reserve(text.size() / 2U);
    for (std::size_t index{}; index < text.size(); index += 2U) {
        const int high = nibble(text[index]);
        const int low = nibble(text[index + 1U]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>(high * 16 + low));
    }
    return result;
}

[[nodiscard]] auto v4_challenge() -> std::optional<privilege::ChallengeV2> {
    auto result = v2_challenge();
    if (!result.has_value()) {
        return std::nullopt;
    }
    result->protocol_version = 4U;
    result->purpose = privilege::SignedPurpose::challenge_v4;
    result->selected_key = {};
    result->allowed_keys = {{bytes("SHA256:fixture-0406")}, {bytes("SHA256:fixture-0407")}};
    result->hint_key = {bytes("SHA256:fixture-0407")};
    return result;
}

[[nodiscard]] auto v4_records_match_python_vectors() -> bool {
    const auto document = v4_vectors_from_schema();
    const auto challenge = v4_challenge();
    if (!document.has_value() || !challenge.has_value()) {
        return false;
    }
    const std::string_view text{*document};
    const auto challenge_hex = string_value(text, "golden_vector_hex", 0U);
    const auto approval_section = section_after(text, "\"approval_record\"");
    const auto key_section = section_after(text, "\"key_set_fingerprint\"");
    const auto limits_section = section_after(text, "\"limits\"");
    if (!challenge_hex.has_value() || !approval_section.has_value() || !key_section.has_value() ||
        !limits_section.has_value()) {
        return false;
    }
    const auto approval_hex = string_value(text, "golden_vector_hex", *approval_section);
    const auto used_key = string_value(text, "used_key", *approval_section);
    const auto fingerprint = string_value(text, "vector", *key_section);
    if (!approval_hex.has_value() || !used_key.has_value() || !fingerprint.has_value() ||
        number_value(text, "maximum_allowed_keys", *limits_section) !=
            privilege::Limits::maximum_allowed_keys ||
        number_value(text, "maximum_key_bytes", *limits_section) !=
            privilege::Limits::maximum_allowed_key_bytes) {
        return false;
    }
    const auto encoded = privilege::encode_challenge_v2(*challenge);
    if (!encoded.has_value() || hex(*encoded) != *challenge_hex ||
        !privilege::is_challenge_v4(*challenge)) {
        return false;
    }
    const auto decoded = privilege::decode_challenge_v2(*encoded);
    if (!decoded.has_value() || decoded->protocol_version != 4U ||
        decoded->purpose != privilege::SignedPurpose::challenge_v4 ||
        !decoded->selected_key.value.empty() || decoded->allowed_keys.size() != 2U ||
        !std::ranges::equal(
            decoded->allowed_keys, challenge->allowed_keys,
            [](const auto &left, const auto &right) { return left.value == right.value; }) ||
        decoded->hint_key.value != challenge->hint_key.value) {
        return false;
    }
    const auto reencoded = privilege::encode_challenge_v2(*decoded);
    if (!reencoded.has_value() || *reencoded != *encoded) {
        return false;
    }
    const privilege::HardwareKeyFingerprint key{bytes(*used_key)};
    const auto record = privilege::approval_record_for_onward_challenge(*challenge, key);
    if (!record.has_value() || record->protocol_version != 4U) {
        return false;
    }
    const auto approval = privilege::encode_approval_record_v2(*record);
    if (!approval.has_value() || hex(*approval) != *approval_hex) {
        return false;
    }
    const auto decoded_approval = privilege::decode_approval_record_v2(*approval);
    if (!decoded_approval.has_value() || decoded_approval->protocol_version != 4U ||
        decoded_approval->selected_key.value != key.value ||
        decoded_approval->challenge_digest.value != record->challenge_digest.value) {
        return false;
    }
    const auto digest = privilege::onward_challenge_digest(*challenge);
    if (!digest.has_value() || digest->value != record->challenge_digest.value) {
        return false;
    }
    const auto key_set = privilege::key_set_fingerprint(challenge->allowed_keys);
    if (!key_set.has_value() || key_set->value != bytes(*fingerprint)) {
        return false;
    }
    // A key outside the list and an unsorted or duplicate list never produce a
    // record or a set.
    const privilege::HardwareKeyFingerprint unlisted{bytes("SHA256:fixture-0408")};
    const auto &keys = challenge->allowed_keys;
    const std::vector<privilege::HardwareKeyFingerprint> reversed{keys[1], keys[0]};
    const std::vector<privilege::HardwareKeyFingerprint> duplicated{keys[0], keys[0]};
    return !privilege::approval_record_for_onward_challenge(*challenge, unlisted).has_value() &&
           !privilege::key_set_fingerprint(reversed).has_value() &&
           !privilege::key_set_fingerprint(duplicated).has_value() &&
           !privilege::key_set_fingerprint(std::span<const privilege::HardwareKeyFingerprint>{})
                .has_value();
}

// Mirrors the Python semantics: replace is bytes[:offset] + value +
// bytes[offset + len(value):] and the result may be longer than the golden
// frame.
[[nodiscard]] auto apply_negative_vector(const privilege::Bytes &golden,
                                         const std::string_view operation, const std::size_t offset,
                                         const privilege::Bytes &value)
    -> std::optional<privilege::Bytes> {
    if (operation == "replace") {
        if (offset > golden.size()) {
            return std::nullopt;
        }
        privilege::Bytes result{golden.begin(),
                                golden.begin() + static_cast<std::ptrdiff_t>(offset)};
        result.insert(result.end(), value.begin(), value.end());
        const auto tail = std::min(golden.size(), offset + value.size());
        result.insert(result.end(), golden.begin() + static_cast<std::ptrdiff_t>(tail),
                      golden.end());
        return result;
    }
    if (operation == "append") {
        privilege::Bytes result = golden;
        result.insert(result.end(), value.begin(), value.end());
        return result;
    }
    if (operation == "truncate") {
        if (offset > golden.size()) {
            return std::nullopt;
        }
        return privilege::Bytes{golden.begin(), golden.end() - static_cast<std::ptrdiff_t>(offset)};
    }
    return std::nullopt;
}

[[nodiscard]] auto v4_negative_vectors_refuse() -> bool {
    const auto document = v4_vectors_from_schema();
    if (!document.has_value()) {
        return false;
    }
    const std::string_view text{*document};
    const auto golden_hex = string_value(text, "golden_vector_hex", 0U);
    const auto section = section_after(text, "\"negative_vectors\": [");
    // The top-level array closes at two-space indent; later sections nest their own vectors.
    const auto section_end =
        section.has_value() ? section_after(text, "\n  ]", *section) : std::nullopt;
    const auto golden = golden_hex.has_value() ? from_hex(*golden_hex) : std::nullopt;
    if (!golden.has_value() || !section.has_value() || !section_end.has_value() ||
        !privilege::decode_challenge_v2(*golden).has_value()) {
        return false;
    }
    std::size_t count{};
    bool saw_nul{};
    bool saw_trailing_in_frame{};
    std::size_t position = *section;
    constexpr std::string_view name_marker{R"("name": ")"};
    while (true) {
        const auto start = section_after(text, name_marker, position);
        if (!start.has_value() || *start > *section_end) {
            break;
        }
        const auto next = section_after(text, name_marker, *start + name_marker.size());
        const auto limit = next.value_or(text.size());
        const auto name = string_value(text, "name", *start, limit);
        const auto operation = string_value(text, "operation", *start, limit);
        const auto offset = number_value(text, "offset", *start, limit);
        const auto value_hex = string_value(text, "value_hex", *start, limit).value_or("");
        const auto value = from_hex(value_hex);
        if (!name.has_value() || !operation.has_value() || !offset.has_value() ||
            !value.has_value()) {
            return false;
        }
        const auto mutated = apply_negative_vector(*golden, *operation, *offset, *value);
        if (!mutated.has_value() || privilege::decode_challenge_v2(*mutated).has_value()) {
            return false;
        }
        saw_nul = saw_nul || *name == "nul_in_key";
        saw_trailing_in_frame = saw_trailing_in_frame || *name == "trailing_in_frame";
        ++count;
        position = *start + name_marker.size();
    }
    return count >= 12U && saw_nul && saw_trailing_in_frame;
}

[[nodiscard]] auto key_label_vectors_match() -> bool {
    const auto document = v4_vectors_from_schema();
    if (!document.has_value()) {
        return false;
    }
    const std::string_view text{*document};
    const auto section = section_after(text, "\"key_labels\"");
    const auto limits = section_after(text, "\"limits\"");
    if (!section.has_value() || !limits.has_value() ||
        number_value(text, "maximum_label_bytes", *limits) != 16U) {
        return false;
    }
    const auto valid = string_array(text, "valid_hex", *section);
    const auto invalid = string_array(text, "invalid_hex", *section);
    if (!valid.has_value() || !invalid.has_value() || valid->empty() || invalid->empty()) {
        return false;
    }
    for (const auto &entry : *valid) {
        const auto label = from_hex(entry);
        if (!label.has_value() || !privilege::valid_key_label(*label)) {
            return false;
        }
    }
    return std::ranges::all_of(*invalid, [](const std::string &entry) {
        const auto label = from_hex(entry);
        return label.has_value() && !privilege::valid_key_label(*label);
    });
}

[[nodiscard]] auto cross_version_refuses() -> bool {
    const auto v4 = v4_challenge();
    const auto v2 = v2_challenge();
    if (!v4.has_value() || !v2.has_value()) {
        return false;
    }
    const auto v4_frame = privilege::encode_challenge_v2(*v4);
    const auto v2_frame = privilege::encode_challenge_v2(*v2);
    const auto v2_record = privilege::approval_record_v2_for_challenge(*v2);
    const auto v2_digest = privilege::onward_challenge_digest(*v2);
    if (!v4_frame.has_value() || !v2_frame.has_value() || !v2_record.has_value() ||
        !v2_digest.has_value() || v2_digest->value != v2_record->challenge_digest.value) {
        return false;
    }
    // A v4 body under a v2 header and a v2 body under a v4 header both refuse.
    auto v4_under_v2 = *v4_frame;
    v4_under_v2.at(7U) = std::byte{2};
    auto v2_under_v4 = *v2_frame;
    v2_under_v4.at(7U) = std::byte{4};
    if (privilege::decode_challenge_v2(v4_under_v2).has_value() ||
        privilege::decode_challenge_v2(v2_under_v4).has_value()) {
        return false;
    }
    auto mismatched = *v4;
    mismatched.protocol_version = 2U;
    auto mismatched_purpose = *v2;
    mismatched_purpose.protocol_version = 4U;
    if (privilege::encode_challenge_v2(mismatched).has_value() ||
        privilege::encode_challenge_v2(mismatched_purpose).has_value()) {
        return false;
    }
    // PAP 0x04 under version 2 and PAP 0x02 under version 4 both refuse.
    const auto v4_record =
        privilege::approval_record_for_onward_challenge(*v4, v4->allowed_keys.front());
    const auto v4_record_bytes =
        v4_record.has_value()
            ? privilege::encode_approval_record_v2(*v4_record)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    const auto v2_record_bytes = privilege::encode_approval_record_v2(*v2_record);
    if (!v4_record_bytes.has_value() || !v2_record_bytes.has_value()) {
        return false;
    }
    auto pap4_version2 = *v4_record_bytes;
    pap4_version2.at(7U) = std::byte{2};
    auto pap2_version4 = *v2_record_bytes;
    pap2_version4.at(7U) = std::byte{4};
    // The v2 entry point for a v2 challenge also keeps working with the new
    // approval API.
    const auto onward = privilege::approval_record_for_onward_challenge(*v2, v2->selected_key);
    return !privilege::decode_approval_record_v2(pap4_version2).has_value() &&
           !privilege::decode_approval_record_v2(pap2_version4).has_value() &&
           !privilege::approval_record_v2_for_challenge(*v4).has_value() && onward.has_value() &&
           onward->challenge_digest.value == v2_record->challenge_digest.value &&
           onward->protocol_version == 2U &&
           !privilege::approval_record_for_onward_challenge(*v4, v2->selected_key).has_value();
}

// The PAP 0x04 record refuses, in both directions, a used key over 512 bytes or with a NUL, and
// refuses a truncated record or one with trailing bytes. The byte form is rebuilt by hand because
// the encoder refuses to produce the bad keys.
[[nodiscard]] auto v4_approval_record_negatives_refuse() -> bool {
    const auto v4 = v4_challenge();
    if (!v4.has_value()) {
        return false;
    }
    const auto record =
        privilege::approval_record_for_onward_challenge(*v4, v4->allowed_keys.front());
    const auto encoded =
        record.has_value()
            ? privilege::encode_approval_record_v2(*record)
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::invalid_input}};
    if (!encoded.has_value() || !privilege::decode_approval_record_v2(*encoded).has_value()) {
        return false;
    }
    // Magic, version, request, route and nonce precede the length-prefixed used key.
    constexpr std::size_t key_offset{4U + 4U + 16U + 16U + 32U};
    const auto with_key = [&encoded](const privilege::Bytes &key) {
        privilege::Bytes result{encoded->begin(),
                                encoded->begin() + static_cast<std::ptrdiff_t>(key_offset)};
        const auto size = static_cast<std::uint32_t>(key.size());
        for (const unsigned int shift : {24U, 16U, 8U, 0U}) {
            result.push_back(static_cast<std::byte>((size >> shift) & 0xFFU));
        }
        result.insert(result.end(), key.begin(), key.end());
        result.insert(result.end(), encoded->end() - 32, encoded->end());
        return result;
    };
    const privilege::Bytes at_limit(privilege::Limits::maximum_allowed_key_bytes, std::byte{'k'});
    const privilege::Bytes over_limit(privilege::Limits::maximum_allowed_key_bytes + 1U,
                                      std::byte{'k'});
    auto nul_key = bytes("SHA256:fixture-0406");
    nul_key.at(6U) = std::byte{};
    auto oversized = *record;
    oversized.selected_key.value = over_limit;
    auto nul_record = *record;
    nul_record.selected_key.value = nul_key;
    auto truncated = *encoded;
    truncated.pop_back();
    auto trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes truncated_key{encoded->begin(),
                                   encoded->begin() + static_cast<std::ptrdiff_t>(key_offset + 6U)};
    return with_key(record->selected_key.value) == *encoded &&
           privilege::decode_approval_record_v2(with_key(at_limit)).has_value() &&
           !privilege::decode_approval_record_v2(with_key(over_limit)).has_value() &&
           !privilege::encode_approval_record_v2(oversized).has_value() &&
           !privilege::decode_approval_record_v2(with_key(nul_key)).has_value() &&
           !privilege::encode_approval_record_v2(nul_record).has_value() &&
           !privilege::decode_approval_record_v2(truncated).has_value() &&
           !privilege::decode_approval_record_v2(truncated_key).has_value() &&
           !privilege::decode_approval_record_v2(trailing).has_value();
}

[[nodiscard]] auto onward_purpose_names_follow_version() -> bool {
    const auto v2 = v2_challenge();
    const auto v4 = v4_challenge();
    if (!v2.has_value() || !v4.has_value()) {
        return false;
    }
    const auto v2_record = privilege::approval_record_for_onward_challenge(*v2, v2->selected_key);
    const auto v4_record =
        privilege::approval_record_for_onward_challenge(*v4, v4->allowed_keys.front());
    if (!v2_record.has_value() || !v4_record.has_value()) {
        return false;
    }
    const auto same = [](const char *const actual, const std::string_view expected) {
        return actual != nullptr && std::string_view{actual} == expected;
    };
    return same(privilege::onward_challenge_helper_purpose(*v2), "challenge-v2") &&
           same(privilege::onward_approval_helper_purpose(*v2_record), "approval-v2") &&
           privilege::onward_challenge_signed_purpose(*v2) ==
               privilege::SignedPurpose::challenge_v2 &&
           same(privilege::onward_challenge_helper_purpose(*v4), "challenge-v4") &&
           same(privilege::onward_approval_helper_purpose(*v4_record), "approval-v4") &&
           privilege::onward_challenge_signed_purpose(*v4) ==
               privilege::SignedPurpose::challenge_v4 &&
           privilege::onward_challenge_wire_purpose(*v2) == std::byte{6} &&
           privilege::onward_challenge_wire_purpose(*v4) == std::byte{8};
}

} // namespace

auto main() -> int {
    constexpr std::string_view golden =
        "000001320000000101000102030405060708090a0b0c0d0e0f000102030405060708090a"
        "0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f0000000d626f6f742d6964656e74697479000000"
        "0000000007"
        "101112131415161718191a1b1c1d1e1f0000001bf08eb0000000000d7265717565737465"
        "722d6b6579"
        "0000000a7461726765742d6b657900000008736561742d6b6579000003e8000010920000"
        "00000001e240"
        "000000000000000f5348413235363a73656c65637465640000000c61646d696e2d706f6c"
        "69637900000002"
        "0000000b2f7573722f62696e2f6964000000062d2d757365720000000b2f7573722f6269"
        "6e2f69640000"
        "000c6465763a696e6f3a6d6f6465000000012f0000000f73746f636b2d706b657865632d"
        "7631000000000d"
        "7265717565737465722d6b6579000003e8";
    const auto original = challenge();
    const auto encoded = privilege::encode_challenge(original);
    if (!encoded.has_value() || hex(*encoded) != golden) {
        return 1;
    }
    const auto decoded = privilege::decode_challenge(*encoded);
    if (!decoded.has_value() || decoded->protocol_version != original.protocol_version ||
        decoded->purpose != original.purpose ||
        decoded->request_id.value != original.request_id.value ||
        decoded->nonce.value != original.nonce.value ||
        decoded->broker_boot_identity.value != original.broker_boot_identity.value ||
        decoded->policy_generation != original.policy_generation ||
        decoded->route_id.value != original.route_id.value ||
        decoded->approval_deadline != original.approval_deadline ||
        decoded->requester.pinned_key != original.requester.pinned_key ||
        decoded->target.pinned_key != original.target.pinned_key ||
        decoded->seat.pinned_key != original.seat.pinned_key ||
        decoded->caller.uid != original.caller.uid || decoded->caller.pid != original.caller.pid ||
        decoded->caller.start_identity != original.caller.start_identity ||
        decoded->execution_uid != original.execution_uid ||
        decoded->selected_key.value != original.selected_key.value ||
        decoded->administrator_policy.digest != original.administrator_policy.digest ||
        decoded->invocation.argv != original.invocation.argv ||
        decoded->invocation.executable.path != original.invocation.executable.path ||
        decoded->invocation.executable.file_identity !=
            original.invocation.executable.file_identity ||
        decoded->invocation.working_directory != original.invocation.working_directory ||
        decoded->invocation.environment_policy.digest !=
            original.invocation.environment_policy.digest ||
        decoded->invocation.stdin_policy != original.invocation.stdin_policy ||
        decoded->invocation.output_recipient.machine.pinned_key !=
            original.invocation.output_recipient.machine.pinned_key ||
        decoded->invocation.output_recipient.uid != original.invocation.output_recipient.uid) {
        return 1;
    }
    auto trailing = *encoded;
    trailing.push_back(std::byte{0});
    if (privilege::decode_challenge(trailing).has_value()) {
        return 1;
    }
    auto too_large_deadline = *encoded;
    too_large_deadline.at(98U) = std::byte{0x80};
    if (privilege::decode_challenge(too_large_deadline).has_value()) {
        return 1;
    }
    auto invalid_argument = original;
    invalid_argument.invocation.argv.front().push_back(std::byte{0});
    if (privilege::encode_challenge(invalid_argument).has_value()) {
        return 1;
    }
    auto empty_argument = original;
    empty_argument.invocation.argv = {bytes("/usr/bin/id"), bytes("")};
    const auto empty_encoded = privilege::encode_challenge(empty_argument);
    if (!empty_encoded.has_value()) {
        return 1;
    }
    const auto empty_decoded = privilege::decode_challenge(*empty_encoded);
    if (!empty_decoded.has_value() ||
        empty_decoded->invocation.argv != empty_argument.invocation.argv) {
        return 1;
    }
    if (!invocation_digest_is_canonical(original.invocation)) {
        return 1;
    }
    if (!binary_environment_digest_round_trips()) {
        return 1;
    }

    privilege::ApprovalRecord approval{};
    approval.protocol_version = 1U;
    approval.request_id = original.request_id;
    approval.route_id = original.route_id;
    approval.nonce = original.nonce;
    approval.selected_key = original.selected_key;
    for (std::size_t index = 0; index < 32U; ++index) {
        approval.challenge_digest.value.push_back(static_cast<std::byte>(index + 32U));
    }
    const auto approval_golden = approval_vector_from_schema();
    const auto approval_bytes = privilege::encode_approval_record(approval);
    if (!approval_golden.has_value() || !approval_bytes.has_value() ||
        hex(*approval_bytes) != *approval_golden) {
        return 1;
    }
    const auto decoded_approval = privilege::decode_approval_record(*approval_bytes);
    if (!decoded_approval.has_value() ||
        decoded_approval->challenge_digest.value != approval.challenge_digest.value ||
        decoded_approval->selected_key.value != approval.selected_key.value) {
        return 1;
    }
    auto trailing_approval = *approval_bytes;
    trailing_approval.push_back(std::byte{0});
    if (privilege::decode_approval_record(trailing_approval).has_value()) {
        return 1;
    }
    auto wrong_purpose = *approval_bytes;
    wrong_purpose.at(1U) = std::byte{0x43};
    if (privilege::decode_approval_record(wrong_purpose).has_value()) {
        return 1;
    }
    const auto bound = privilege::approval_record_for_challenge(original);
    auto changed_challenge = original;
    changed_challenge.invocation.argv.back() = bytes("-u");
    const auto changed = privilege::approval_record_for_challenge(changed_challenge);
    constexpr std::string_view challenge_digest_golden =
        "15449795cbc01f1dbcf53783a6270cbdcaf26d064af5ec32f7ce058dd873d889";
    if (!bound.has_value() || hex(bound->challenge_digest.value) != challenge_digest_golden ||
        !changed.has_value() || bound->challenge_digest.value == changed->challenge_digest.value) {
        return 1;
    }
    auto wrong_challenge_purpose = original;
    wrong_challenge_purpose.purpose = privilege::SignedPurpose::approval;
    return privilege::approval_record_for_challenge(wrong_challenge_purpose).has_value() ||
                   !v2_records_are_canonical() || !binary_v2_boot_identity_round_trips() ||
                   !v4_records_match_python_vectors() || !v4_negative_vectors_refuse() ||
                   !key_label_vectors_match() || !cross_version_refuses() ||
                   !onward_purpose_names_follow_version() || !v4_approval_record_negatives_refuse()
               ? 1
               : 0;
}
