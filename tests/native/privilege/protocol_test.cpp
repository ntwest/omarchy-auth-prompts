#include "protocol.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>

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
    // INVARIANT: this fixture deliberately supplies a value outside StdinPolicy's supported domain.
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
        "0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000d626f6f742d6964656e746974"
        "790000000000000007101112131415161718191a1b1c1d1e1f0000001bf08eb0000000000d72"
        "65717565737465722d6b65790000000a7461726765742d6b657900000008736561742d6b6579"
        "000003e800001092000000000001e240000000000000000f5348413235363a73656c6563746564"
        "0000000c61646d696e2d706f6c6963792938ec19a32c7045d0a8dcc48d3e4956a152396885fc75"
        "e540857794a6d70819000000020000000b2f7573722f62696e2f6964000000062d2d7573657200"
        "00000b2f7573722f62696e2f69640000000c6465763a696e6f3a6d6f6465000000012f0000000f"
        "73746f636b2d706b657865632d7631000000000d7265717565737465722d6b6579000003e8"};
    constexpr std::string_view approval_golden{
        "5041500200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"
        "1f000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000000f5348"
        "413235363a73656c6563746564c6c233e24db1af37508e41ee7a43145e6d6eca54357048d37a2b"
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
                   !v2_records_are_canonical() || !binary_v2_boot_identity_round_trips()
               ? 1
               : 0;
}
