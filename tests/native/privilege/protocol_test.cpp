#include "protocol.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

auto bytes(std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const auto character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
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
    if (privilege::invocation_digest(malformed).has_value()) {
        return false;
    }
    auto unsupported_stdin = original;
    // INVARIANT: this fixture deliberately supplies a value outside StdinPolicy's supported domain.
    unsupported_stdin.stdin_policy = static_cast<privilege::StdinPolicy>(1U);
    return !privilege::invocation_digest(unsupported_stdin).has_value();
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
    return privilege::approval_record_for_challenge(wrong_challenge_purpose).has_value() ? 1 : 0;
}
