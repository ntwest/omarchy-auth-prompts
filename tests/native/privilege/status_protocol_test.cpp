#include "status_protocol.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <string>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

auto hex(const privilege::Bytes &input) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(input.size() * 2U);
    for (const auto byte : input) {
        const auto value = std::to_integer<unsigned int>(byte);
        result.push_back(digits[value >> 4U]);
        result.push_back(digits[value & 0x0FU]);
    }
    return result;
}

constexpr std::string_view challenge_golden{
    "50535401010102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "00000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "0000000000000007"
    "000000020102000000020304"
    "000003e8"
    "00000006fc23ac00"};
constexpr std::string_view proof_golden{
    "50535401020102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    "000000020304000003e8"};
constexpr std::string_view outcome_golden{
    "50535401030102030405060708090a0b0c0d0e0f10"
    "2122232425262728292a2b2c2d2e2f30"
    "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    "030000002a"};
constexpr std::string_view challenge_digest_golden{
    "c09f7698a2123457514b10775e4b75b05333f24a7070655786c6144e69658a32"};

auto filled_id(const unsigned char first) -> privilege::RequestId {
    privilege::RequestId result{};
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

auto filled_route(const unsigned char first) -> privilege::RouteId {
    privilege::RouteId result{};
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

auto filled_nonce(const unsigned char first) -> privilege::Nonce {
    privilege::Nonce result{};
    for (std::size_t index{}; index < result.value.size(); ++index) {
        result.value[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

auto filled_digest() -> privilege::ChallengeDigest {
    privilege::ChallengeDigest result;
    for (unsigned char value{}; value < 32U; ++value) {
        result.value.push_back(static_cast<std::byte>(value + 1U));
    }
    return result;
}

auto challenge() -> privilege::StatusChallenge {
    return {
        .request_id = filled_id(1U),
        .route_id = filled_route(33U),
        .target_nonce = filled_nonce(65U),
        .target_boot_identity =
            {
                .value =
                    {
                        std::byte{0},  std::byte{1},  std::byte{2},  std::byte{3},  std::byte{4},
                        std::byte{5},  std::byte{6},  std::byte{7},  std::byte{8},  std::byte{9},
                        std::byte{10}, std::byte{11}, std::byte{12}, std::byte{13}, std::byte{14},
                        std::byte{15}, std::byte{16}, std::byte{17}, std::byte{18}, std::byte{19},
                        std::byte{20}, std::byte{21}, std::byte{22}, std::byte{23}, std::byte{24},
                        std::byte{25}, std::byte{26}, std::byte{27}, std::byte{28}, std::byte{29},
                        std::byte{30}, std::byte{31},
                    },
            },
        .policy_generation = 7U,
        .target_broker = {.pinned_key = {std::byte{1}, std::byte{2}}},
        .requester_broker = {.pinned_key = {std::byte{3}, std::byte{4}}},
        .requester_uid = 1'000U,
        .response_deadline = std::chrono::seconds{30},
    };
}

auto proof() -> privilege::StatusProof {
    const auto source = challenge();
    return {
        .request_id = source.request_id,
        .route_id = source.route_id,
        .target_nonce = source.target_nonce,
        .challenge_digest = filled_digest(),
        .requester_broker = source.requester_broker,
        .requester_uid = source.requester_uid,
    };
}

auto outcome(const privilege::ExecutionOutcome &value) -> privilege::StatusOutcome {
    const auto source = challenge();
    return {
        .request_id = source.request_id,
        .route_id = source.route_id,
        .target_nonce = source.target_nonce,
        .challenge_digest = filled_digest(),
        .outcome = value,
    };
}

auto test_roundtrip() -> bool {
    const auto first = challenge();
    const auto challenge_bytes = privilege::encode_status_challenge(first);
    if (!challenge_bytes.has_value() || challenge_bytes->size() > 512U ||
        hex(*challenge_bytes) != challenge_golden) {
        return false;
    }
    const auto challenge_digest = privilege::status_challenge_digest(first);
    if (!challenge_digest.has_value() || hex(challenge_digest->value) != challenge_digest_golden) {
        return false;
    }
    const auto decoded_challenge = privilege::decode_status_challenge(*challenge_bytes);
    if (!decoded_challenge.has_value() ||
        decoded_challenge->request_id.value != first.request_id.value ||
        decoded_challenge->route_id.value != first.route_id.value ||
        decoded_challenge->target_nonce.value != first.target_nonce.value ||
        decoded_challenge->target_boot_identity.value != first.target_boot_identity.value ||
        decoded_challenge->policy_generation != first.policy_generation ||
        decoded_challenge->target_broker.pinned_key != first.target_broker.pinned_key ||
        decoded_challenge->requester_broker.pinned_key != first.requester_broker.pinned_key ||
        decoded_challenge->requester_uid != first.requester_uid ||
        decoded_challenge->response_deadline != first.response_deadline ||
        privilege::encode_status_challenge(*decoded_challenge) != challenge_bytes) {
        return false;
    }
    const auto second = proof();
    const auto proof_bytes = privilege::encode_status_proof(second);
    const auto decoded_proof = proof_bytes.has_value()
                                   ? privilege::decode_status_proof(*proof_bytes)
                                   : privilege::Result<privilege::StatusProof>{
                                         std::unexpected{privilege::Error::invalid_input}};
    if (!proof_bytes.has_value() || hex(*proof_bytes) != proof_golden ||
        !decoded_proof.has_value() || decoded_proof->request_id.value != second.request_id.value ||
        decoded_proof->route_id.value != second.route_id.value ||
        decoded_proof->target_nonce.value != second.target_nonce.value ||
        decoded_proof->challenge_digest.value != second.challenge_digest.value ||
        decoded_proof->requester_uid != second.requester_uid ||
        decoded_proof->requester_broker.pinned_key != second.requester_broker.pinned_key ||
        privilege::encode_status_proof(*decoded_proof) != proof_bytes) {
        return false;
    }
    constexpr std::array statuses{0, 1, 2, 3, 4};
    for (const int status : statuses) {
        privilege::ExecutionOutcome value{privilege::Unknown{}};
        if (status == 1) {
            value = privilege::NotStarted{};
        } else if (status == 2) {
            value = privilege::Committed{};
        } else if (status == 3) {
            value = privilege::Finished{privilege::Exited{.status = 42}};
        } else if (status == 4) {
            value = privilege::Finished{privilege::Signaled{.signal = 9}};
        }
        const auto encoded = privilege::encode_status_outcome(outcome(value));
        if (!encoded.has_value() || (status == 3 && hex(*encoded) != outcome_golden)) {
            return false;
        }
        const auto decoded = privilege::decode_status_outcome(*encoded);
        const auto original = outcome(value);
        if (!decoded.has_value() || decoded->request_id.value != original.request_id.value ||
            decoded->route_id.value != original.route_id.value ||
            decoded->target_nonce.value != original.target_nonce.value ||
            decoded->challenge_digest.value != original.challenge_digest.value ||
            decoded->outcome.index() != value.index() ||
            privilege::encode_status_outcome(*decoded) != encoded) {
            return false;
        }
    }
    return true;
}

auto test_rejection() -> bool {
    auto first = challenge();
    const auto original = privilege::encode_status_challenge(first);
    if (!original.has_value() || privilege::decode_status_proof(*original).has_value()) {
        return false;
    }
    auto tampered = *original;
    tampered.at(0) = std::byte{'Q'};
    if (privilege::decode_status_challenge(tampered).has_value()) {
        return false;
    }
    tampered = *original;
    tampered.push_back(std::byte{0});
    if (privilege::decode_status_challenge(tampered).has_value()) {
        return false;
    }
    tampered = *original;
    tampered.pop_back();
    if (privilege::decode_status_challenge(tampered).has_value()) {
        return false;
    }
    first.target_nonce = {};
    if (privilege::encode_status_challenge(first).has_value()) {
        return false;
    }
    first = challenge();
    first.response_deadline = std::chrono::seconds{601};
    if (privilege::encode_status_challenge(first).has_value()) {
        return false;
    }
    first.response_deadline = std::chrono::nanoseconds{0};
    if (privilege::encode_status_challenge(first).has_value() ||
        privilege::status_challenge_digest(first).has_value()) {
        return false;
    }
    first.response_deadline = std::chrono::seconds{600};
    if (!privilege::encode_status_challenge(first).has_value()) {
        return false;
    }
    first = challenge();
    first.target_boot_identity.value.pop_back();
    if (privilege::encode_status_challenge(first).has_value()) {
        return false;
    }
    first = challenge();
    first.target_boot_identity.value.push_back(std::byte{32});
    if (privilege::encode_status_challenge(first).has_value()) {
        return false;
    }
    auto second = proof();
    second.challenge_digest.value.pop_back();
    if (privilege::encode_status_proof(second).has_value()) {
        return false;
    }
    second = proof();
    second.requester_uid = 0U;
    if (privilege::encode_status_proof(second).has_value()) {
        return false;
    }
    const auto valid_proof = privilege::encode_status_proof(proof());
    if (!valid_proof.has_value() || privilege::decode_status_outcome(*valid_proof).has_value()) {
        return false;
    }
    auto malformed_proof = *valid_proof;
    malformed_proof.push_back(std::byte{0});
    if (privilege::decode_status_proof(malformed_proof).has_value()) {
        return false;
    }
    malformed_proof = *valid_proof;
    malformed_proof.pop_back();
    if (privilege::decode_status_proof(malformed_proof).has_value()) {
        return false;
    }
    const auto third = privilege::encode_status_outcome(outcome(privilege::Unknown{}));
    if (!third.has_value()) {
        return false;
    }
    auto invalid_tag = *third;
    constexpr std::size_t outcome_tag_offset{4U + 1U + 16U + 16U + 32U + 32U};
    invalid_tag.at(outcome_tag_offset) = std::byte{9};
    if (privilege::decode_status_outcome(invalid_tag).has_value()) {
        return false;
    }
    auto malformed_outcome = *third;
    malformed_outcome.push_back(std::byte{0});
    if (privilege::decode_status_outcome(malformed_outcome).has_value()) {
        return false;
    }
    if (privilege::encode_status_outcome(
            outcome(privilege::Finished{privilege::Exited{.status = 256}}))
            .has_value() ||
        privilege::encode_status_outcome(
            outcome(privilege::Finished{privilege::Signaled{.signal = 0}}))
            .has_value()) {
        return false;
    }
    return true;
}

} // namespace

auto main() -> int { return test_roundtrip() && test_rejection() ? 0 : 1; }
