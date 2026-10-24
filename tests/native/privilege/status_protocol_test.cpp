#include "status_protocol.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>

namespace privilege = omarchy::privilege;

namespace {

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
                        std::byte{'b'},
                        std::byte{'o'},
                        std::byte{'o'},
                        std::byte{'t'},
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
        challenge_bytes->at(4) != std::byte{1}) {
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
    if (!proof_bytes.has_value() || proof_bytes->at(4) != std::byte{2} ||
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
        if (!encoded.has_value() || encoded->at(4) != std::byte{3}) {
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
    first = challenge();
    first.target_boot_identity.value.resize(129U, std::byte{'x'});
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
