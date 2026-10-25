#include "seat_popup_request_verifier.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;
namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view message) -> bool {
    if (!condition) {
        std::cerr << "failed: " << message << '\n';
    }
    return condition;
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

template <std::size_t Size>
[[nodiscard]] auto id(const std::byte value) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    result.fill(value);
    return result;
}

[[nodiscard]] auto broker(const std::uint8_t first) -> privilege::MachineIdentity {
    privilege::MachineIdentity result;
    constexpr std::array<unsigned char, 19U> header{
        0U, 0U, 0U, 11U, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0U, 0U, 0U, 32U,
    };
    for (const unsigned char byte : header) {
        result.pinned_key.push_back(static_cast<std::byte>(byte));
    }
    for (std::uint8_t offset{}; offset < 32U; ++offset) {
        result.pinned_key.push_back(static_cast<std::byte>(first + offset));
    }
    return result;
}

[[nodiscard]] auto policy() -> std::shared_ptr<const privilege::RootPolicy> {
    privilege::RouteEnrollment route{
        .route =
            {
                .id = {.value = id<16U>(std::byte{1})},
                .profile = {.value = bytes("profile")},
                .requester = {.pinned_key = bytes("Main")},
                .target = {.pinned_key = bytes("Basement")},
                .seat = {.pinned_key = bytes("Laptop")},
                .selected_key =
                    {
                        .value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                    },
                .policy_generation = 7U,
                .remaining_lifetime = std::chrono::seconds{60},
            },
        .requester_broker = broker(1U),
        .target_broker = broker(40U),
        .seat_broker = broker(80U),
        .allowed_keys =
            {
                {.value = bytes("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
                {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
            },
        .caller_uids = {1000U},
        .administrator_uids = {1000U},
    };
    auto
        created =
            privilege::RootPolicy::create(
                {
                    .boot_identity = {.value = privilege::Bytes(32U, std::byte{9})},
                    .profile = {.value = bytes("profile")},
                    .policy_generation = 7U,
                    .limits = {.maximum_approval_lifetime = std::chrono::seconds{120}},
                    .routes = {route},
                    .displayed_keys =
                        {
                            {
                                .label = bytes("0406"),
                                .fingerprint =
                                    {
                                        .value = bytes(
                                            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                                    },
                                .public_key = {},
                            },
                            {
                                .label = bytes("0407"),
                                .fingerprint =
                                    {
                                        .value =
                                            bytes("SHA256:"
                                                  "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                                    },
                                .public_key = {},
                            },
                        },
                });
    if (!created.has_value()) {
        return {};
    }
    return std::make_shared<const privilege::RootPolicy>(std::move(*created));
}

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("inode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment")},
        .output_recipient = {.machine = {.pinned_key = bytes("Main")}, .uid = 1000U},
    };
}

[[nodiscard]] auto target_route_id() -> privilege::RouteId {
    return {.value = id<16U>(std::byte{1})};
}

[[nodiscard]] auto target_boot_identity() -> privilege::BootIdentity {
    return {.value = privilege::Bytes(32U, std::byte{4})};
}

[[nodiscard]] auto challenge(const privilege::RootPolicy &root) -> privilege::ChallengeV2 {
    const auto *const route = root.find_route({.value = id<16U>(std::byte{1})});
    return {
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = {.value = id<16U>(std::byte{2})},
        .target_nonce = {.value = id<32U>(std::byte{3})},
        .broker_boot_identity = {.value = privilege::Bytes(32U, std::byte{4})},
        .policy_generation = root.policy_generation(),
        .route_id = route->route.id,
        .approval_deadline = std::chrono::seconds{30},
        .requester = route->route.requester,
        .target = route->route.target,
        .seat = route->route.seat,
        .attested_original_caller = {.uid = 1000U, .pid = 44, .start_identity = 55U},
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")},
        .administrator_policy = {.digest = bytes("1000")},
        .origin_proof_binding = {.value = privilege::Bytes(32U, std::byte{5})},
        .invocation = invocation(),
    };
}

class FixtureSignatureVerifier final : public privilege::PopupSignedRecordVerifier {
  public:
    [[nodiscard]] auto verify_target_challenge(const privilege::MachineIdentity &identity,
                                               const privilege::ByteView record,
                                               const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++target_calls;
        target_identity = identity;
        target_record.assign(record.begin(), record.end());
        target_signature.assign(signature.begin(), signature.end());
        return target_result;
    }
    [[nodiscard]] auto verify_origin_proof(const privilege::MachineIdentity &identity,
                                           const privilege::ByteView record,
                                           const privilege::ByteView signature) const
        -> privilege::Result<void> override {
        ++origin_calls;
        origin_identity = identity;
        origin_record.assign(record.begin(), record.end());
        origin_signature.assign(signature.begin(), signature.end());
        return origin_result;
    }
    mutable unsigned int target_calls{};
    mutable unsigned int origin_calls{};
    mutable privilege::MachineIdentity target_identity{};
    mutable privilege::MachineIdentity origin_identity{};
    mutable privilege::Bytes target_record;
    mutable privilege::Bytes target_signature;
    mutable privilege::Bytes origin_record;
    mutable privilege::Bytes origin_signature;
    privilege::Result<void> target_result;
    privilege::Result<void> origin_result;
};

class FixtureAccounts final : public privilege::PopupAccountResolver {
  public:
    [[nodiscard]] auto name_for(const privilege::UserId uid) const
        -> privilege::Result<privilege::Bytes> override {
        return uid == 1000U ? privilege::Result<privilege::Bytes>{bytes("ntw")}
                            : privilege::Result<privilege::Bytes>{bytes("root")};
    }
};

[[nodiscard]] auto request(const privilege::RootPolicy &root)
    -> privilege::Result<privilege::SeatPopupAdmissionRequest> {
    auto signed_challenge = challenge(root);
    const auto digest = privilege::invocation_digest(signed_challenge.invocation);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    privilege::OriginAttestation origin{
        .route_id = signed_challenge.route_id,
        .request_id = signed_challenge.request_id,
        .target_nonce = signed_challenge.target_nonce,
        .requester_caller = signed_challenge.attested_original_caller,
        .invocation_digest = *digest,
        .requester_broker = root.find_route(signed_challenge.route_id)->requester_broker,
        .signature = bytes("origin-signature"),
    };
    const auto origin_record = privilege::encode_origin_attestation_record(origin);
    if (!origin_record.has_value()) {
        return std::unexpected{origin_record.error()};
    }
    const auto binding = privilege::origin_proof_binding_digest(*origin_record, origin.signature);
    if (!binding.has_value()) {
        return std::unexpected{binding.error()};
    }
    signed_challenge.origin_proof_binding = *binding;
    const auto encoded_challenge = privilege::encode_challenge_v2(signed_challenge);
    if (!encoded_challenge.has_value()) {
        return std::unexpected{encoded_challenge.error()};
    }
    privilege::SeatPopupAdmissionRequest result{
        .route_id = signed_challenge.route_id,
        .target_challenge_record = *encoded_challenge,
        .target_challenge_signature = bytes("target-signature"),
        .origin_proof_record = *origin_record,
        .origin_proof_signature = origin.signature,
    };
    return result;
}

auto test_verified_records_derive_the_popup_card() -> bool {
    const auto root = policy();
    if (!check(root != nullptr, "fixture policy constructs")) {
        return false;
    }
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), std::move(signatures),
        std::make_unique<FixtureAccounts>());
    const auto value = request(*root);
    if (!check(value.has_value(), "fixture request encodes") ||
        !check(verifier.has_value(), "fixture verifier constructs")) {
        return false;
    }
    const auto verified = (*verifier)->verify(*value);
    return check(verified.has_value(), "verified request is accepted") &&
           check(seen->target_calls == 1U && seen->origin_calls == 1U,
                 "both exact records verify") &&
           check(seen->target_record == value->target_challenge_record &&
                     seen->target_signature == value->target_challenge_signature &&
                     seen->origin_record == value->origin_proof_record &&
                     seen->origin_signature == value->origin_proof_signature,
                 "helpers receive the exact signed bytes") &&
           check(seen->target_identity.pinned_key ==
                     root->find_route(value->route_id)->target_broker.pinned_key,
                 "target verifier uses enrolled target broker") &&
           check(seen->origin_identity.pinned_key ==
                     root->find_route(value->route_id)->requester_broker.pinned_key,
                 "origin verifier uses enrolled requester broker") &&
           check(verified->card.requester_label == bytes("Main") &&
                     verified->card.target_label == bytes("Basement") &&
                     verified->card.seat_label == bytes("Laptop"),
                 "card labels come from root route") &&
           check(verified->card.requesting_account == bytes("ntw") &&
                     verified->card.execution_account == bytes("root"),
                 "card accounts come from signed uids") &&
           check(verified->card.selected_key_label == bytes("0407") &&
                     verified->card.key_fingerprint.value ==
                         bytes("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
                 "key label comes from root enrollment") &&
           check(verified->target_challenge_digest.value.size() == 32U &&
                     verified->issuer_broker.pinned_key ==
                         root->find_route(value->route_id)->seat_broker.pinned_key &&
                     verified->approval_seat.pinned_key ==
                         root->find_route(value->route_id)->seat_broker.pinned_key,
                 "admission identities are root-owned");
}

auto test_origin_binding_mismatch_refuses_before_signature_helpers() -> bool {
    const auto root = policy();
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), std::move(signatures),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!value.has_value() || !verifier.has_value()) {
        return false;
    }
    value->origin_proof_signature = bytes("substituted");
    const auto result = (*verifier)->verify(*value);
    return check(!result.has_value(), "origin signature substitution is refused") &&
           check(seen->target_calls == 0U && seen->origin_calls == 0U,
                 "bad binding reaches no helper");
}

auto test_target_boot_and_output_recipient_must_match_trusted_session_and_route() -> bool {
    const auto root = policy();
    auto signatures = std::make_unique<FixtureSignatureVerifier>();
    const FixtureSignatureVerifier *const seen = signatures.get();
    const auto verifier = privilege::RootSeatPopupRequestVerifier::create_for_testing(
        root, target_route_id(), target_boot_identity(), std::move(signatures),
        std::make_unique<FixtureAccounts>());
    auto value = request(*root);
    if (!value.has_value() || !verifier.has_value()) {
        return false;
    }
    const auto decoded = privilege::decode_challenge_v2(value->target_challenge_record);
    if (!decoded.has_value()) {
        return false;
    }
    auto wrong_boot = *decoded;
    wrong_boot.broker_boot_identity.value.front() = std::byte{9};
    const auto boot_record = privilege::encode_challenge_v2(wrong_boot);
    if (!boot_record.has_value()) {
        return false;
    }
    value->target_challenge_record = *boot_record;
    const auto boot = (*verifier)->verify(*value);
    value = request(*root);
    if (!value.has_value()) {
        return false;
    }
    const auto decoded_output = privilege::decode_challenge_v2(value->target_challenge_record);
    if (!decoded_output.has_value()) {
        return false;
    }
    auto wrong_output = *decoded_output;
    wrong_output.invocation.output_recipient.uid = 2000U;
    const auto output_record = privilege::encode_challenge_v2(wrong_output);
    if (!output_record.has_value()) {
        return false;
    }
    value->target_challenge_record = *output_record;
    const auto output = (*verifier)->verify(*value);
    return check(!boot.has_value(), "target boot substitution is refused") &&
           check(!output.has_value(), "output recipient substitution is refused") &&
           check(seen->target_calls == 0U && seen->origin_calls == 0U,
                 "untrusted bindings reach no signature helper");
}

} // namespace

int main() {
    return test_verified_records_derive_the_popup_card() &&
                   test_origin_binding_mismatch_refuses_before_signature_helpers() &&
                   test_target_boot_and_output_recipient_must_match_trusted_session_and_route()
               ? 0
               : 1;
}
