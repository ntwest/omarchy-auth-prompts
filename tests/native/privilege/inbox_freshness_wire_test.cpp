#include "inbox_freshness_wire.hpp"

#include "broker.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <optional>
#include <string_view>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {
[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto identifier(const std::uint8_t first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> value{};
    for (std::size_t index{}; index < value.size(); ++index) {
        value[index] = static_cast<std::byte>(first + static_cast<std::uint8_t>(index));
    }
    return value;
}

template <std::size_t Size>
[[nodiscard]] auto identifier_bytes(const std::uint8_t first) -> privilege::Bytes {
    const std::array<std::byte, Size> value = identifier<Size>(first);
    return {value.begin(), value.end()};
}

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}

struct ApprovalEnvelopeFixture final {
    privilege::InboxApprovalEnvelope envelope;
    privilege::SignedChallengeV2 challenge;
};

[[nodiscard]] auto approval_envelope_fixture(const std::uint8_t seed)
    -> std::optional<ApprovalEnvelopeFixture> {
    auto requester_pin = bytes("requester-broker");
    requester_pin.push_back(static_cast<std::byte>(seed));
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("dev:ino:mode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment-policy-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = requester_pin}, .uid = 1'000U},
    };
    const auto invocation_digest = privilege::invocation_digest(invocation);
    if (!invocation_digest.has_value()) {
        return std::nullopt;
    }
    privilege::OriginAttestation attestation{
        .route_id = {.value = identifier<16U>(seed)},
        .request_id = {.value = identifier<16U>(static_cast<std::uint8_t>(seed + 0x20U))},
        .target_nonce = {.value = identifier<32U>(static_cast<std::uint8_t>(seed + 0x40U))},
        .requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 99U},
        .invocation_digest = *invocation_digest,
        .requester_broker = {.pinned_key = requester_pin},
        .signature = bytes("requester-origin-signature"),
    };
    attestation.signature.push_back(static_cast<std::byte>(seed));
    const auto origin_record = privilege::encode_origin_attestation_record(attestation);
    const auto origin_binding =
        origin_record.has_value()
            ? privilege::origin_proof_binding_digest(*origin_record, attestation.signature)
            : privilege::Result<privilege::OriginProofBindingDigest>{
                  std::unexpected{privilege::Error::invalid_input}};
    if (!origin_record.has_value() || !origin_binding.has_value()) {
        return std::nullopt;
    }
    const privilege::ChallengeV2 challenge{
        .protocol_version = 2U,
        .purpose = privilege::SignedPurpose::challenge_v2,
        .request_id = attestation.request_id,
        .target_nonce = attestation.target_nonce,
        .broker_boot_identity = {.value = bytes("target-boot")},
        .policy_generation = 7U,
        .route_id = attestation.route_id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = {.pinned_key = bytes("requester-machine-id")},
        .target = {.pinned_key = bytes("target-route")},
        .seat = {.pinned_key = bytes("seat-broker")},
        .attested_original_caller = attestation.requester_caller,
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:0406")},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = bytes("administrator-policy-v1")},
        .origin_proof_binding = *origin_binding,
        .invocation = invocation,
    };
    const auto challenge_frame = privilege::encode_challenge_v2(challenge);
    const auto approval_record = privilege::approval_record_v2_for_challenge(challenge);
    if (!challenge_frame.has_value() || !approval_record.has_value()) {
        return std::nullopt;
    }
    privilege::SignedChallengeV2 signed_challenge{
        .challenge = challenge,
        .frame = *challenge_frame,
        .signature = bytes("target-challenge-signature"),
        .signer = {.pinned_key = bytes("target-broker")},
        .origin_record = *origin_record,
        .origin_signature = attestation.signature,
        .origin_signer = attestation.requester_broker,
    };
    const auto tuple = privilege::encode_target_prepare_success_tuple(signed_challenge);
    if (!tuple.has_value()) {
        return std::nullopt;
    }
    return ApprovalEnvelopeFixture{
        .envelope =
            {
                .binding =
                    {
                        .route_id = challenge.route_id,
                        .scope_id =
                            {
                                .value = identifier<16U>(static_cast<std::uint8_t>(seed + 0x60U)),
                            },
                        .inbox_nonce =
                            {
                                .value = identifier<32U>(static_cast<std::uint8_t>(seed + 0x80U)),
                            },
                        .approval_session_nonce =
                            {
                                .value = identifier<32U>(static_cast<std::uint8_t>(seed + 0xA0U)),
                            },
                        .request_id = challenge.request_id,
                        .target_preflight_nonce = challenge.target_nonce,
                        .challenge_digest = approval_record->challenge_digest,
                    },
                .canonical_signed_target_challenge = *tuple,
                .origin_sidecar_record = *origin_record,
                .origin_sidecar_signature = attestation.signature,
                .requester_broker_pin = attestation.requester_broker.pinned_key,
            },
        .challenge = std::move(signed_challenge),
    };
}

[[nodiscard]] auto binding() -> privilege::InboxBinding {
    return {
        .route_id = {.value = identifier<16U>(0x01U)},
        .scope_id = {.value = identifier<16U>(0x21U)},
        .inbox_nonce = {.value = identifier<32U>(0x41U)},
        .approval_session_nonce = {.value = identifier<32U>(0x61U)},
        .request_id = {.value = identifier<16U>(0x81U)},
        .target_preflight_nonce = {.value = identifier<32U>(0x91U)},
        .challenge_digest = {.value = identifier_bytes<32U>(0xB1U)},
    };
}

[[nodiscard]] auto canonical_admission_request(const privilege::InboxBinding &value)
    -> privilege::Bytes {
    const auto encoded =
        privilege::encode_target_exchange_wire_request(privilege::TargetAdmissionProbeWireRequest{
            .request_id = value.request_id,
            .route_id = value.route_id,
            .seat_nonce = {.value = identifier<32U>(0xD1U)},
        });
    return encoded.value_or(privilege::Bytes{});
}

[[nodiscard]] auto admission_probe_requires_operation_seven() -> bool {
    const privilege::InboxBinding request_binding = binding();
    const privilege::InboxTargetRequest request{
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::admission_probe,
        .canonical_target_request = canonical_admission_request(request_binding),
    };
    const auto encoded = privilege::encode_inbox_admission_request(request);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_inbox_admission_request(*encoded, {})
                             : privilege::Result<privilege::InboxTargetRequest>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const privilege::InboxTargetRequest wrong_operation{
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::seat_boot_proof,
        .canonical_target_request = canonical_admission_request(request_binding),
    };
    return check(encoded.has_value(), "PIFA encodes operation 7") &&
           check(decoded.has_value(), "PIFA decodes operation 7") &&
           check(decoded->binding.request_id.value == request.binding.request_id.value,
                 "PIFA retains request binding") &&
           check(decoded->operation == privilege::TargetExchangeOperation::admission_probe,
                 "PIFA retains operation 7") &&
           check(!privilege::encode_inbox_admission_request(wrong_operation),
                 "PIFA refuses a non-admission PTXQ operation") &&
           check(!privilege::decode_inbox_admission_request(*encoded,
                                                            {.received_file_descriptors = 1U}),
                 "PIFA refuses descriptors");
}

[[nodiscard]] auto envelope_cancel_and_response_vectors_are_canonical() -> bool {
    const auto fixture = approval_envelope_fixture(0x01U);
    const auto foreign = approval_envelope_fixture(0x31U);
    if (!fixture.has_value() || !foreign.has_value()) {
        return check(false, "PIFM fixture creates canonical target tuple");
    }
    const privilege::InboxBinding request_binding = fixture->envelope.binding;
    const privilege::InboxApprovalEnvelope envelope = fixture->envelope;
    const auto encoded_envelope = privilege::encode_inbox_approval_envelope(envelope);
    const auto decoded_envelope =
        encoded_envelope.has_value()
            ? privilege::decode_inbox_approval_envelope(*encoded_envelope, {})
            : privilege::Result<privilege::InboxApprovalEnvelope>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto decoded_tuple = privilege::decode_target_prepare_success_tuple(
        fixture->envelope.canonical_signed_target_challenge);
    const auto delivered_envelope = privilege::encode_inbox_approval_delivery(envelope);
    const auto decoded_delivery =
        delivered_envelope.has_value()
            ? privilege::decode_inbox_approval_delivery(*delivered_envelope, {})
            : privilege::Result<privilege::InboxApprovalEnvelope>{
                  std::unexpected{privilege::Error::invalid_input}};
    const privilege::InboxApprovalReply approval_reply{
        .binding = request_binding,
        .canonical_approval_record = identifier_bytes<32U>(0x41U),
        .approval_signature = identifier_bytes<64U>(0x61U),
    };
    const auto delivered_reply = privilege::encode_inbox_approval_reply_delivery(approval_reply);
    const auto decoded_reply =
        delivered_reply.has_value()
            ? privilege::decode_inbox_approval_reply_delivery(*delivered_reply, {})
            : privilege::Result<privilege::InboxApprovalReply>{
                  std::unexpected{privilege::Error::invalid_input}};
    const auto encoded_cancel = privilege::encode_inbox_cancel_request(request_binding);
    const auto decoded_cancel = encoded_cancel.has_value()
                                    ? privilege::decode_inbox_cancel_request(*encoded_cancel, {})
                                    : privilege::Result<privilege::InboxBinding>{
                                          std::unexpected{privilege::Error::invalid_input}};
    const privilege::TargetExchangeWireResponse refusal{privilege::TargetExchangeWireRefusal{
        .operation = privilege::TargetExchangeOperation::admission_probe,
        .error = privilege::Error::denied,
    }};
    const auto canonical_refusal = privilege::encode_target_exchange_wire_response(refusal);
    const privilege::InboxTargetResponse response{
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::admission_probe,
        .canonical_target_response = canonical_refusal.value_or(privilege::Bytes{}),
    };
    const auto encoded_response = privilege::encode_inbox_target_response(response);
    const auto decoded_response =
        encoded_response.has_value()
            ? privilege::decode_inbox_target_response(*encoded_response, {})
            : privilege::Result<privilege::InboxTargetResponse>{
                  std::unexpected{privilege::Error::invalid_input}};
    const privilege::TargetExchangeWireResponse approve_refusal{
        privilege::TargetExchangeWireRefusal{
            .operation = privilege::TargetExchangeOperation::approve,
            .error = privilege::Error::denied,
        }};
    const auto canonical_approve = privilege::encode_target_exchange_wire_response(approve_refusal);
    const privilege::InboxTargetResponse approval_result{
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::approve,
        .canonical_target_response = canonical_approve.value_or(privilege::Bytes{}),
    };
    const auto encoded_approval = privilege::encode_inbox_approval_result(approval_result);
    const auto decoded_approval =
        encoded_approval.has_value()
            ? privilege::decode_inbox_approval_result(*encoded_approval, {})
            : privilege::Result<privilege::InboxTargetResponse>{
                  std::unexpected{privilege::Error::invalid_input}};
    auto foreign_challenge = envelope;
    foreign_challenge.canonical_signed_target_challenge =
        foreign->envelope.canonical_signed_target_challenge;
    auto foreign_origin = envelope;
    foreign_origin.origin_sidecar_record = foreign->envelope.origin_sidecar_record;
    auto foreign_signature = envelope;
    foreign_signature.origin_sidecar_signature = foreign->envelope.origin_sidecar_signature;
    auto foreign_pin = envelope;
    foreign_pin.requester_broker_pin = foreign->envelope.requester_broker_pin;
    auto substituted_target_nonce = envelope;
    substituted_target_nonce.binding.target_preflight_nonce.value.front() = std::byte{0xFE};
    auto substituted_request = envelope;
    substituted_request.binding.request_id.value.front() = std::byte{0xFE};
    auto substituted_route = envelope;
    substituted_route.binding.route_id.value.front() = std::byte{0xFE};
    auto substituted_digest = envelope;
    substituted_digest.binding.challenge_digest.value.front() = std::byte{0xFE};
    return check(encoded_envelope.has_value(), "PIFM encodes") &&
           check(delivered_envelope.has_value() && (*delivered_envelope)[3U] == std::byte{'D'},
                 "PIFD changes only delivery direction") &&
           check(decoded_delivery.has_value(), "PIFD decodes only as a delivery") &&
           check(decoded_reply.has_value(), "PIFR decodes only as a delivery") &&
           check(decoded_envelope.has_value(), "PIFM decodes") &&
           check(decoded_envelope->binding.inbox_nonce.value == request_binding.inbox_nonce.value,
                 "PIFM retains binding") &&
           check(decoded_tuple.has_value() && decoded_tuple->frame == fixture->challenge.frame &&
                     decoded_tuple->signature == fixture->challenge.signature &&
                     decoded_tuple->origin_record == fixture->challenge.origin_record &&
                     decoded_tuple->origin_signature == fixture->challenge.origin_signature,
                 "PIFM carries the exact signed target tuple") &&
           check(!privilege::encode_inbox_approval_envelope(foreign_challenge),
                 "PIFM refuses a valid foreign target challenge") &&
           check(!privilege::encode_inbox_approval_envelope(foreign_origin),
                 "PIFM refuses a foreign origin record") &&
           check(!privilege::encode_inbox_approval_envelope(foreign_signature),
                 "PIFM refuses a foreign origin signature") &&
           check(!privilege::encode_inbox_approval_envelope(foreign_pin),
                 "PIFM refuses a foreign requester pin") &&
           check(!privilege::encode_inbox_approval_envelope(substituted_target_nonce),
                 "PIFM refuses a substituted target nonce") &&
           check(!privilege::encode_inbox_approval_envelope(substituted_request),
                 "PIFM refuses a substituted request identifier") &&
           check(!privilege::encode_inbox_approval_envelope(substituted_route),
                 "PIFM refuses a substituted route identifier") &&
           check(!privilege::encode_inbox_approval_envelope(substituted_digest),
                 "PIFM refuses a substituted challenge digest") &&
           check(encoded_cancel.has_value() && decoded_cancel.has_value(), "PIFK round trips") &&
           check(!privilege::decode_inbox_cancel_request(*encoded_cancel,
                                                         {.received_file_descriptors = 1U}),
                 "PIFK refuses descriptors") &&
           check(encoded_response.has_value() && decoded_response.has_value(),
                 "PIFC round trips") &&
           check(decoded_response->operation == privilege::TargetExchangeOperation::admission_probe,
                 "PIFC retains admitted operation") &&
           check(encoded_approval.has_value() && decoded_approval.has_value(),
                 "PIFT round trips") &&
           check(!privilege::encode_inbox_target_response(approval_result),
                 "PIFC refuses approval operation");
}

[[nodiscard]] auto freshness_requests_bind_the_target_tuple() -> bool {
    const privilege::InboxBinding request_binding = binding();
    const privilege::SeatObservationContext context{
        .request_id = request_binding.request_id,
        .route_id = request_binding.route_id,
        .target_preflight_nonce = request_binding.target_preflight_nonce,
        .seat_broker = {.pinned_key = identifier_bytes<32U>(0x11U)},
        .seat_boot_identity = {.value = identifier_bytes<32U>(0x31U)},
    };
    const privilege::SignedSeatBootProof proof{
        .proof =
            {
                .request_id = context.request_id,
                .route_id = context.route_id,
                .target_preflight_nonce = context.target_preflight_nonce,
                .target_broker = {.pinned_key = identifier_bytes<32U>(0x51U)},
                .target_route = {.pinned_key = identifier_bytes<32U>(0x71U)},
                .seat_broker = context.seat_broker,
                .seat_route = {.pinned_key = identifier_bytes<32U>(0x91U)},
                .target_boot_identity = {.value = identifier_bytes<32U>(0xB1U)},
                .seat_boot_identity = context.seat_boot_identity,
            },
        .signature = identifier_bytes<64U>(0xD1U),
    };
    const auto canonical = privilege::encode_target_exchange_wire_request(
        privilege::TargetSeatBootProofWireRequest{.proof = proof});
    const privilege::InboxTargetRequest request{
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::seat_boot_proof,
        .canonical_target_request = canonical.value_or(privilege::Bytes{}),
    };
    auto substituted = request_binding;
    substituted.target_preflight_nonce.value.front() = std::byte{0xFE};
    const privilege::InboxTargetRequest wrong_binding{
        .binding = substituted,
        .operation = privilege::TargetExchangeOperation::seat_boot_proof,
        .canonical_target_request = canonical.value_or(privilege::Bytes{}),
    };
    const auto encoded = privilege::encode_inbox_target_request(request);
    const auto decoded = encoded.has_value()
                             ? privilege::decode_inbox_target_request(*encoded, {})
                             : privilege::Result<privilege::InboxTargetRequest>{
                                   std::unexpected{privilege::Error::invalid_input}};
    return check(canonical.has_value() && encoded.has_value() && decoded.has_value(),
                 "PIFB accepts a canonical bound boot proof") &&
           check(!privilege::encode_inbox_target_request(wrong_binding),
                 "PIFB refuses a substituted preflight nonce");
}

[[nodiscard]] auto expect_tokens(const bool present, const privilege::Bytes &frame,
                                 const std::string_view kind, const std::string_view operation,
                                 const bool decoded, const std::string_view label) -> bool {
    const privilege::PendingInboxFrame described = privilege::describe_pending_inbox_frame(frame);
    return check(present && described.kind != nullptr && described.operation != nullptr &&
                     std::string_view{described.kind} == kind &&
                     std::string_view{described.operation} == operation &&
                     described.decoded == decoded,
                 label);
}

[[nodiscard]] auto pending_inbox_frame_tokens_are_fixed() -> bool {
    const auto fixture = approval_envelope_fixture(0x01U);
    if (!fixture.has_value()) {
        return check(false, "pending frame fixture");
    }
    const privilege::InboxBinding request_binding = fixture->envelope.binding;
    const privilege::InboxApprovalEnvelope envelope = fixture->envelope;
    const auto delivered = privilege::encode_inbox_approval_delivery(envelope);
    const auto encoded_cancel = privilege::encode_inbox_cancel_request(request_binding);
    const auto canonical_refusal = privilege::encode_target_exchange_wire_response(
        privilege::TargetExchangeWireResponse{privilege::TargetExchangeWireRefusal{
            .operation = privilege::TargetExchangeOperation::admission_probe,
            .error = privilege::Error::denied,
        }});
    const auto encoded_response = privilege::encode_inbox_target_response({
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::admission_probe,
        .canonical_target_response = canonical_refusal.value_or(privilege::Bytes{}),
    });
    const auto canonical_approve = privilege::encode_target_exchange_wire_response(
        privilege::TargetExchangeWireResponse{privilege::TargetExchangeWireRefusal{
            .operation = privilege::TargetExchangeOperation::approve,
            .error = privilege::Error::denied,
        }});
    const auto encoded_approval = privilege::encode_inbox_approval_result({
        .binding = request_binding,
        .operation = privilege::TargetExchangeOperation::approve,
        .canonical_target_response = canonical_approve.value_or(privilege::Bytes{}),
    });
    privilege::Bytes response_prefix = encoded_response.value_or(privilege::Bytes{});
    if (response_prefix.size() > 182U) {
        response_prefix.resize(182U);
    }
    const privilege::Bytes short_frame{std::byte{1}, std::byte{2}, std::byte{3}};
    const privilege::Bytes unknown{
        std::byte{'X'}, std::byte{'X'}, std::byte{'X'}, std::byte{'X'}, std::byte{1},
    };
    privilege::Bytes helper_call{
        std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'A'}, std::byte{1}, std::byte{1},
    };
    helper_call.resize(39U);
    helper_call[38U] = std::byte{4};
    const privilege::Bytes helper_short{helper_call.begin(), helper_call.begin() + 6};
    const privilege::Bytes ready{
        std::byte{'S'}, std::byte{'I'}, std::byte{'R'}, std::byte{'R'}, std::byte{1},
    };
    const privilege::Bytes discovery{
        std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'D'}, std::byte{1}, std::byte{0},
    };
    const privilege::Bytes refusal{
        std::byte{'P'}, std::byte{'I'}, std::byte{'C'}, std::byte{'D'}, std::byte{1}, std::byte{1},
    };
    return expect_tokens(encoded_response.has_value(),
                         encoded_response.value_or(privilege::Bytes{}), "target_response",
                         "admission_probe", true, "PIFC names an admission probe") &&
           expect_tokens(encoded_response.has_value() && response_prefix.size() == 182U,
                         response_prefix, "target_response", "admission_probe", false,
                         "a cut PIFC names its operation without decoding") &&
           expect_tokens(true, short_frame, "short", "none", false, "three bytes are short") &&
           expect_tokens(true, unknown, "unrecognized", "none", false,
                         "an unknown magic stays unrecognized") &&
           expect_tokens(encoded_cancel.has_value(), encoded_cancel.value_or(privilege::Bytes{}),
                         "cancel", "cancel", true, "PIFK names cancel") &&
           expect_tokens(delivered.has_value(), delivered.value_or(privilege::Bytes{}),
                         "approval_delivery", "none", true, "PIFD names a delivery") &&
           expect_tokens(encoded_approval.has_value(),
                         encoded_approval.value_or(privilege::Bytes{}), "approval_result",
                         "approve", true, "PIFT names an approval result") &&
           expect_tokens(true, helper_call, "helper_call", "approval", false,
                         "SIHA names the helper operation") &&
           expect_tokens(true, helper_short, "helper_call", "truncated", false,
                         "a short SIHA does not invent an operation") &&
           expect_tokens(true, ready, "ready", "none", false, "SIRR names ready") &&
           expect_tokens(true, discovery, "discovery", "none", false, "PICD tag 0 is discovery") &&
           expect_tokens(true, refusal, "discovery_refusal", "none", false,
                         "PICD tag 1 is a discovery refusal");
}
} // namespace

auto main() -> int {
    return admission_probe_requires_operation_seven() &&
                   envelope_cancel_and_response_vectors_are_canonical() &&
                   freshness_requests_bind_the_target_tuple() &&
                   pending_inbox_frame_tokens_are_fixed()
               ? 0
               : 1;
}
