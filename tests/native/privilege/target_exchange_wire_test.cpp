#include "broker.hpp"
#include "interactive_command_wire.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "status_protocol.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <iostream>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

static_assert(static_cast<std::uint8_t>(
                  privilege::TargetExchangeResultSignaturePurpose::target_exchange_result_v1) ==
              0xB8U);
static_assert(static_cast<std::uint8_t>(
                  privilege::TargetExchangeResultSignaturePurpose::target_admission_probe_v1) ==
              0xBAU);

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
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
[[nodiscard]] auto filled(const unsigned char first) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(first + index);
    }
    return result;
}

struct Fixture final {
    privilege::Invocation invocation;
    privilege::OriginAttestation attestation;
    privilege::Bytes origin_record;
    privilege::Bytes origin_signature;
    privilege::ChallengeV2 challenge;
    privilege::SignedChallengeV2 signed_challenge;
    privilege::Approval approval;
    privilege::StatusOutcome outcome;
};

[[nodiscard]] auto fixture() -> std::optional<Fixture> {
    const privilege::Invocation invocation{
        .argv = {bytes("/usr/bin/id"), bytes("--user")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("dev:ino:mode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("environment-policy-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = bytes("requester-broker")}, .uid = 1'000U},
    };
    const auto invocation_digest = privilege::invocation_digest(invocation);
    if (!invocation_digest.has_value()) {
        return std::nullopt;
    }
    privilege::OriginAttestation attestation{
        .route_id = {.value = filled<16U>(1U)},
        .request_id = {.value = filled<16U>(21U)},
        .target_nonce = {.value = filled<32U>(41U)},
        .requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 99U},
        .invocation_digest = *invocation_digest,
        .requester_broker = {.pinned_key = bytes("requester-broker")},
        .signature = bytes("requester-origin-signature"),
    };
    const auto origin_record = privilege::encode_origin_attestation_record(attestation);
    if (!origin_record.has_value()) {
        return std::nullopt;
    }
    const auto binding =
        privilege::origin_proof_binding_digest(*origin_record, attestation.signature);
    if (!binding.has_value()) {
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
        .requester = attestation.requester_broker,
        .target = {.pinned_key = bytes("target-route")},
        .seat = {.pinned_key = bytes("seat-broker")},
        .attested_original_caller = attestation.requester_caller,
        .execution_uid = 0U,
        .selected_key = {.value = bytes("SHA256:0406")},
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = bytes("administrator-policy-v1")},
        .origin_proof_binding = *binding,
        .invocation = invocation,
    };
    const auto frame = privilege::encode_challenge_v2(challenge);
    const auto approval_record = privilege::approval_record_v2_for_challenge(challenge);
    if (!frame.has_value() || !approval_record.has_value()) {
        return std::nullopt;
    }
    const privilege::SignedChallengeV2 signed_challenge{
        .challenge = challenge,
        .frame = *frame,
        .signature = bytes("target-challenge-signature"),
        .signer = {.pinned_key = bytes("target-broker")},
        .origin_record = *origin_record,
        .origin_signature = attestation.signature,
        .origin_signer = attestation.requester_broker,
    };
    const privilege::Approval approval{
        .protocol_version = approval_record->protocol_version,
        .purpose = privilege::SignedPurpose::approval_v2,
        .request_id = approval_record->request_id,
        .route_id = approval_record->route_id,
        .nonce = approval_record->target_nonce,
        .challenge_digest = approval_record->challenge_digest,
        .selected_key = approval_record->selected_key,
        .signature = bytes("hardware-approval-signature"),
        .user_present = true,
        .user_verified = true,
    };
    const privilege::StatusOutcome execution{
        .request_id = attestation.request_id,
        .route_id = attestation.route_id,
        .target_nonce = attestation.target_nonce,
        .challenge_digest = approval.challenge_digest,
        .outcome = privilege::Committed{},
    };
    return Fixture{
        .invocation = invocation,
        .attestation = std::move(attestation),
        .origin_record = *origin_record,
        .origin_signature = bytes("requester-origin-signature"),
        .challenge = challenge,
        .signed_challenge = signed_challenge,
        .approval = approval,
        .outcome = execution,
    };
}

[[nodiscard]] auto result_for(const Fixture &source,
                              const privilege::TargetExchangeOperation operation)
    -> std::optional<privilege::SignedTargetExecutionResult> {
    const privilege::TargetExecutionResult state{.operation = operation, .outcome = source.outcome};
    const auto record = privilege::encode_target_execution_result_record(state);
    if (!record.has_value()) {
        return std::nullopt;
    }
    return privilege::SignedTargetExecutionResult{
        .state = state,
        .record = *record,
        .signature = bytes("target-execution-signature"),
        .signer = source.challenge.target,
    };
}

[[nodiscard]] auto result_requires_exact_prepared_challenge() -> bool {
    const auto source = fixture();
    if (!source.has_value()) {
        return false;
    }
    const privilege::ExecutionResult execution{
        .request_id = source->challenge.request_id,
        .outcome = privilege::Committed{},
    };
    const auto bound = privilege::target_execution_result_for_challenge(
        privilege::TargetExchangeOperation::active_result, source->signed_challenge, execution);
    auto changed_frame = source->signed_challenge;
    changed_frame.frame.back() ^= std::byte{1};
    auto changed_request = execution;
    changed_request.request_id.value[0] ^= std::byte{1};
    const auto wrong_frame = privilege::target_execution_result_for_challenge(
        privilege::TargetExchangeOperation::active_result, changed_frame, execution);
    const auto wrong_request = privilege::target_execution_result_for_challenge(
        privilege::TargetExchangeOperation::active_result, source->signed_challenge,
        changed_request);
    const auto wrong_operation = privilege::target_execution_result_for_challenge(
        privilege::TargetExchangeOperation::prepare, source->signed_challenge, execution);
    return check(bound.has_value() &&
                     bound->outcome.request_id.value == source->challenge.request_id.value &&
                     bound->outcome.route_id.value == source->challenge.route_id.value &&
                     bound->outcome.target_nonce.value == source->challenge.target_nonce.value &&
                     bound->outcome.challenge_digest.value ==
                         source->approval.challenge_digest.value,
                 "result derives immutable challenge binding") &&
           check(!wrong_frame.has_value() && !wrong_request.has_value() &&
                     !wrong_operation.has_value(),
                 "result rejects changed challenge, request, and operation");
}

[[nodiscard]] auto prepare_response_binds_distinct_target_and_broker_identities() -> bool {
    const auto source = fixture();
    if (!source.has_value()) {
        return false;
    }
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetPrepareWireSuccess{.challenge = source->signed_challenge}});
    const auto decoded = response.has_value()
                             ? privilege::decode_target_exchange_wire_response(
                                   *response, metadata, privilege::TargetExchangeOperation::prepare)
                             : privilege::Result<privilege::TargetExchangeWireResponse>{
                                   std::unexpected{response.error()}};
    const auto *const prepared =
        decoded.has_value() ? std::get_if<privilege::TargetPrepareWireSuccess>(&*decoded) : nullptr;

    auto wrong_origin_signer = source->signed_challenge;
    wrong_origin_signer.origin_signer = {.pinned_key = bytes("other-requester-broker")};
    const auto wrong_origin_signer_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetPrepareWireSuccess{.challenge = wrong_origin_signer}});

    auto wrong_binding = source->signed_challenge;
    if (wrong_binding.challenge.origin_proof_binding.value.empty()) {
        return false;
    }
    wrong_binding.challenge.origin_proof_binding.value.front() ^= std::byte{1};
    const auto changed_frame = privilege::encode_challenge_v2(wrong_binding.challenge);
    if (!changed_frame.has_value()) {
        return false;
    }
    wrong_binding.frame = *changed_frame;
    const auto wrong_binding_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetPrepareWireSuccess{.challenge = wrong_binding}});

    return check(prepared != nullptr &&
                     prepared->challenge.challenge.target.pinned_key == bytes("target-route") &&
                     prepared->challenge.signer.pinned_key == bytes("target-broker"),
                 "prepare response retains distinct route and broker identities") &&
           check(!wrong_origin_signer_response.has_value(),
                 "prepare response rejects a mismatched requester-broker identity") &&
           check(!wrong_binding_response.has_value(),
                 "prepare response rejects a mismatched POR binding");
}

[[nodiscard]] auto prepare_success_tuple_is_shared_and_exact() -> bool {
    const auto source = fixture();
    if (!source.has_value()) {
        return false;
    }
    const auto tuple = privilege::encode_target_prepare_success_tuple(source->signed_challenge);
    const auto decoded = tuple.has_value() ? privilege::decode_target_prepare_success_tuple(*tuple)
                                           : privilege::Result<privilege::SignedChallengeV2>{
                                                 std::unexpected{privilege::Error::invalid_input}};
    privilege::Bytes trailing = tuple.value_or(privilege::Bytes{});
    trailing.push_back(std::byte{});
    const auto response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetPrepareWireSuccess{.challenge = source->signed_challenge}});
    const bool response_embeds_tuple =
        tuple.has_value() && response.has_value() && response->size() == tuple->size() + 7U &&
        std::ranges::equal(privilege::ByteView{response->data() + 7, tuple->size()}, *tuple);
    return check(decoded.has_value() && decoded->frame == source->signed_challenge.frame &&
                     decoded->origin_record == source->signed_challenge.origin_record,
                 "shared PREPARE tuple round-trips complete signed challenge") &&
           check(!privilege::decode_target_prepare_success_tuple(trailing).has_value(),
                 "shared PREPARE tuple rejects trailing bytes") &&
           check(response_embeds_tuple,
                 "PTXA PREPARE response uses the exact shared PREPARE tuple bytes");
}

[[nodiscard]] auto direct_prepare_bind_request_embeds_the_shared_tuple() -> bool {
    const auto source = fixture();
    if (!source.has_value()) {
        return false;
    }
    const privilege::QueueTicket ticket{.value = filled<32U>(0x81U)};
    const privilege::DirectQueuedPrepareBindRequest bind_request{
        .route_id = source->challenge.route_id,
        .request_id = source->challenge.request_id,
        .ticket = ticket,
        .challenge = source->signed_challenge,
    };
    const auto tuple = privilege::encode_target_prepare_success_tuple(source->signed_challenge);
    const auto encoded = privilege::encode_direct_queued_prepare_bind_request(bind_request);
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'I'}, std::byte{'P'}, std::byte{'B'}, std::byte{1},
    };
    expected.insert(expected.end(), source->challenge.route_id.value.begin(),
                    source->challenge.route_id.value.end());
    expected.insert(expected.end(), source->challenge.request_id.value.begin(),
                    source->challenge.request_id.value.end());
    expected.insert(expected.end(), ticket.value.begin(), ticket.value.end());
    if (tuple.has_value()) {
        expected.insert(expected.end(), tuple->begin(), tuple->end());
    }
    const auto decoded = encoded.has_value()
                             ? privilege::decode_direct_queued_prepare_bind_request(*encoded, {})
                             : privilege::Result<privilege::DirectQueuedPrepareBindRequest>{
                                   std::unexpected{privilege::Error::invalid_input}};
    privilege::Bytes wrong_version = encoded.value_or(privilege::Bytes{});
    privilege::Bytes trailing = encoded.value_or(privilege::Bytes{});
    privilege::Bytes oversized = encoded.value_or(privilege::Bytes{});
    if (wrong_version.size() > 4U) {
        wrong_version[4U] = std::byte{2};
    }
    trailing.push_back(std::byte{});
    oversized.resize(privilege::Limits::maximum_frame_bytes + 1U);
    return check(tuple.has_value() && encoded.has_value() && *encoded == expected,
                 "PIPB has fixed header, route, request, ticket, then exact shared tuple") &&
           check(decoded.has_value() && decoded->ticket.value == ticket.value &&
                     decoded->challenge.frame == source->signed_challenge.frame,
                 "PIPB decodes its complete shared target tuple") &&
           check(!privilege::decode_direct_queued_prepare_bind_request(wrong_version, {})
                         .has_value() &&
                     !privilege::decode_direct_queued_prepare_bind_request(trailing, {})
                          .has_value() &&
                     !privilege::decode_direct_queued_prepare_bind_request(oversized, {})
                          .has_value() &&
                     !privilege::decode_direct_queued_prepare_bind_request(
                          *encoded, {.received_file_descriptors = 1U})
                          .has_value(),
                 "PIPB refuses wrong version, trailing bytes, oversized frames, and descriptors");
}

[[nodiscard]] auto round_trips_seat_proof_and_observation() -> bool {
    const privilege::SeatObservationContext context{
        .request_id = {.value = filled<16U>(1U)},
        .route_id = {.value = filled<16U>(21U)},
        .target_preflight_nonce = {.value = filled<32U>(41U)},
        .seat_broker = {.pinned_key = bytes("seat-broker")},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{7})},
    };
    const privilege::SignedSeatBootProof boot{
        .proof =
            {
                .request_id = context.request_id,
                .route_id = context.route_id,
                .target_preflight_nonce = context.target_preflight_nonce,
                .target_broker = {.pinned_key = bytes("target-broker")},
                .target_route = {.pinned_key = bytes("target-route")},
                .seat_broker = context.seat_broker,
                .seat_route = {.pinned_key = bytes("seat-route")},
                .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{8})},
                .seat_boot_identity = context.seat_boot_identity,
            },
        .signature = bytes("boot-signature"),
    };
    const privilege::SeatFreshnessChallenge freshness{
        .context = context,
        .freshness_nonce = {.value = filled<32U>(61U)},
        .sequence = 1U,
    };
    const privilege::SignedSeatObservation observation{
        .observation =
            {
                .context = context,
                .freshness_nonce = freshness.freshness_nonce,
                .sequence = freshness.sequence,
                .state = privilege::SeatObservationState::unlocked,
            },
        .signature = bytes("observation-signature"),
    };
    const privilege::TargetExchangePacketMetadata metadata{};
    const auto boot_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetSeatBootProofWireRequest{.proof = boot});
    const auto observation_request = privilege::encode_target_exchange_wire_request(
        privilege::TargetSeatObservationWireRequest{.observation = observation});
    const auto boot_reply = privilege::encode_target_exchange_wire_response(
        privilege::TargetSeatBootProofWireSuccess{.challenge = freshness});
    const auto observation_reply = privilege::encode_target_exchange_wire_response(
        privilege::TargetSeatObservationWireSuccess{.next_challenge = freshness});
    if (!boot_request.has_value() || !observation_request.has_value() || !boot_reply.has_value() ||
        !observation_reply.has_value()) {
        return false;
    }
    const auto decoded_boot = privilege::decode_target_exchange_wire_request(*boot_request, {});
    const auto decoded_observation =
        privilege::decode_target_exchange_wire_request(*observation_request, {});
    const auto decoded_boot_reply = privilege::decode_target_exchange_wire_response(
        *boot_reply, metadata, privilege::TargetExchangeOperation::seat_boot_proof);
    const auto decoded_observation_reply = privilege::decode_target_exchange_wire_response(
        *observation_reply, metadata, privilege::TargetExchangeOperation::seat_observation);
    auto truncated = *boot_request;
    truncated.pop_back();
    const auto rejected = privilege::decode_target_exchange_wire_request(truncated, {});
    const auto wrong_operation = privilege::decode_target_exchange_wire_response(
        *boot_reply, metadata, privilege::TargetExchangeOperation::seat_observation);
    const auto *const parsed_boot =
        decoded_boot.has_value()
            ? std::get_if<privilege::TargetSeatBootProofWireRequest>(&*decoded_boot)
            : nullptr;
    const auto *const parsed_observation =
        decoded_observation.has_value()
            ? std::get_if<privilege::TargetSeatObservationWireRequest>(&*decoded_observation)
            : nullptr;
    const auto *const parsed_boot_reply =
        decoded_boot_reply.has_value()
            ? std::get_if<privilege::TargetSeatBootProofWireSuccess>(&*decoded_boot_reply)
            : nullptr;
    const auto *const parsed_observation_reply =
        decoded_observation_reply.has_value()
            ? std::get_if<privilege::TargetSeatObservationWireSuccess>(&*decoded_observation_reply)
            : nullptr;
    return check(parsed_boot != nullptr && parsed_boot->proof.signature == boot.signature &&
                     parsed_boot->proof.proof.request_id.value == context.request_id.value &&
                     parsed_observation != nullptr &&
                     parsed_observation->observation.signature == observation.signature &&
                     parsed_observation->observation.observation.context.request_id.value ==
                         context.request_id.value,
                 "seat proof and observation retain canonical signed records") &&
           check(parsed_boot_reply != nullptr &&
                     parsed_boot_reply->challenge.freshness_nonce.value ==
                         freshness.freshness_nonce.value &&
                     parsed_observation_reply != nullptr &&
                     parsed_observation_reply->next_challenge.sequence == freshness.sequence,
                 "target returns bounded freshness challenges") &&
           check(!rejected.has_value() && !wrong_operation.has_value(),
                 "truncated proof and crossed response operation refuse");
}

[[nodiscard]] auto decode_request_if_present(const privilege::Result<privilege::Bytes> &frame)
    -> privilege::Result<privilege::TargetExchangeWireRequest> {
    if (!frame.has_value()) {
        return std::unexpected{frame.error()};
    }
    return privilege::decode_target_exchange_wire_request(*frame, {});
}

[[nodiscard]] auto round_trips_closed_operation_set() -> bool {
    const auto source = fixture();
    const privilege::TargetExchangePacketMetadata no_descriptors{};
    if (!source.has_value()) {
        return false;
    }
    const auto approved_result = result_for(*source, privilege::TargetExchangeOperation::approve);
    const auto cancelled_result = result_for(*source, privilege::TargetExchangeOperation::cancel);
    const auto active_result =
        result_for(*source, privilege::TargetExchangeOperation::active_result);
    if (!approved_result.has_value() || !cancelled_result.has_value() ||
        !active_result.has_value()) {
        return false;
    }
    const privilege::TargetPrepareWireRequest prepare{
        .invocation = source->invocation,
        .attestation = source->attestation,
        .origin_record = source->origin_record,
        .origin_signature = source->origin_signature,
    };
    const privilege::TargetApproveWireRequest approve{.approval = source->approval};
    const privilege::TargetCancelWireRequest cancel{.request_id = source->attestation.request_id};
    const privilege::TargetActiveResultWireRequest active{
        .request_id = source->attestation.request_id,
    };
    const auto prepare_frame = privilege::encode_target_exchange_wire_request(prepare);
    const auto approve_frame = privilege::encode_target_exchange_wire_request(approve);
    const auto cancel_frame = privilege::encode_target_exchange_wire_request(cancel);
    const auto active_frame = privilege::encode_target_exchange_wire_request(active);
    const auto decoded_prepare = decode_request_if_present(prepare_frame);
    const auto decoded_approve = decode_request_if_present(approve_frame);
    const auto decoded_cancel = decode_request_if_present(cancel_frame);
    const auto decoded_active = decode_request_if_present(active_frame);
    const auto prepare_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetPrepareWireSuccess{.challenge = source->signed_challenge}});
    const auto approved_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetApproveWireSuccess{.result = *approved_result}});
    const auto cancel_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetCancelWireSuccess{.result = *cancelled_result}});
    const auto active_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetActiveResultWireSuccess{.result = *active_result}});
    const auto decoded_prepare_response =
        prepare_response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *prepare_response, no_descriptors, privilege::TargetExchangeOperation::prepare)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{prepare_response.error()}};
    const auto decoded_approved_response =
        approved_response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *approved_response, no_descriptors, privilege::TargetExchangeOperation::approve)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{approved_response.error()}};
    const auto decoded_cancel_response =
        cancel_response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *cancel_response, no_descriptors, privilege::TargetExchangeOperation::cancel)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{cancel_response.error()}};
    const auto decoded_active_response =
        active_response.has_value() ? privilege::decode_target_exchange_wire_response(
                                          *active_response, no_descriptors,
                                          privilege::TargetExchangeOperation::active_result)
                                    : privilege::Result<privilege::TargetExchangeWireResponse>{
                                          std::unexpected{active_response.error()}};
    const auto *const decoded_signed_challenge =
        decoded_prepare_response.has_value()
            ? std::get_if<privilege::TargetPrepareWireSuccess>(&*decoded_prepare_response)
            : nullptr;
    const auto *const decoded_signed_result =
        decoded_approved_response.has_value()
            ? std::get_if<privilege::TargetApproveWireSuccess>(&*decoded_approved_response)
            : nullptr;
    const auto *const decoded_cancel_result =
        decoded_cancel_response.has_value()
            ? std::get_if<privilege::TargetCancelWireSuccess>(&*decoded_cancel_response)
            : nullptr;
    const auto *const decoded_active_result =
        decoded_active_response.has_value()
            ? std::get_if<privilege::TargetActiveResultWireSuccess>(&*decoded_active_response)
            : nullptr;
    return check(prepare_frame.has_value() &&
                     privilege::is_target_exchange_wire_request(*prepare_frame),
                 "prepare has PTXQ magic") &&
           check(decoded_prepare.has_value() &&
                     std::holds_alternative<privilege::TargetPrepareWireRequest>(*decoded_prepare),
                 "prepare round trips canonical PIV and POR") &&
           check(decoded_approve.has_value() &&
                     std::get<privilege::TargetApproveWireRequest>(*decoded_approve)
                             .approval.signature == source->approval.signature,
                 "approve retains complete approval signature") &&
           check(
               decoded_cancel.has_value() &&
                   std::get<privilege::TargetCancelWireRequest>(*decoded_cancel).request_id.value ==
                       source->attestation.request_id.value,
               "cancel retains exact request id") &&
           check(decoded_active.has_value() &&
                     std::get<privilege::TargetActiveResultWireRequest>(*decoded_active)
                             .request_id.value == source->attestation.request_id.value,
                 "active-result retains exact request id") &&
           check(prepare_response.has_value() &&
                     privilege::is_target_exchange_wire_response(*prepare_response),
                 "prepare response has PTXA magic") &&
           check(decoded_signed_challenge != nullptr &&
                     decoded_signed_challenge->challenge.origin_record == source->origin_record &&
                     decoded_signed_challenge->challenge.origin_signature ==
                         source->origin_signature,
                 "prepare response retains signed ChallengeV2 and POR sidecar") &&
           check(decoded_signed_result != nullptr &&
                     decoded_signed_result->result.record == approved_result->record &&
                     decoded_signed_result->result.signer.pinned_key ==
                         source->challenge.target.pinned_key,
                 "approve response retains target-signed execution state") &&
           check(decoded_cancel_result != nullptr &&
                     decoded_cancel_result->result.state.operation ==
                         privilege::TargetExchangeOperation::cancel &&
                     decoded_cancel_result->result.record == cancelled_result->record,
                 "cancel response round trips an operation-bound result") &&
           check(decoded_active_result != nullptr &&
                     decoded_active_result->result.state.operation ==
                         privilege::TargetExchangeOperation::active_result &&
                     decoded_active_result->result.record == active_result->record,
                 "active-result response round trips an operation-bound result");
}

[[nodiscard]] auto round_trips_target_admission_probe() -> bool {
    const privilege::TargetExchangePacketMetadata metadata{};
    const privilege::TargetAdmissionProbe probe{
        .request_id = {.value = filled<16U>(1U)},
        .route_id = {.value = filled<16U>(21U)},
        .seat_nonce = {.value = filled<32U>(41U)},
        .challenge_digest = {.value = bytes("01234567890123456789012345678901")},
        .target_boot_identity =
            {
                .value =
                    [&] {
                        const auto value = filled<32U>(81U);
                        return privilege::Bytes{value.begin(), value.end()};
                    }(),
            },
        .remaining_lifetime = std::chrono::seconds{19},
    };
    const auto record = privilege::encode_target_admission_probe_record(probe);
    const auto decoded_record =
        record.has_value()
            ? privilege::decode_target_admission_probe_record(*record)
            : privilege::Result<privilege::TargetAdmissionProbe>{std::unexpected{record.error()}};
    const privilege::SignedTargetAdmissionProbe signed_probe{
        .probe = probe,
        .record = record.value_or(privilege::Bytes{}),
        .signature = bytes("probe-signature"),
        .signer = {.pinned_key = bytes("target-broker")},
    };
    const privilege::TargetAdmissionProbeWireRequest request{
        .request_id = probe.request_id,
        .route_id = probe.route_id,
        .seat_nonce = probe.seat_nonce,
    };
    const auto request_frame = privilege::encode_target_exchange_wire_request(request);
    const auto response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetAdmissionProbeWireSuccess{.proof = signed_probe}});
    const auto decoded_request =
        request_frame.has_value()
            ? privilege::decode_target_exchange_wire_request(*request_frame, metadata)
            : privilege::Result<privilege::TargetExchangeWireRequest>{
                  std::unexpected{request_frame.error()}};
    const auto decoded_response =
        response.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *response, metadata, privilege::TargetExchangeOperation::admission_probe)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{response.error()}};
    const auto *const decoded_success =
        decoded_response.has_value()
            ? std::get_if<privilege::TargetAdmissionProbeWireSuccess>(&*decoded_response)
            : nullptr;
    auto malformed = record.value_or(privilege::Bytes{});
    if (malformed.size() >= 8U) {
        std::fill(malformed.end() - 8, malformed.end(), std::byte{});
    }
    auto zero_digest = record.value_or(privilege::Bytes{});
    if (zero_digest.size() >= 100U) {
        std::fill(zero_digest.begin() + 68, zero_digest.begin() + 100, std::byte{});
    }
    return check(record.has_value() && record->size() == 140U && decoded_record.has_value() &&
                     decoded_record->remaining_lifetime == probe.remaining_lifetime,
                 "TAP record is canonical and fixed length") &&
           check(decoded_request.has_value() &&
                     std::get<privilege::TargetAdmissionProbeWireRequest>(*decoded_request)
                             .seat_nonce.value == probe.seat_nonce.value,
                 "admission probe request retains fresh seat nonce") &&
           check(decoded_success != nullptr &&
                     decoded_success->proof.record == signed_probe.record &&
                     decoded_success->proof.signer.pinned_key == signed_probe.signer.pinned_key,
                 "admission probe response retains separately signed proof") &&
           check(!privilege::decode_target_admission_probe_record(malformed).has_value(),
                 "TAP record refuses zero remaining lifetime") &&
           check(!privilege::decode_target_admission_probe_record(zero_digest).has_value(),
                 "TAP record refuses a zero challenge digest");
}

[[nodiscard]] auto rejects_untrusted_or_malformed_transport() -> bool {
    const auto source = fixture();
    const privilege::TargetExchangePacketMetadata no_descriptors{};
    if (!source.has_value()) {
        return false;
    }
    const auto approved_result = result_for(*source, privilege::TargetExchangeOperation::approve);
    const auto cancelled_result = result_for(*source, privilege::TargetExchangeOperation::cancel);
    if (!approved_result.has_value() || !cancelled_result.has_value()) {
        return false;
    }
    const auto request = privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetPrepareWireRequest{
            .invocation = source->invocation,
            .attestation = source->attestation,
            .origin_record = source->origin_record,
            .origin_signature = source->origin_signature,
        }});
    const auto response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetApproveWireSuccess{.result = *approved_result}});
    if (!request.has_value() || !response.has_value()) {
        return false;
    }
    auto truncated_request = *request;
    truncated_request.pop_back();
    auto trailing_request = *request;
    trailing_request.push_back(std::byte{});
    auto unknown_request = *request;
    unknown_request[5U] = std::byte{0x7FU};
    auto oversized_request = *request;
    oversized_request.resize(privilege::Limits::maximum_frame_bytes + 1U);
    auto truncated_response = *response;
    truncated_response.pop_back();
    auto trailing_response = *response;
    trailing_response.push_back(std::byte{});
    auto unknown_response = *response;
    unknown_response[5U] = std::byte{0x7FU};
    const privilege::TargetExchangePacketMetadata descriptors{.received_file_descriptors = 1U};
    const privilege::TargetExchangePacketMetadata packet_truncated{.packet_truncated = true};
    const privilege::TargetExchangePacketMetadata control_truncated{.control_truncated = true};
    auto missing_signature = source->approval;
    missing_signature.signature.clear();
    auto unknown_request_id = approved_result->state.outcome;
    unknown_request_id.request_id.value = filled<16U>(101U);
    const auto unknown_result = privilege::encode_target_execution_result_record(
        {.operation = privilege::TargetExchangeOperation::approve, .outcome = unknown_request_id});
    const auto wrong_operation_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetCancelWireSuccess{.result = *approved_result}});
    const auto wrong_operation_response_inverse =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetApproveWireSuccess{.result = *cancelled_result}});
    const auto cancel_response =
        privilege::encode_target_exchange_wire_response(privilege::TargetExchangeWireResponse{
            privilege::TargetCancelWireSuccess{.result = *cancelled_result}});
    if (!cancel_response.has_value()) {
        return false;
    }
    auto mismatched_inner_result = *cancel_response;
    constexpr std::size_t inner_result_operation_offset{17U};
    mismatched_inner_result[inner_result_operation_offset] = std::byte{4U};
    const auto signed_refusal = privilege::encode_target_exchange_wire_response(
        privilege::TargetExchangeWireResponse{privilege::TargetExchangeWireRefusal{
            .operation = privilege::TargetExchangeOperation::cancel,
            .error = privilege::Error::cancelled,
        }});
    const auto decoded_refusal =
        signed_refusal.has_value()
            ? privilege::decode_target_exchange_wire_response(
                  *signed_refusal, no_descriptors, privilege::TargetExchangeOperation::cancel)
            : privilege::Result<privilege::TargetExchangeWireResponse>{
                  std::unexpected{signed_refusal.error()}};
    const auto *const refusal =
        decoded_refusal.has_value()
            ? std::get_if<privilege::TargetExchangeWireRefusal>(&*decoded_refusal)
            : nullptr;
    return check(!privilege::decode_target_exchange_wire_request(truncated_request, {}).has_value(),
                 "truncated request refuses") &&
           check(!privilege::decode_target_exchange_wire_request(trailing_request, {}).has_value(),
                 "trailing scope, caller, or key-path bytes refuse") &&
           check(!privilege::decode_target_exchange_wire_request(unknown_request, {}).has_value(),
                 "unknown request operation refuses") &&
           check(!privilege::decode_target_exchange_wire_request(oversized_request, {}).has_value(),
                 "oversized request refuses") &&
           check(!privilege::decode_target_exchange_wire_request(*request, descriptors).has_value(),
                 "request file descriptors refuse") &&
           check(!privilege::decode_target_exchange_wire_request(*request, packet_truncated)
                      .has_value(),
                 "packet truncation metadata refuses") &&
           check(!privilege::decode_target_exchange_wire_request(*request, control_truncated)
                      .has_value(),
                 "control truncation metadata refuses") &&
           check(!privilege::encode_target_exchange_wire_request(
                      privilege::TargetExchangeWireRequest{
                          privilege::TargetApproveWireRequest{.approval = missing_signature}})
                      .has_value(),
                 "approval without its detached signature refuses") &&
           check(
               !privilege::decode_target_exchange_wire_response(
                    truncated_response, no_descriptors, privilege::TargetExchangeOperation::approve)
                    .has_value(),
               "truncated response refuses") &&
           check(
               !privilege::decode_target_exchange_wire_response(
                    trailing_response, no_descriptors, privilege::TargetExchangeOperation::approve)
                    .has_value(),
               "trailing response refuses") &&
           check(!privilege::decode_target_exchange_wire_response(
                      unknown_response, no_descriptors, privilege::TargetExchangeOperation::approve)
                      .has_value(),
                 "unknown response operation refuses") &&
           check(!privilege::decode_target_exchange_wire_response(
                      *response, descriptors, privilege::TargetExchangeOperation::approve)
                      .has_value(),
                 "response file descriptors refuse") &&
           check(!privilege::decode_target_exchange_wire_response(
                      *response, packet_truncated, privilege::TargetExchangeOperation::approve)
                      .has_value(),
                 "response packet truncation metadata refuses") &&
           check(!privilege::decode_target_exchange_wire_response(
                      *response, control_truncated, privilege::TargetExchangeOperation::approve)
                      .has_value(),
                 "response control truncation metadata refuses") &&
           check(!privilege::decode_target_exchange_wire_response(
                      *response, no_descriptors, privilege::TargetExchangeOperation::cancel)
                      .has_value(),
                 "operation confusion refuses") &&
           check(!wrong_operation_response.has_value() &&
                     !wrong_operation_response_inverse.has_value(),
                 "success envelope refuses a result signed for another "
                 "operation") &&
           check(!privilege::decode_target_exchange_wire_response(
                      mismatched_inner_result, no_descriptors,
                      privilege::TargetExchangeOperation::cancel)
                      .has_value(),
                 "cancel response refuses an active-result record") &&
           check(unknown_result.has_value() && *unknown_result != approved_result->record,
                 "execution records distinguish request ids") &&
           check(refusal != nullptr && refusal->error == privilege::Error::cancelled,
                 "typed refusal preserves requested operation");
}

// The fixture's v2 challenge reissued as v4 over two listed keys, and the approval a seat sends
// after signing it with key.
[[nodiscard]] auto v4_approval_for(const Fixture &source,
                                   const privilege::HardwareKeyFingerprint &key)
    -> std::optional<privilege::Approval> {
    auto challenge = source.challenge;
    challenge.protocol_version = 4U;
    challenge.purpose = privilege::SignedPurpose::challenge_v4;
    challenge.selected_key = {};
    challenge.allowed_keys = {{bytes("SHA256:0406")}, {bytes("SHA256:0407")}};
    challenge.hint_key = {bytes("SHA256:0407")};
    const auto record = privilege::approval_record_for_onward_challenge(challenge, key);
    if (!record.has_value()) {
        return std::nullopt;
    }
    return privilege::Approval{
        .protocol_version = record->protocol_version,
        .purpose = privilege::SignedPurpose::approval_v4,
        .request_id = record->request_id,
        .route_id = record->route_id,
        .nonce = record->target_nonce,
        .challenge_digest = record->challenge_digest,
        .selected_key = record->selected_key,
        .signature = bytes("hardware-approval-v4-signature"),
        .user_present = true,
        .user_verified = true,
    };
}

[[nodiscard]] auto encode_approve(const privilege::Approval &approval)
    -> privilege::Result<privilege::Bytes> {
    return privilege::encode_target_exchange_wire_request(
        privilege::TargetExchangeWireRequest{privilege::TargetApproveWireRequest{
            .approval = approval,
        }});
}

[[nodiscard]] auto decoded_approval(const privilege::ByteView frame)
    -> std::optional<privilege::Approval> {
    const auto decoded = privilege::decode_target_exchange_wire_request(frame, {});
    const auto *const approve =
        decoded.has_value() ? std::get_if<privilege::TargetApproveWireRequest>(&*decoded) : nullptr;
    return approve == nullptr ? std::nullopt : std::optional{approve->approval};
}

[[nodiscard]] auto same_approval(const privilege::Approval &left, const privilege::Approval &right)
    -> bool {
    return left.protocol_version == right.protocol_version && left.purpose == right.purpose &&
           left.request_id.value == right.request_id.value &&
           left.route_id.value == right.route_id.value && left.nonce.value == right.nonce.value &&
           left.challenge_digest.value == right.challenge_digest.value &&
           left.selected_key.value == right.selected_key.value &&
           left.signature == right.signature && left.user_present == right.user_present &&
           left.user_verified == right.user_verified;
}

[[nodiscard]] auto v4_approve_request_round_trips_either_listed_key() -> bool {
    const auto source = fixture();
    if (!source.has_value()) {
        return false;
    }
    bool valid = true;
    for (const auto *const label : {"SHA256:0406", "SHA256:0407"}) {
        const auto approval = v4_approval_for(*source, {bytes(label)});
        const auto frame = approval.has_value()
                               ? encode_approve(*approval)
                               : privilege::Result<privilege::Bytes>{
                                     std::unexpected{privilege::Error::invalid_input}};
        const auto decoded = frame.has_value() ? decoded_approval(*frame) : std::nullopt;
        valid = check(approval.has_value() && frame.has_value() && decoded.has_value() &&
                          same_approval(*decoded, *approval) && decoded->protocol_version == 4U &&
                          decoded->purpose == privilege::SignedPurpose::approval_v4,
                      "v4 approve request round-trips under protocol 4 and approval_v4") &&
                valid;
    }
    // The v2 request decodes exactly as before: protocol 2 under approval_v2.
    const auto v2_frame = encode_approve(source->approval);
    const auto v2_decoded = v2_frame.has_value() ? decoded_approval(*v2_frame) : std::nullopt;
    return check(v2_decoded.has_value() && same_approval(*v2_decoded, source->approval) &&
                     v2_decoded->purpose == privilege::SignedPurpose::approval_v2,
                 "v2 approve request round-trips under protocol 2 and approval_v2") &&
           valid;
}

[[nodiscard]] auto approve_request_refuses_mixed_version_and_purpose() -> bool {
    const auto source = fixture();
    const auto v4 =
        source.has_value() ? v4_approval_for(*source, {bytes("SHA256:0406")}) : std::nullopt;
    if (!source.has_value() || !v4.has_value()) {
        return false;
    }
    auto v4_under_v2_purpose = *v4;
    v4_under_v2_purpose.purpose = privilege::SignedPurpose::approval_v2;
    auto v2_under_v4_purpose = source->approval;
    v2_under_v4_purpose.purpose = privilege::SignedPurpose::approval_v4;
    auto unknown_version = *v4;
    unknown_version.protocol_version = 3U;
    auto v1_purpose = *v4;
    v1_purpose.purpose = privilege::SignedPurpose::approval;
    auto no_presence = *v4;
    no_presence.user_present = false;
    auto no_verification = *v4;
    no_verification.user_verified = false;
    auto oversized_key = *v4;
    oversized_key.selected_key.value.assign(privilege::Limits::maximum_allowed_key_bytes + 1U,
                                            std::byte{'k'});
    auto nul_key = *v4;
    nul_key.selected_key.value.at(3U) = std::byte{};
    return check(!encode_approve(v4_under_v2_purpose).has_value(),
                 "protocol 4 under the approval_v2 purpose refuses") &&
           check(!encode_approve(v2_under_v4_purpose).has_value(),
                 "protocol 2 under the approval_v4 purpose refuses") &&
           check(!encode_approve(unknown_version).has_value(), "protocol 3 approval refuses") &&
           check(!encode_approve(v1_purpose).has_value(),
                 "v4 approval under the v1 approval purpose refuses") &&
           check(!encode_approve(no_presence).has_value(),
                 "v4 approval without user presence refuses") &&
           check(!encode_approve(no_verification).has_value(),
                 "v4 approval without user verification refuses") &&
           check(!encode_approve(oversized_key).has_value(),
                 "v4 approval with a used key over 512 bytes refuses") &&
           check(!encode_approve(nul_key).has_value(), "v4 approval with a NUL in its key refuses");
}

[[nodiscard]] auto approve_request_without_up_uv_flags_refuses() -> bool {
    const auto source = fixture();
    const auto v4 =
        source.has_value() ? v4_approval_for(*source, {bytes("SHA256:0407")}) : std::nullopt;
    if (!source.has_value() || !v4.has_value()) {
        return false;
    }
    bool valid = true;
    for (const auto *const approval : {&source->approval, &*v4}) {
        const auto frame = encode_approve(*approval);
        if (!check(frame.has_value() && decoded_approval(*frame).has_value(),
                   "approve fixture encodes and decodes")) {
            return false;
        }
        // The flags byte sits between the record blob and the trailing signature blob.
        const std::size_t flags = frame->size() - approval->signature.size() - 4U - 1U;
        if (!check(frame->at(flags) == std::byte{0x03U}, "approve frame carries UP|UV flags")) {
            return false;
        }
        for (const auto value : {0x00U, 0x01U, 0x02U, 0x07U, 0x83U}) {
            auto changed = *frame;
            changed.at(flags) = static_cast<std::byte>(value);
            valid = check(!decoded_approval(changed).has_value(),
                          "approve request with flags other than UP|UV refuses") &&
                    valid;
        }
    }
    return valid;
}

[[nodiscard]] auto approve_request_refuses_malformed_pap4_records() -> bool {
    const auto source = fixture();
    const auto v4 =
        source.has_value() ? v4_approval_for(*source, {bytes("SHA256:0407")}) : std::nullopt;
    if (!source.has_value() || !v4.has_value()) {
        return false;
    }
    const auto frame = encode_approve(*v4);
    const privilege::ApprovalRecordV2 record{
        .protocol_version = v4->protocol_version,
        .request_id = v4->request_id,
        .route_id = v4->route_id,
        .target_nonce = v4->nonce,
        .selected_key = v4->selected_key,
        .challenge_digest = v4->challenge_digest,
    };
    const auto record_bytes = privilege::encode_approval_record_v2(record);
    if (!frame.has_value() || !record_bytes.has_value()) {
        return false;
    }
    const auto found = std::ranges::search(*frame, *record_bytes);
    if (!check(!found.empty(), "approve frame embeds the PAP 0x04 record")) {
        return false;
    }
    const auto record_offset = static_cast<std::size_t>(found.begin() - frame->begin());
    // Rebuilds the frame with a replacement record blob, keeping the flags and signature.
    const auto with_record = [&](const privilege::Bytes &replacement) {
        privilege::Bytes result{frame->begin(),
                                frame->begin() + static_cast<std::ptrdiff_t>(record_offset - 4U)};
        const auto size = static_cast<std::uint32_t>(replacement.size());
        for (const unsigned int shift : {24U, 16U, 8U, 0U}) {
            result.push_back(static_cast<std::byte>((size >> shift) & 0xFFU));
        }
        result.insert(result.end(), replacement.begin(), replacement.end());
        result.insert(result.end(),
                      frame->begin() +
                          static_cast<std::ptrdiff_t>(record_offset + record_bytes->size()),
                      frame->end());
        return result;
    };
    auto truncated = *record_bytes;
    truncated.pop_back();
    auto trailing = *record_bytes;
    trailing.push_back(std::byte{});
    auto pap2_magic = *record_bytes;
    pap2_magic.at(3U) = std::byte{2};
    return check(decoded_approval(with_record(*record_bytes)).has_value(),
                 "rebuilt approve frame with the exact record decodes") &&
           check(!decoded_approval(with_record(truncated)).has_value(),
                 "approve request with a truncated PAP 0x04 record refuses") &&
           check(!decoded_approval(with_record(trailing)).has_value(),
                 "approve request with trailing bytes after the PAP 0x04 record refuses") &&
           check(!decoded_approval(with_record(pap2_magic)).has_value(),
                 "approve request with PAP 0x02 magic over a version 4 record refuses");
}

[[nodiscard]] auto v4_approve_requests_are_checked() -> bool {
    const bool round_trips = v4_approve_request_round_trips_either_listed_key();
    const bool mixed = approve_request_refuses_mixed_version_and_purpose();
    const bool flags = approve_request_without_up_uv_flags_refuses();
    return approve_request_refuses_malformed_pap4_records() && round_trips && mixed && flags;
}

} // namespace

auto main() noexcept -> int {
    try {
        return round_trips_seat_proof_and_observation() && round_trips_closed_operation_set() &&
                       round_trips_target_admission_probe() &&
                       rejects_untrusted_or_malformed_transport() &&
                       result_requires_exact_prepared_challenge() &&
                       prepare_response_binds_distinct_target_and_broker_identities() &&
                       prepare_success_tuple_is_shared_and_exact() &&
                       direct_prepare_bind_request_embeds_the_shared_tuple() &&
                       v4_approve_requests_are_checked()
                   ? 0
                   : 1;
    } catch (const std::exception &error) {
        std::cerr << "unexpected exception: " << error.what() << '\n';
        return 1;
    }
}
