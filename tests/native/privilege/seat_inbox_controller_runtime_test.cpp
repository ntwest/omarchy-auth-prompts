#include "broker.hpp"
#include "inbox_freshness_wire.hpp"
#include "protocol.hpp"
#include "seat_boot_proof.hpp"
#include "seat_inbox_controller_runtime.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_observation.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <optional>
#include <string_view>
#include <vector>

namespace privilege = omarchy::privilege;
namespace runtime = privilege::inbox_runtime;
namespace {
[[nodiscard]] auto check(const bool value, const std::string_view label) -> bool {
    if (!value) {
        std::cerr << "failed: " << label << '\n';
    }
    return value;
}
[[nodiscard]] auto call(const privilege::Nonce &nonce, const std::byte operation,
                        const privilege::Bytes &payload) -> privilege::Bytes {
    privilege::Bytes result{
        std::byte{'S'}, std::byte{'I'}, std::byte{'H'}, std::byte{'A'}, std::byte{1}, std::byte{1},
    };
    result.insert(result.end(), nonce.value.begin(), nonce.value.end());
    result.push_back(operation);
    if (!runtime::append_field(result, payload)) {
        return {};
    }
    return result;
}
[[nodiscard]] auto signed_payload(const privilege::Bytes &record) -> privilege::Bytes {
    privilege::Bytes payload;
    if (!runtime::append_field(payload, record) ||
        !runtime::append_field(payload, privilege::Bytes{std::byte{'s'}})) {
        return {};
    }
    return payload;
}
[[nodiscard]] auto run() -> bool {
    const privilege::InboxBinding binding{
        .route_id = {.value = {std::byte{1}}},
        .scope_id = {.value = {std::byte{2}}},
        .inbox_nonce = {.value = {std::byte{3}}},
        .approval_session_nonce = {.value = {std::byte{4}}},
        .request_id = {.value = {std::byte{5}}},
        .target_preflight_nonce = {.value = {std::byte{6}}},
        .challenge_digest = {.value = privilege::Bytes(32U, std::byte{7})},
    };
    privilege::SeatInboxHelperSession session{{
        .binding = binding,
        .canonical_signed_target_challenge = {},
        .origin_sidecar_record = {},
        .origin_sidecar_signature = {},
        .requester_broker_pin = {},
    }};
    auto wrong_nonce = binding.approval_session_nonce;
    wrong_nonce.value[0] = std::byte{9};
    const privilege::Bytes id{binding.request_id.value.begin(), binding.request_id.value.end()};
    if (!check(!session.request(call(wrong_nonce, std::byte{5}, id)),
               "foreign session nonce refuses") ||
        !check(!session.request(call(binding.approval_session_nonce, std::byte{6}, id)),
               "unknown helper operation refuses") ||
        !check(!session.request(call(binding.approval_session_nonce, std::byte{3},
                                     privilege::Bytes(32U, std::byte{8}))),
               "admission before boot refuses")) {
        return false;
    }
    const privilege::SeatBootProof proof{
        .request_id = binding.request_id,
        .route_id = binding.route_id,
        .target_preflight_nonce = binding.target_preflight_nonce,
        .target_broker = {.pinned_key = {std::byte{'t'}}},
        .target_route = {.pinned_key = {std::byte{'T'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .seat_route = {.pinned_key = {std::byte{'S'}}},
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{1})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{2})},
    };
    const auto proof_record = privilege::encode_seat_boot_proof_record(proof);
    if (!proof_record ||
        !check(session
                   .request(call(binding.approval_session_nonce, std::byte{1},
                                 signed_payload(*proof_record)))
                   .has_value(),
               "boot request translates") ||
        !check(!session.request(call(binding.approval_session_nonce, std::byte{5}, id)),
               "second outstanding operation refuses")) {
        return false;
    }
    const privilege::SeatFreshnessChallenge freshness{
        .context =
            {
                .request_id = binding.request_id,
                .route_id = binding.route_id,
                .target_preflight_nonce = binding.target_preflight_nonce,
                .seat_broker = proof.seat_broker,
                .seat_boot_identity = proof.seat_boot_identity,
            },
        .freshness_nonce = {.value = {std::byte{8}}},
        .sequence = 1U,
    };
    const auto boot_response = privilege::encode_target_exchange_wire_response(
        privilege::TargetSeatBootProofWireSuccess{.challenge = freshness});
    const auto boot_frame =
        boot_response
            ? privilege::encode_inbox_target_response({
                  .binding = binding,
                  .operation = privilege::TargetExchangeOperation::seat_boot_proof,
                  .canonical_target_response = *boot_response,
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    if (!boot_frame ||
        !check(session.response(*boot_frame).has_value(), "matching boot response translates") ||
        !check(!session.response(*boot_frame), "replayed boot response refuses")) {
        return false;
    }
    const privilege::Nonce seat_nonce{.value = {std::byte{9}}};
    if (!check(session
                   .request(call(binding.approval_session_nonce, std::byte{3},
                                 {seat_nonce.value.begin(), seat_nonce.value.end()}))
                   .has_value(),
               "admission follows boot")) {
        return false;
    }
    const privilege::TargetAdmissionProbe foreign{
        .request_id = binding.request_id,
        .route_id = binding.route_id,
        .seat_nonce = {.value = {std::byte{10}}},
        .challenge_digest = binding.challenge_digest,
        .target_boot_identity = proof.target_boot_identity,
        .remaining_lifetime = std::chrono::seconds{5},
    };
    const auto record = privilege::encode_target_admission_probe_record(foreign);
    const auto response =
        record ? privilege::encode_target_exchange_wire_response(
                     privilege::TargetAdmissionProbeWireSuccess{
                         .proof =
                             {
                                 .probe = foreign,
                                 .record = *record,
                                 .signature = {std::byte{'s'}},
                                 .signer = proof.target_broker,
                             },
                     })
               : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    const auto frame =
        response ? privilege::encode_inbox_target_response({
                       .binding = binding,
                       .operation = privilege::TargetExchangeOperation::admission_probe,
                       .canonical_target_response = *response,
                   })
                 : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    return frame &&
           check(!session.response(*frame), "foreign admission seat nonce refuses before helper");
}
[[nodiscard]] auto text(const std::string_view value) -> privilege::Bytes {
    privilege::Bytes result;
    for (const char character : value) {
        result.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return result;
}
[[nodiscard]] auto key(const std::string_view value) -> privilege::HardwareKeyFingerprint {
    return {.value = text(value)};
}
// One signed onward challenge for the fixture binding, and the envelope and child context that
// carry it. v4 lists 0406 and 0407 with 0407 as the hint; v2 fixes 0406.
struct OnwardFixture final {
    privilege::InboxApprovalEnvelope envelope;
    privilege::SeatInboxChildContext context;
    privilege::ChallengeV2 challenge;
};
[[nodiscard]] auto onward_fixture(const bool v4) -> std::optional<OnwardFixture> {
    privilege::InboxBinding binding{
        .route_id = {.value = {std::byte{1}}},
        .scope_id = {.value = {std::byte{2}}},
        .inbox_nonce = {.value = {std::byte{3}}},
        .approval_session_nonce = {.value = {std::byte{4}}},
        .request_id = {.value = {std::byte{5}}},
        .target_preflight_nonce = {.value = {std::byte{6}}},
        .challenge_digest = {.value = privilege::Bytes()},
    };
    const privilege::Invocation invocation{
        .argv = {text("/usr/bin/id")},
        .executable = {.path = text("/usr/bin/id"), .file_identity = text("dev:ino:mode")},
        .working_directory = text("/"),
        .environment_policy = {.digest = text("environment-policy-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = text("requester-broker")}, .uid = 1'000U},
    };
    const auto invocation_digest = privilege::invocation_digest(invocation);
    if (!invocation_digest) {
        return std::nullopt;
    }
    const privilege::OriginAttestation attestation{
        .route_id = binding.route_id,
        .request_id = binding.request_id,
        .target_nonce = binding.target_preflight_nonce,
        .requester_caller = {.uid = 1'000U, .pid = 4'242, .start_identity = 99U},
        .invocation_digest = *invocation_digest,
        .requester_broker = {.pinned_key = text("requester-broker")},
        .signature = text("requester-origin-signature"),
    };
    const auto origin_record = privilege::encode_origin_attestation_record(attestation);
    const auto origin_binding =
        origin_record
            ? privilege::origin_proof_binding_digest(*origin_record, attestation.signature)
            : privilege::Result<privilege::OriginProofBindingDigest>{
                  std::unexpected{privilege::Error::invalid_input}};
    if (!origin_binding) {
        return std::nullopt;
    }
    const privilege::ChallengeV2 challenge{
        .protocol_version = v4 ? 4U : 2U,
        .purpose =
            v4 ? privilege::SignedPurpose::challenge_v4 : privilege::SignedPurpose::challenge_v2,
        .request_id = binding.request_id,
        .target_nonce = binding.target_preflight_nonce,
        .broker_boot_identity = {.value = text("target-boot")},
        .policy_generation = 7U,
        .route_id = binding.route_id,
        .approval_deadline = std::chrono::seconds{120},
        .requester = attestation.requester_broker,
        .target = {.pinned_key = text("target-route")},
        .seat = {.pinned_key = text("seat-broker")},
        .attested_original_caller = attestation.requester_caller,
        .execution_uid = 0U,
        .selected_key = v4 ? key("") : key("SHA256:fixture-0406"),
        .allowed_keys = v4 ? std::vector{key("SHA256:fixture-0406"), key("SHA256:fixture-0407")}
                           : std::vector<privilege::HardwareKeyFingerprint>{},
        .hint_key = v4 ? key("SHA256:fixture-0407") : key(""),
        .administrator_policy = {.digest = text("administrator-policy-v1")},
        .origin_proof_binding = *origin_binding,
        .invocation = invocation,
    };
    const auto frame = privilege::encode_challenge_v2(challenge);
    const auto digest = privilege::onward_challenge_digest(challenge);
    if (!frame || !digest) {
        return std::nullopt;
    }
    binding.challenge_digest = *digest;
    const privilege::SignedChallengeV2 signed_challenge{
        .challenge = challenge,
        .frame = *frame,
        .signature = text("target-challenge-signature"),
        .signer = {.pinned_key = text("target-broker")},
        .origin_record = *origin_record,
        .origin_signature = attestation.signature,
        .origin_signer = attestation.requester_broker,
    };
    const auto tuple = privilege::encode_target_prepare_success_tuple(signed_challenge);
    if (!tuple) {
        return std::nullopt;
    }
    return OnwardFixture{
        .envelope =
            {
                .binding = binding,
                .canonical_signed_target_challenge = *tuple,
                .origin_sidecar_record = *origin_record,
                .origin_sidecar_signature = attestation.signature,
                .requester_broker_pin = attestation.requester_broker.pinned_key,
            },
        .context =
            {
                .selector =
                    {
                        .operation = privilege::SeatInboxManagementOperation::open,
                        .route_id = binding.route_id,
                        .selected_key = v4 ? challenge.hint_key : challenge.selected_key,
                    },
                .generation = 7U,
                .requester_broker = attestation.requester_broker,
                .seat_broker = {.pinned_key = text("seat-broker")},
                .target_broker = signed_challenge.signer,
                .helper_digest = {std::byte{1}},
            },
        .challenge = challenge,
    };
}
[[nodiscard]] auto builds_with_selector(const OnwardFixture &fixture,
                                        const privilege::HardwareKeyFingerprint &selector) -> bool {
    auto context = fixture.context;
    context.selector.selected_key = selector;
    return privilege::build_seat_inbox_helper_context(fixture.envelope, context).has_value();
}
[[nodiscard]] auto inbox_runtime_v4_hint_must_equal_selector() -> bool {
    const auto v4 = onward_fixture(true);
    const auto v2 = onward_fixture(false);
    if (!v4.has_value() || !v2.has_value()) {
        return check(false, "onward fixtures build");
    }
    return check(builds_with_selector(*v4, key("SHA256:fixture-0407")),
                 "v4 helper context builds when the hint is the selector key") &&
           check(!builds_with_selector(*v4, key("SHA256:fixture-0406")),
                 "v4 refuses a listed key that is not the hint") &&
           check(!builds_with_selector(*v4, {}), "v4 refuses an empty selector key") &&
           check(builds_with_selector(*v2, key("SHA256:fixture-0406")),
                 "v2 helper context still builds with its fixed key") &&
           check(!builds_with_selector(*v2, key("SHA256:fixture-0407")),
                 "v2 still refuses another selector key");
}
// Drives a session through boot proof and a matching admission probe so it accepts an approval.
[[nodiscard]] auto session_ready_for_approval(privilege::SeatInboxHelperSession &session,
                                              const privilege::InboxBinding &binding) -> bool {
    const privilege::SeatBootProof proof{
        .request_id = binding.request_id,
        .route_id = binding.route_id,
        .target_preflight_nonce = binding.target_preflight_nonce,
        .target_broker = {.pinned_key = {std::byte{'t'}}},
        .target_route = {.pinned_key = {std::byte{'T'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .seat_route = {.pinned_key = {std::byte{'S'}}},
        .target_boot_identity = {.value = privilege::Bytes(32U, std::byte{1})},
        .seat_boot_identity = {.value = privilege::Bytes(32U, std::byte{2})},
    };
    const auto proof_record = privilege::encode_seat_boot_proof_record(proof);
    const privilege::SeatFreshnessChallenge freshness{
        .context =
            {
                .request_id = binding.request_id,
                .route_id = binding.route_id,
                .target_preflight_nonce = binding.target_preflight_nonce,
                .seat_broker = proof.seat_broker,
                .seat_boot_identity = proof.seat_boot_identity,
            },
        .freshness_nonce = {.value = {std::byte{8}}},
        .sequence = 1U,
    };
    const auto boot_response = privilege::encode_target_exchange_wire_response(
        privilege::TargetSeatBootProofWireSuccess{.challenge = freshness});
    const auto boot_frame =
        boot_response
            ? privilege::encode_inbox_target_response({
                  .binding = binding,
                  .operation = privilege::TargetExchangeOperation::seat_boot_proof,
                  .canonical_target_response = *boot_response,
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    const privilege::Nonce seat_nonce{.value = {std::byte{9}}};
    const privilege::TargetAdmissionProbe probe{
        .request_id = binding.request_id,
        .route_id = binding.route_id,
        .seat_nonce = seat_nonce,
        .challenge_digest = binding.challenge_digest,
        .target_boot_identity = proof.target_boot_identity,
        .remaining_lifetime = std::chrono::seconds{5},
    };
    const auto probe_record = privilege::encode_target_admission_probe_record(probe);
    const auto probe_response =
        probe_record
            ? privilege::encode_target_exchange_wire_response(
                  privilege::TargetAdmissionProbeWireSuccess{
                      .proof =
                          {
                              .probe = probe,
                              .record = *probe_record,
                              .signature = {std::byte{'s'}},
                              .signer = proof.target_broker,
                          },
                  })
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    const auto probe_frame =
        probe_response
            ? privilege::encode_inbox_target_response({
                  .binding = binding,
                  .operation = privilege::TargetExchangeOperation::admission_probe,
                  .canonical_target_response = *probe_response,
              })
            : privilege::Result<privilege::Bytes>{std::unexpected{privilege::Error::denied}};
    return proof_record && boot_frame && probe_frame &&
           session
               .request(call(binding.approval_session_nonce, std::byte{1},
                             signed_payload(*proof_record)))
               .has_value() &&
           session.response(*boot_frame).has_value() &&
           session
               .request(call(binding.approval_session_nonce, std::byte{3},
                             {seat_nonce.value.begin(), seat_nonce.value.end()}))
               .has_value() &&
           session.response(*probe_frame).has_value();
}
[[nodiscard]] auto approval_call(const OnwardFixture &fixture,
                                 const privilege::ApprovalRecordV2 &record) -> privilege::Bytes {
    const auto encoded = privilege::encode_approval_record_v2(record);
    return encoded ? call(fixture.envelope.binding.approval_session_nonce, std::byte{4},
                          signed_payload(*encoded))
                   : privilege::Bytes{};
}
[[nodiscard]] auto inbox_runtime_v4_approval_key_must_be_listed() -> bool {
    const auto v4 = onward_fixture(true);
    if (!v4) {
        return false;
    }
    privilege::SeatInboxHelperSession session{v4->envelope};
    if (!check(session_ready_for_approval(session, v4->envelope.binding),
               "v4 session reaches the approval step")) {
        return false;
    }
    const auto listed =
        privilege::approval_record_for_onward_challenge(v4->challenge, key("SHA256:fixture-0406"));
    if (!listed) {
        return false;
    }
    auto unlisted = *listed;
    unlisted.selected_key = key("SHA256:fixture-0408");
    auto version_two = *listed;
    version_two.protocol_version = 2U;
    return check(!session.request(approval_call(*v4, unlisted)), "an unlisted key refuses") &&
           check(!session.request(approval_call(*v4, version_two)),
                 "a PAP 2 record for a v4 challenge refuses") &&
           check(session.request(approval_call(*v4, *listed)).has_value(),
                 "a PAP 4 record from a listed non-hint key translates");
}
} // namespace
auto main() -> int {
    const bool session = run();
    const bool v4_selector = inbox_runtime_v4_hint_must_equal_selector();
    const bool v4_approval = inbox_runtime_v4_approval_key_must_be_listed();
    return session && v4_selector && v4_approval ? 0 : 1;
}
