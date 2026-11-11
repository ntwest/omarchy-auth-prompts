#include "inbox_freshness_wire.hpp"
#include "seat_boot_proof.hpp"
#include "seat_inbox_controller_runtime.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_observation.hpp"
#include "target_exchange_wire.hpp"
#include "types.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <string_view>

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
} // namespace
auto main() -> int { return run() ? 0 : 1; }
