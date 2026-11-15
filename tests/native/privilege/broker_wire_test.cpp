#include "broker.hpp"
#include "broker_wire.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <string_view>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto bytes(const std::string_view text) -> privilege::Bytes {
    privilege::Bytes result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

[[nodiscard]] auto route_id(const std::byte first) -> privilege::RouteId {
    privilege::RouteId result;
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto request_id(const std::byte first) -> privilege::RequestId {
    privilege::RequestId result;
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto nonce(const std::byte first) -> privilege::Nonce {
    privilege::Nonce result;
    result.value.front() = first;
    return result;
}

[[nodiscard]] auto key() -> privilege::HardwareKeyFingerprint {
    return {.value = bytes("SHA256:fixture-0406")};
}

[[nodiscard]] auto invocation() -> privilege::Invocation {
    return {
        .argv = {bytes("/usr/bin/id"), bytes("-u")},
        .executable = {.path = bytes("/usr/bin/id"), .file_identity = bytes("device:inode")},
        .working_directory = bytes("/"),
        .environment_policy = {.digest = bytes("stock-pkexec-v1")},
        .stdin_policy = privilege::StdinPolicy::closed,
        .output_recipient = {.machine = {.pinned_key = bytes("requester")}, .uid = 1'000U},
    };
}

[[nodiscard]] auto requests() -> std::array<privilege::Request, 9> {
    const auto id = route_id(std::byte{0x10});
    const auto request = request_id(std::byte{0x20});
    return {
        privilege::Request{
            .operation = privilege::BrokerOperation::open,
            .payload =
                privilege::OpenRequest{
                    .route_id = id,
                    .requested_lifetime = std::chrono::seconds{30},
                    .selected_key = key(),
                },
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::launch,
            .payload = privilege::LaunchRequest{.route_id = id, .argv = {bytes("/usr/bin/id")}},
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::classify,
            .payload = privilege::ClassifyRequest{},
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::prepare,
            .payload =
                privilege::PrepareRequest{
                    .request_id = request,
                    .invocation = invocation(),
                },
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::approve,
            .payload =
                privilege::ApproveRequest{
                    .approval =
                        {
                            .protocol_version = 1U,
                            .purpose = privilege::SignedPurpose::approval,
                            .request_id = request,
                            .route_id = id,
                            .nonce = nonce(std::byte{0x30}),
                            .challenge_digest = {.value = bytes("digest")},
                            .selected_key = key(),
                            .signature = bytes("signature"),
                            .user_present = true,
                            .user_verified = true,
                        },
                },
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::cancel,
            .payload = privilege::CancelRequest{.request_id = request},
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::list,
            .payload = privilege::ListRequest{},
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::status,
            .payload = privilege::StatusRequest{.request_id = request},
        },
        privilege::Request{
            .operation = privilege::BrokerOperation::close,
            .payload = privilege::CloseRequest{.route_id = id},
        },
    };
}

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto invocation_matches(const privilege::Invocation &left,
                                      const privilege::Invocation &right) -> bool {
    return left.argv == right.argv && left.executable.path == right.executable.path &&
           left.executable.file_identity == right.executable.file_identity &&
           left.working_directory == right.working_directory &&
           left.environment_policy.digest == right.environment_policy.digest &&
           left.stdin_policy == right.stdin_policy &&
           left.output_recipient.machine.pinned_key == right.output_recipient.machine.pinned_key &&
           left.output_recipient.uid == right.output_recipient.uid;
}

[[nodiscard]] auto payload_matches(const privilege::Request &expected,
                                   const privilege::Request &actual) -> bool {
    switch (expected.operation) {
    case privilege::BrokerOperation::open: {
        const auto *const left = std::get_if<privilege::OpenRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::OpenRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->route_id.value == right->route_id.value &&
               left->requested_lifetime == right->requested_lifetime &&
               left->selected_key.value == right->selected_key.value &&
               left->key_scope == right->key_scope;
    }
    case privilege::BrokerOperation::launch: {
        const auto *const left = std::get_if<privilege::LaunchRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::LaunchRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->route_id.value == right->route_id.value && left->argv == right->argv;
    }
    case privilege::BrokerOperation::classify:
        return std::holds_alternative<privilege::ClassifyRequest>(actual.payload);
    case privilege::BrokerOperation::prepare: {
        const auto *const left = std::get_if<privilege::PrepareRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::PrepareRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->request_id.value == right->request_id.value &&
               invocation_matches(left->invocation, right->invocation);
    }
    case privilege::BrokerOperation::approve: {
        const auto *const left = std::get_if<privilege::ApproveRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::ApproveRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->approval.protocol_version == right->approval.protocol_version &&
               left->approval.purpose == right->approval.purpose &&
               left->approval.request_id.value == right->approval.request_id.value &&
               left->approval.route_id.value == right->approval.route_id.value &&
               left->approval.nonce.value == right->approval.nonce.value &&
               left->approval.challenge_digest.value == right->approval.challenge_digest.value &&
               left->approval.selected_key.value == right->approval.selected_key.value &&
               left->approval.signature == right->approval.signature &&
               left->approval.user_present == right->approval.user_present &&
               left->approval.user_verified == right->approval.user_verified;
    }
    case privilege::BrokerOperation::cancel: {
        const auto *const left = std::get_if<privilege::CancelRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::CancelRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->request_id.value == right->request_id.value;
    }
    case privilege::BrokerOperation::list:
        return std::holds_alternative<privilege::ListRequest>(actual.payload);
    case privilege::BrokerOperation::status: {
        const auto *const left = std::get_if<privilege::StatusRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::StatusRequest>(&actual.payload);
        return left != nullptr && right != nullptr &&
               left->request_id.value == right->request_id.value;
    }
    case privilege::BrokerOperation::close: {
        const auto *const left = std::get_if<privilege::CloseRequest>(&expected.payload);
        const auto *const right = std::get_if<privilege::CloseRequest>(&actual.payload);
        return left != nullptr && right != nullptr && left->route_id.value == right->route_id.value;
    }
    }
    return false;
}

[[nodiscard]] auto all_operations_round_trip() -> bool {
    return std::ranges::all_of(requests(), [](const privilege::Request &request) {
        const auto encoded = privilege::encode_broker_request(request);
        if (!check(encoded.has_value(), "request encodes")) {
            return false;
        }
        const auto decoded = privilege::decode_broker_request(*encoded, {});
        return check(decoded.has_value(), "request decodes") &&
               check(decoded->operation == request.operation, "operation round-trips") &&
               check(privilege::request_payload_matches_operation(*decoded),
                     "decoded operation matches payload") &&
               check(payload_matches(request, *decoded), "payload round-trips exactly");
    });
}

[[nodiscard]] auto open_request_with_scope(const privilege::LeaseKeyScope scope)
    -> privilege::Request {
    return privilege::Request{
        .operation = privilege::BrokerOperation::open,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x10}),
                .requested_lifetime = std::chrono::seconds{30},
                .selected_key = key(),
                .key_scope = scope,
            },
    };
}

[[nodiscard]] auto decoded_open_scope(const privilege::Bytes &frame)
    -> std::optional<privilege::LeaseKeyScope> {
    const auto decoded = privilege::decode_broker_request(frame, {});
    const auto *const open =
        decoded.has_value() ? std::get_if<privilege::OpenRequest>(&decoded->payload) : nullptr;
    if (open == nullptr) {
        return std::nullopt;
    }
    return open->key_scope;
}

[[nodiscard]] auto open_frame_without_scope_byte_is_route_set() -> bool {
    const auto plain = privilege::encode_broker_request(requests().front());
    const auto narrowed = privilege::encode_broker_request(
        open_request_with_scope(privilege::LeaseKeyScope::selected_only));
    if (!plain.has_value() || !narrowed.has_value()) {
        return check(false, "open frames encode");
    }
    return check(narrowed->size() == plain->size() + 1U, "only selected_only adds a byte") &&
           check(decoded_open_scope(*plain) == privilege::LeaseKeyScope::route_set,
                 "open frame without a scope byte is route_set");
}

[[nodiscard]] auto open_frame_with_scope_0x01_is_selected_only() -> bool {
    auto frame = privilege::encode_broker_request(requests().front());
    if (!frame.has_value()) {
        return check(false, "open frame encodes");
    }
    frame->push_back(std::byte{0x01});
    const auto narrowed = privilege::encode_broker_request(
        open_request_with_scope(privilege::LeaseKeyScope::selected_only));
    return check(narrowed.has_value() && *narrowed == *frame,
                 "selected_only encodes as one trailing 0x01") &&
           check(decoded_open_scope(*frame) == privilege::LeaseKeyScope::selected_only,
                 "open frame with 0x01 is selected_only");
}

[[nodiscard]] auto open_frame_with_scope_0x02_or_two_bytes_refuses() -> bool {
    const auto base = privilege::encode_broker_request(requests().front());
    if (!base.has_value()) {
        return check(false, "open frame encodes");
    }
    const auto with_tail = [&base](const std::initializer_list<unsigned int> tail) {
        privilege::Bytes frame = *base;
        for (const auto value : tail) {
            frame.push_back(static_cast<std::byte>(value));
        }
        return privilege::decode_broker_request(frame, {});
    };
    return check(!with_tail({0x02U}).has_value(), "scope byte 0x02 refuses") &&
           check(!with_tail({0x00U}).has_value(), "scope byte 0x00 refuses") &&
           check(!with_tail({0x01U, 0x01U}).has_value(), "two scope bytes refuse") &&
           check(!with_tail({0x01U, 0x00U}).has_value(), "scope byte plus padding refuses");
}

[[nodiscard]] auto status_mapping_matches_existing_client() -> bool {
    const auto id = request_id(std::byte{0x41});
    const privilege::Request request{
        .operation = privilege::BrokerOperation::status,
        .payload = privilege::StatusRequest{.request_id = id},
    };
    const auto encoded = privilege::encode_broker_request(request);
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'R'}, std::byte{'P'}, std::byte{'C'}, std::byte{1}, std::byte{8},
    };
    expected.insert(expected.end(), id.value.begin(), id.value.end());
    return check(encoded.has_value(), "status request encodes") &&
           check(*encoded == expected, "status request preserves PRPC v1 mapping");
}

[[nodiscard]] auto malformed_or_unsafe_packets_refused() -> bool {
    const auto encoded = privilege::encode_broker_request(requests().front());
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes shortened = *encoded;
    shortened.pop_back();
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{0});
    privilege::Bytes unknown_operation = *encoded;
    unknown_operation[5] = std::byte{0xFF};
    const privilege::BrokerPacketMetadata descriptor{.received_file_descriptors = 1U};
    const privilege::BrokerPacketMetadata truncated{.packet_truncated = true};
    const privilege::BrokerPacketMetadata control_truncated{.control_truncated = true};
    return check(!privilege::decode_broker_request(shortened, {}).has_value(),
                 "short packet refused") &&
           check(!privilege::decode_broker_request(trailing, {}).has_value(),
                 "trailing packet bytes refused") &&
           check(!privilege::decode_broker_request(unknown_operation, {}).has_value(),
                 "unknown operation refused") &&
           check(!privilege::decode_broker_request(*encoded, descriptor).has_value(),
                 "file descriptor refused") &&
           check(!privilege::decode_broker_request(*encoded, truncated).has_value(),
                 "truncated packet refused") &&
           check(!privilege::decode_broker_request(*encoded, control_truncated).has_value(),
                 "truncated control refused");
}

[[nodiscard]] auto noncanonical_fields_refused() -> bool {
    auto approval = privilege::encode_broker_request(requests()[4]);
    if (!approval.has_value() || approval->empty()) {
        return false;
    }
    approval->back() = std::byte{2};
    const privilege::Request oversized_launch{
        .operation = privilege::BrokerOperation::launch,
        .payload =
            privilege::LaunchRequest{
                .route_id = route_id(std::byte{0x10}),
                .argv =
                    {
                        privilege::Bytes(privilege::Limits::maximum_argument_bytes + 1U,
                                         std::byte{'a'}),
                    },
            },
    };
    privilege::Request nul_prepare{
        .operation = privilege::BrokerOperation::prepare,
        .payload =
            privilege::PrepareRequest{
                .request_id = request_id(std::byte{0x20}),
                .invocation = invocation(),
            },
    };
    auto *const prepare = std::get_if<privilege::PrepareRequest>(&nul_prepare.payload);
    if (prepare == nullptr) {
        return false;
    }
    prepare->invocation.argv.front().push_back(std::byte{0});
    return check(!privilege::decode_broker_request(*approval, {}).has_value(),
                 "noncanonical approval flag refused") &&
           check(!privilege::encode_broker_request(oversized_launch).has_value(),
                 "oversized argv item refused") &&
           check(!privilege::encode_broker_request(nul_prepare).has_value(),
                 "nul invocation field refused");
}

[[nodiscard]] auto mismatched_request_refused_before_encoding() -> bool {
    const privilege::Request mismatched{
        .operation = privilege::BrokerOperation::approve,
        .payload =
            privilege::OpenRequest{
                .route_id = route_id(std::byte{0x10}),
                .requested_lifetime = std::chrono::seconds{30},
                .selected_key = key(),
            },
    };
    return check(!privilege::encode_broker_request(mismatched).has_value(),
                 "mismatched operation and payload refused");
}

[[nodiscard]] auto scoped_relay_launch_has_a_separate_exact_wire() -> bool {
    const privilege::ScopedRelayLaunchRequest request{
        .route_id = route_id(std::byte{0x73}),
    };
    const auto encoded = privilege::encode_scoped_relay_launch_request(request);
    if (!check(encoded.has_value(), "scoped relay request encodes")) {
        return false;
    }
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'R'}, std::byte{'L'}, std::byte{'R'}, std::byte{1},
    };
    expected.insert(expected.end(), request.route_id.value.begin(), request.route_id.value.end());
    const privilege::BrokerPacketMetadata descriptors{.received_file_descriptors = 2U};
    const auto decoded = privilege::decode_scoped_relay_launch_request(*encoded, descriptors);
    const auto prpc_launch = privilege::encode_broker_request(requests()[1]);
    if (!check(prpc_launch.has_value(), "PRPC launch encodes for descriptor rejection")) {
        return false;
    }
    return check(*encoded == expected, "scoped relay request uses distinct exact magic") &&
           check(privilege::is_scoped_relay_launch_request(*encoded),
                 "scoped relay request is identifiable for dedicated dispatch") &&
           check(decoded.has_value() && decoded->route_id.value == request.route_id.value,
                 "scoped relay request round-trips route only") &&
           check(!privilege::decode_broker_request(*encoded, {}).has_value(),
                 "scoped relay request is not a PRPC request") &&
           check(!privilege::decode_broker_request(*prpc_launch, descriptors).has_value(),
                 "PRPC launch still rejects descriptors");
}

[[nodiscard]] auto scoped_relay_launch_refuses_noncanonical_frames() -> bool {
    const privilege::ScopedRelayLaunchRequest request{
        .route_id = route_id(std::byte{0x74}),
    };
    const auto encoded = privilege::encode_scoped_relay_launch_request(request);
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{0});
    privilege::Bytes short_frame = *encoded;
    short_frame.pop_back();
    privilege::Bytes zero_route = *encoded;
    std::fill(zero_route.begin() + 5, zero_route.end(), std::byte{});
    const privilege::BrokerPacketMetadata one_descriptor{.received_file_descriptors = 1U};
    const privilege::BrokerPacketMetadata three_descriptors{.received_file_descriptors = 3U};
    const privilege::BrokerPacketMetadata packet_truncated{
        .received_file_descriptors = 2U,
        .packet_truncated = true,
    };
    const privilege::BrokerPacketMetadata control_truncated{
        .received_file_descriptors = 2U,
        .control_truncated = true,
    };
    const privilege::ScopedRelayLaunchRequest zero_request{};
    const auto prpc_open = privilege::encode_broker_request(requests().front());
    if (!check(prpc_open.has_value(), "PRPC request encodes for relay magic rejection")) {
        return false;
    }
    return check(!privilege::decode_scoped_relay_launch_request(trailing,
                                                                {.received_file_descriptors = 2U})
                      .has_value(),
                 "scoped relay trailing bytes refused") &&
           check(!privilege::decode_scoped_relay_launch_request(short_frame,
                                                                {.received_file_descriptors = 2U})
                      .has_value(),
                 "scoped relay short frame refused") &&
           check(!privilege::decode_scoped_relay_launch_request(zero_route,
                                                                {.received_file_descriptors = 2U})
                      .has_value(),
                 "scoped relay zero route refused") &&
           check(!privilege::encode_scoped_relay_launch_request(zero_request).has_value(),
                 "scoped relay zero route does not encode") &&
           check(!privilege::decode_scoped_relay_launch_request(*prpc_open,
                                                                {.received_file_descriptors = 2U})
                      .has_value(),
                 "scoped relay rejects PRPC magic") &&
           check(!privilege::decode_scoped_relay_launch_request(*encoded, {}).has_value(),
                 "scoped relay no descriptors refused") &&
           check(
               !privilege::decode_scoped_relay_launch_request(*encoded, one_descriptor).has_value(),
               "scoped relay one descriptor refused") &&
           check(!privilege::decode_scoped_relay_launch_request(*encoded, three_descriptors)
                      .has_value(),
                 "scoped relay extra descriptor refused") &&
           check(!privilege::decode_scoped_relay_launch_request(*encoded, packet_truncated)
                      .has_value(),
                 "scoped relay truncated packet refused") &&
           check(!privilege::decode_scoped_relay_launch_request(*encoded, control_truncated)
                      .has_value(),
                 "scoped relay truncated control refused");
}

[[nodiscard]] auto scoped_relay_launch_acknowledges_one_checked_pidfd() -> bool {
    const privilege::ScopedRelayLaunchSuccess success{
        .route_id = route_id(std::byte{0x75}),
        .scope_id = request_id(std::byte{0x76}),
    };
    const privilege::ScopedRelayLaunchReply reply{success};
    const auto encoded = privilege::encode_scoped_relay_launch_response(reply);
    if (!check(encoded.has_value(), "scoped relay success acknowledgement encodes")) {
        return false;
    }
    privilege::Bytes expected{
        std::byte{'P'}, std::byte{'R'}, std::byte{'L'}, std::byte{'A'}, std::byte{1}, std::byte{0},
    };
    expected.insert(expected.end(), success.route_id.value.begin(), success.route_id.value.end());
    expected.insert(expected.end(), success.scope_id.value.begin(), success.scope_id.value.end());
    const auto decoded =
        privilege::decode_scoped_relay_launch_response(*encoded, {.received_file_descriptors = 1U});
    const auto *const received =
        decoded.has_value() ? std::get_if<privilege::ScopedRelayLaunchSuccess>(&*decoded) : nullptr;
    return check(*encoded == expected, "scoped relay acknowledgement has exact success wire") &&
           check(privilege::is_scoped_relay_launch_response(*encoded),
                 "scoped relay acknowledgement is identifiable") &&
           check(received != nullptr && received->route_id.value == success.route_id.value &&
                     received->scope_id.value == success.scope_id.value,
                 "scoped relay acknowledgement preserves route and scope") &&
           check(!privilege::decode_scoped_relay_launch_response(*encoded, {}).has_value(),
                 "scoped relay acknowledgement requires one pidfd") &&
           check(!privilege::decode_scoped_relay_launch_response(*encoded,
                                                                 {.received_file_descriptors = 2U})
                      .has_value(),
                 "scoped relay acknowledgement rejects extra descriptors");
}

[[nodiscard]] auto scoped_relay_launch_acknowledgement_refusals_are_descriptor_free() -> bool {
    const privilege::ScopedRelayLaunchReply refusal{
        privilege::ScopedRelayLaunchRefusal{.error = privilege::Error::expired}};
    const auto encoded = privilege::encode_scoped_relay_launch_response(refusal);
    if (!check(encoded.has_value(), "scoped relay refusal acknowledgement encodes")) {
        return false;
    }
    const auto decoded = privilege::decode_scoped_relay_launch_response(*encoded, {});
    const auto *const received =
        decoded.has_value() ? std::get_if<privilege::ScopedRelayLaunchRefusal>(&*decoded) : nullptr;
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    privilege::Bytes invalid_error = *encoded;
    invalid_error.back() = std::byte{0xff};
    privilege::Bytes invalid_tag = *encoded;
    invalid_tag[5] = std::byte{1};
    privilege::Bytes wrong_magic = *encoded;
    wrong_magic[3] = std::byte{'X'};
    volatile std::uint8_t invalid_error_value{0xffU};
    const privilege::ScopedRelayLaunchReply invalid{privilege::ScopedRelayLaunchRefusal{
        .error = static_cast<privilege::Error>(invalid_error_value),
    }};
    return check(received != nullptr && received->error == privilege::Error::expired,
                 "scoped relay refusal preserves typed error") &&
           check(!privilege::decode_scoped_relay_launch_response(*encoded,
                                                                 {.received_file_descriptors = 1U})
                      .has_value(),
                 "scoped relay refusal rejects pidfd") &&
           check(!privilege::decode_scoped_relay_launch_response(trailing, {}).has_value(),
                 "scoped relay refusal rejects trailing bytes") &&
           check(!privilege::decode_scoped_relay_launch_response(invalid_error, {}).has_value(),
                 "scoped relay refusal rejects unknown error") &&
           check(!privilege::decode_scoped_relay_launch_response(invalid_tag, {}).has_value(),
                 "scoped relay acknowledgement rejects unknown tag") &&
           check(!privilege::decode_scoped_relay_launch_response(wrong_magic, {}).has_value(),
                 "scoped relay acknowledgement rejects wrong magic") &&
           check(!privilege::encode_scoped_relay_launch_response(invalid).has_value(),
                 "scoped relay acknowledgement refuses invalid error");
}

[[nodiscard]] auto scoped_relay_launch_acknowledgement_refuses_noncanonical_success() -> bool {
    const privilege::ScopedRelayLaunchSuccess success{
        .route_id = route_id(std::byte{0x77}),
        .scope_id = request_id(std::byte{0x78}),
    };
    const auto encoded =
        privilege::encode_scoped_relay_launch_response(privilege::ScopedRelayLaunchReply{success});
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes zero_route = *encoded;
    std::fill(zero_route.begin() + 6, zero_route.begin() + 22, std::byte{});
    privilege::Bytes zero_scope = *encoded;
    std::fill(zero_scope.begin() + 22, zero_scope.end(), std::byte{});
    privilege::Bytes short_frame = *encoded;
    short_frame.pop_back();
    const privilege::BrokerPacketMetadata packet_truncated{
        .received_file_descriptors = 1U,
        .packet_truncated = true,
    };
    const privilege::BrokerPacketMetadata control_truncated{
        .received_file_descriptors = 1U,
        .control_truncated = true,
    };
    return check(!privilege::decode_scoped_relay_launch_response(zero_route,
                                                                 {.received_file_descriptors = 1U})
                      .has_value(),
                 "scoped relay acknowledgement rejects zero route") &&
           check(!privilege::decode_scoped_relay_launch_response(zero_scope,
                                                                 {.received_file_descriptors = 1U})
                      .has_value(),
                 "scoped relay acknowledgement rejects zero scope") &&
           check(!privilege::decode_scoped_relay_launch_response(short_frame,
                                                                 {.received_file_descriptors = 1U})
                      .has_value(),
                 "scoped relay acknowledgement rejects short success") &&
           check(!privilege::decode_scoped_relay_launch_response(*encoded, packet_truncated)
                      .has_value(),
                 "scoped relay acknowledgement rejects truncated packet") &&
           check(!privilege::decode_scoped_relay_launch_response(*encoded, control_truncated)
                      .has_value(),
                 "scoped relay acknowledgement rejects truncated control");
}

[[nodiscard]] auto origin_relay_requests_are_exact_and_descriptor_free() -> bool {
    const privilege::OriginRelayActivateRequest activate{
        .route_id = route_id(std::byte{0x79}),
    };
    const auto encoded_activate =
        privilege::encode_origin_relay_request(privilege::OriginRelayRequest{activate});
    const privilege::OriginRelayPreflightRequest preflight{
        .request_id = request_id(std::byte{0x7a}),
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{0x3c})},
    };
    const auto encoded_preflight =
        privilege::encode_origin_relay_request(privilege::OriginRelayRequest{preflight});
    if (!check(encoded_activate.has_value() && encoded_preflight.has_value(),
               "origin relay requests encode")) {
        return false;
    }
    privilege::Bytes expected_activate{
        std::byte{'P'}, std::byte{'R'}, std::byte{'A'}, std::byte{'Q'}, std::byte{1}, std::byte{0},
    };
    expected_activate.insert(expected_activate.end(), activate.route_id.value.begin(),
                             activate.route_id.value.end());
    privilege::Bytes expected_preflight{
        std::byte{'P'}, std::byte{'R'}, std::byte{'A'}, std::byte{'Q'}, std::byte{1}, std::byte{1},
    };
    expected_preflight.insert(expected_preflight.end(), preflight.request_id.value.begin(),
                              preflight.request_id.value.end());
    expected_preflight.insert(expected_preflight.end(), preflight.invocation_digest.value.begin(),
                              preflight.invocation_digest.value.end());
    const auto decoded_activate = privilege::decode_origin_relay_request(*encoded_activate, {});
    const auto decoded_preflight = privilege::decode_origin_relay_request(*encoded_preflight, {});
    const auto *const received_activate =
        decoded_activate.has_value()
            ? std::get_if<privilege::OriginRelayActivateRequest>(&*decoded_activate)
            : nullptr;
    const auto *const received_preflight =
        decoded_preflight.has_value()
            ? std::get_if<privilege::OriginRelayPreflightRequest>(&*decoded_preflight)
            : nullptr;
    privilege::Bytes short_digest = *encoded_preflight;
    short_digest.pop_back();
    return check(*encoded_activate == expected_activate,
                 "origin relay activation has exact separate magic") &&
           check(*encoded_preflight == expected_preflight,
                 "origin relay preflight has exact request and digest") &&
           check(privilege::is_origin_relay_request(*encoded_preflight),
                 "origin relay request has dedicated dispatch marker") &&
           check(received_activate != nullptr &&
                     received_activate->route_id.value == activate.route_id.value,
                 "origin relay activation round-trips route") &&
           check(received_preflight != nullptr &&
                     received_preflight->request_id.value == preflight.request_id.value &&
                     received_preflight->invocation_digest.value ==
                         preflight.invocation_digest.value,
                 "origin relay preflight round-trips exact digest") &&
           check(!privilege::decode_origin_relay_request(*encoded_preflight,
                                                         {.received_file_descriptors = 1U})
                      .has_value(),
                 "origin relay rejects passed descriptors") &&
           check(!privilege::decode_origin_relay_request(short_digest, {}).has_value(),
                 "origin relay rejects a non-32-byte digest");
}

[[nodiscard]] auto origin_relay_replies_preserve_target_issued_fields() -> bool {
    const privilege::OriginRelayPreflightSuccess success{
        .request_id = request_id(std::byte{0x7b}),
        .route_id = route_id(std::byte{0x7c}),
        .target_nonce =
            {
                .value =
                    [] {
                        std::array<std::byte, 32> value{};
                        value.front() = std::byte{0x7d};
                        return value;
                    }(),
            },
        .target_boot_identity = {.value = {std::byte{'b'}, std::byte{}, std::byte{'i'}}},
        .policy_generation = 9U,
        .invocation_digest = {.value = privilege::Bytes(32U, std::byte{0x3d})},
    };
    const auto encoded =
        privilege::encode_origin_relay_response(privilege::OriginRelayReply{success});
    if (!check(encoded.has_value(), "origin relay preflight reply encodes")) {
        return false;
    }
    const auto decoded = privilege::decode_origin_relay_response(*encoded, {});
    const auto *const received =
        decoded.has_value() ? std::get_if<privilege::OriginRelayPreflightSuccess>(&*decoded)
                            : nullptr;
    const privilege::OriginRelayRefusal refusal{
        .operation = 1U,
        .error = privilege::Error::expired,
    };
    const auto encoded_refusal =
        privilege::encode_origin_relay_response(privilege::OriginRelayReply{refusal});
    if (!check(encoded_refusal.has_value(), "origin relay refusal reply encodes")) {
        return false;
    }
    const auto decoded_refusal = privilege::decode_origin_relay_response(*encoded_refusal, {});
    const auto *const received_refusal =
        decoded_refusal.has_value() ? std::get_if<privilege::OriginRelayRefusal>(&*decoded_refusal)
                                    : nullptr;
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{});
    return check(privilege::is_origin_relay_response(*encoded),
                 "origin relay reply has dedicated dispatch marker") &&
           check(received != nullptr && received->request_id.value == success.request_id.value &&
                     received->route_id.value == success.route_id.value &&
                     received->target_nonce.value == success.target_nonce.value &&
                     received->target_boot_identity.value == success.target_boot_identity.value &&
                     received->policy_generation == success.policy_generation &&
                     received->invocation_digest.value == success.invocation_digest.value,
                 "origin relay reply preserves target-issued POR fields") &&
           check(received_refusal != nullptr && received_refusal->operation == 1U &&
                     received_refusal->error == privilege::Error::expired,
                 "origin relay refusal preserves operation and typed error") &&
           check(
               !privilege::decode_origin_relay_response(*encoded, {.received_file_descriptors = 1U})
                    .has_value(),
               "origin relay reply rejects descriptors") &&
           check(!privilege::decode_origin_relay_response(trailing, {}).has_value(),
                 "origin relay reply rejects trailing bytes");
}

[[nodiscard]] auto status_outcomes_use_canonical_response_wire() -> bool {
    const auto id = request_id(std::byte{0x20});
    const auto unknown = privilege::encode_broker_status_response(
        {.request_id = id, .outcome = privilege::Unknown{}});
    const auto exited = privilege::encode_broker_status_response(
        {.request_id = id, .outcome = privilege::Finished{privilege::Exited{.status = 42}}});
    const auto not_started = privilege::encode_broker_status_response(
        {.request_id = id, .outcome = privilege::NotStarted{}});
    const auto committed = privilege::encode_broker_status_response(
        {.request_id = id, .outcome = privilege::Committed{}});
    const auto signaled = privilege::encode_broker_status_response(
        {.request_id = id, .outcome = privilege::Finished{privilege::Signaled{.signal = 9}}});
    privilege::Bytes expected_unknown = bytes("PRPS");
    expected_unknown.push_back(std::byte{1});
    expected_unknown.push_back(std::byte{8});
    expected_unknown.insert(expected_unknown.end(), id.value.begin(), id.value.end());
    expected_unknown.insert(expected_unknown.end(), {
                                                        std::byte{0},
                                                        std::byte{0},
                                                        std::byte{0},
                                                        std::byte{1},
                                                        std::byte{0},
                                                    });
    privilege::Bytes expected_exited = bytes("PRPS");
    expected_exited.push_back(std::byte{1});
    expected_exited.push_back(std::byte{8});
    expected_exited.insert(expected_exited.end(), id.value.begin(), id.value.end());
    expected_exited.insert(expected_exited.end(), {
                                                      std::byte{0},
                                                      std::byte{0},
                                                      std::byte{0},
                                                      std::byte{5},
                                                      std::byte{3},
                                                      std::byte{0},
                                                      std::byte{0},
                                                      std::byte{0},
                                                      std::byte{42},
                                                  });
    privilege::Bytes expected_not_started = expected_unknown;
    expected_not_started.back() = std::byte{1};
    privilege::Bytes expected_committed = expected_unknown;
    expected_committed.back() = std::byte{2};
    privilege::Bytes expected_signaled = expected_exited;
    expected_signaled[26] = std::byte{4};
    expected_signaled.back() = std::byte{9};
    return check(unknown.has_value() && *unknown == expected_unknown,
                 "unknown status exact response") &&
           check(not_started.has_value() && *not_started == expected_not_started,
                 "not started status exact response") &&
           check(committed.has_value() && *committed == expected_committed,
                 "committed status exact response") &&
           check(exited.has_value() && *exited == expected_exited,
                 "exited status exact response") &&
           check(signaled.has_value() && *signaled == expected_signaled,
                 "signaled status exact response") &&
           check(!privilege::encode_broker_status_response(
                      {
                          .request_id = id,
                          .outcome = privilege::Finished{privilege::Exited{.status = -1}},
                      })
                      .has_value(),
                 "negative exit refused") &&
           check(!privilege::encode_broker_status_response(
                      {
                          .request_id = id,
                          .outcome = privilege::Finished{privilege::Signaled{.signal = 65}},
                      })
                      .has_value(),
                 "oversized signal refused");
}

[[nodiscard]] auto route_replies_are_canonical_and_operation_bound() -> bool {
    const auto id = route_id(std::byte{0x52});
    const auto scope = request_id(std::byte{0x67});
    const auto now = std::chrono::steady_clock::now();
    privilege::Route route{};
    route.id = id;
    route.selected_key = key();
    privilege::RouteLease lease{};
    lease.route = std::move(route);
    lease.deadline = now + std::chrono::seconds{30};
    privilege::Scope launched{};
    launched.route_id = id;
    launched.request_id = scope;
    launched.deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(
        (now + std::chrono::seconds{20}).time_since_epoch());
    const privilege::ScopeClassification classification{
        .disposition = privilege::ScopeDisposition::remote,
        .route_id = id,
    };
    const privilege::ScopeClassification refused_classification{
        .disposition = privilege::ScopeDisposition::refuse,
        .route_id = id,
    };
    const auto open = privilege::encode_broker_route_response(privilege::BrokerOperation::open,
                                                              privilege::Response{lease}, now);
    const auto launch = privilege::encode_broker_route_response(privilege::BrokerOperation::launch,
                                                                privilege::Response{launched}, now);
    const auto classify = privilege::encode_broker_route_response(
        privilege::BrokerOperation::classify, privilege::Response{classification}, now);
    const auto refused = privilege::encode_broker_route_response(
        privilege::BrokerOperation::classify, privilege::Response{refused_classification}, now);
    const auto listed = privilege::encode_broker_route_response(
        privilege::BrokerOperation::list,
        privilege::Response{privilege::RouteList{.leases = {lease}}}, now);
    const auto closed = privilege::encode_broker_route_response(privilege::BrokerOperation::close,
                                                                privilege::Response{lease}, now);
    if (!open.has_value() || !launch.has_value() || !classify.has_value() || !refused.has_value() ||
        !listed.has_value() || !closed.has_value()) {
        return false;
    }
    const auto open_reply =
        privilege::decode_broker_route_response(*open, privilege::BrokerOperation::open);
    const auto launch_reply =
        privilege::decode_broker_route_response(*launch, privilege::BrokerOperation::launch);
    const auto classification_reply =
        privilege::decode_broker_route_response(*classify, privilege::BrokerOperation::classify);
    const auto refused_reply =
        privilege::decode_broker_route_response(*refused, privilege::BrokerOperation::classify);
    const auto list_reply =
        privilege::decode_broker_route_response(*listed, privilege::BrokerOperation::list);
    const auto close_reply =
        privilege::decode_broker_route_response(*closed, privilege::BrokerOperation::close);
    if (!open_reply.has_value() || !launch_reply.has_value() || !classification_reply.has_value() ||
        !refused_reply.has_value() || !list_reply.has_value() || !close_reply.has_value()) {
        return false;
    }
    const auto *const opened = std::get_if<privilege::BrokerRouteLeaseInfo>(&*open_reply);
    const auto *const scope_ref = std::get_if<privilege::BrokerScopeRef>(&*launch_reply);
    const auto *const remote = std::get_if<privilege::ScopeClassification>(&*classification_reply);
    const auto *const denied_scope = std::get_if<privilege::ScopeClassification>(&*refused_reply);
    const auto *const routes = std::get_if<privilege::BrokerRouteList>(&*list_reply);
    const auto *const removed = std::get_if<privilege::BrokerRouteLeaseInfo>(&*close_reply);
    privilege::Bytes trailing = *open;
    trailing.push_back(std::byte{0});
    privilege::Bytes wrong_tag = *open;
    wrong_tag[5] = std::byte{9};
    return check(opened != nullptr && opened->route_id.value == id.value &&
                     opened->remaining_lifetime == std::chrono::seconds{30} &&
                     opened->selected_key.value == key().value,
                 "open route reply keeps root-selected lease") &&
           check(scope_ref != nullptr && scope_ref->route_id.value == id.value &&
                     scope_ref->scope_id.value == scope.value &&
                     scope_ref->remaining_lifetime == std::chrono::seconds{20},
                 "launch reply keeps scope and deadline") &&
           check(remote != nullptr && remote->disposition == privilege::ScopeDisposition::remote &&
                     remote->route_id.has_value() && remote->route_id->value == id.value,
                 "classify reply keeps remote route") &&
           check(denied_scope != nullptr &&
                     denied_scope->disposition == privilege::ScopeDisposition::refuse &&
                     denied_scope->route_id.has_value() &&
                     denied_scope->route_id->value == id.value,
                 "refused scope keeps route for caller classification") &&
           check(routes != nullptr && routes->leases.size() == 1U &&
                     routes->leases.front().route_id.value == id.value,
                 "list reply is bounded and exact") &&
           check(removed != nullptr && removed->remaining_lifetime.count() == 0,
                 "close reply records no live lease") &&
           check(
               !privilege::decode_broker_route_response(trailing, privilege::BrokerOperation::open)
                    .has_value(),
               "trailing response byte refused") &&
           check(
               !privilege::decode_broker_route_response(wrong_tag, privilege::BrokerOperation::open)
                    .has_value(),
               "wrong operation response refused") &&
           check(!privilege::encode_broker_route_response(privilege::BrokerOperation::prepare,
                                                          privilege::Response{lease}, now)
                      .has_value(),
                 "prepare remains unavailable on route codec");
}

} // namespace

auto main() -> int {
    return all_operations_round_trip() && open_frame_without_scope_byte_is_route_set() &&
                   open_frame_with_scope_0x01_is_selected_only() &&
                   open_frame_with_scope_0x02_or_two_bytes_refuses() &&
                   status_mapping_matches_existing_client() &&
                   malformed_or_unsafe_packets_refused() && noncanonical_fields_refused() &&
                   mismatched_request_refused_before_encoding() &&
                   scoped_relay_launch_has_a_separate_exact_wire() &&
                   scoped_relay_launch_refuses_noncanonical_frames() &&
                   scoped_relay_launch_acknowledges_one_checked_pidfd() &&
                   scoped_relay_launch_acknowledgement_refusals_are_descriptor_free() &&
                   scoped_relay_launch_acknowledgement_refuses_noncanonical_success() &&
                   origin_relay_requests_are_exact_and_descriptor_free() &&
                   origin_relay_replies_preserve_target_issued_fields() &&
                   status_outcomes_use_canonical_response_wire() &&
                   route_replies_are_canonical_and_operation_bound()
               ? 0
               : 1;
}
