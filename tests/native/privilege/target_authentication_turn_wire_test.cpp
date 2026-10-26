#include "target_authentication_turn_wire.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <expected>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto request() -> privilege::TargetAuthenticationTurnWireRequest {
    privilege::TargetAuthenticationTurnWireRequest result{};
    result.request_id.value.front() = std::byte{0x11};
    result.route_id.value.front() = std::byte{0x22};
    return result;
}

[[nodiscard]] auto frame_for(const privilege::TargetAuthenticationTurnWireRequest &value)
    -> privilege::Bytes {
    privilege::Bytes frame{
        std::byte{'T'}, std::byte{'A'}, std::byte{'T'}, std::byte{'Q'}, std::byte{1},
    };
    frame.insert(frame.end(), value.request_id.value.begin(), value.request_id.value.end());
    frame.insert(frame.end(), value.route_id.value.begin(), value.route_id.value.end());
    return frame;
}

[[nodiscard]] auto exact_one_fd_request_decodes() -> bool {
    const auto source = request();
    const auto frame = frame_for(source);
    const auto decoded = privilege::decode_target_authentication_turn_wire_request(
        frame, {.received_file_descriptors = 1U});
    return frame.size() == 37U && privilege::is_target_authentication_turn_wire_candidate(frame) &&
           decoded.has_value() && decoded->request_id.value == source.request_id.value &&
           decoded->route_id.value == source.route_id.value;
}

[[nodiscard]] auto malformed_or_unbound_descriptor_requests_refuse() -> bool {
    const auto frame = frame_for(request());
    privilege::Bytes trailing = frame;
    trailing.push_back(std::byte{0});
    privilege::Bytes wrong_magic = frame;
    wrong_magic.front() = std::byte{'X'};
    return !privilege::decode_target_authentication_turn_wire_request(
                frame, {.received_file_descriptors = 0U})
                .has_value() &&
           !privilege::decode_target_authentication_turn_wire_request(
                frame, {.received_file_descriptors = 2U})
                .has_value() &&
           !privilege::decode_target_authentication_turn_wire_request(
                frame, {.received_file_descriptors = 1U, .packet_truncated = true})
                .has_value() &&
           !privilege::decode_target_authentication_turn_wire_request(
                frame, {.received_file_descriptors = 1U, .control_truncated = true})
                .has_value() &&
           !privilege::decode_target_authentication_turn_wire_request(
                trailing, {.received_file_descriptors = 1U})
                .has_value() &&
           !privilege::decode_target_authentication_turn_wire_request(
                wrong_magic, {.received_file_descriptors = 1U})
                .has_value();
}

[[nodiscard]] auto fixed_responses_are_closed() -> bool {
    const auto accepted = privilege::encode_target_authentication_turn_wire_response({});
    const auto refused = privilege::encode_target_authentication_turn_wire_response(
        std::unexpected{privilege::Error::denied});
    const std::array<std::byte, 6> accepted_bytes{
        std::byte{'T'}, std::byte{'A'}, std::byte{'T'}, std::byte{'A'}, std::byte{1}, std::byte{0},
    };
    const std::array<std::byte, 7> refused_bytes{
        std::byte{'T'},
        std::byte{'A'},
        std::byte{'T'},
        std::byte{'A'},
        std::byte{1},
        std::byte{0xff},
        static_cast<std::byte>(privilege::Error::denied),
    };
    return accepted.has_value() &&
           *accepted == privilege::Bytes{accepted_bytes.begin(), accepted_bytes.end()} &&
           refused.has_value() &&
           *refused == privilege::Bytes{refused_bytes.begin(), refused_bytes.end()};
}

} // namespace

auto main() -> int {
    return exact_one_fd_request_decodes() && malformed_or_unbound_descriptor_requests_refuse() &&
                   fixed_responses_are_closed()
               ? 0
               : 1;
}
