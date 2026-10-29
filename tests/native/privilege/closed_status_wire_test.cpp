#include "closed_status_wire.hpp"
#include "types.hpp"

#include <cstddef>
#include <expected>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto exact_request_has_no_payload_or_descriptors() -> bool {
    const auto request = privilege::encode_closed_status_wire_request();
    if (!request.has_value() || request->size() != 5U ||
        !privilege::is_closed_status_wire_candidate(*request) ||
        !privilege::decode_closed_status_wire_request(*request, {}).has_value()) {
        return false;
    }
    privilege::Bytes trailing = *request;
    trailing.push_back(std::byte{0});
    return !privilege::decode_closed_status_wire_request(trailing, {}).has_value() &&
           !privilege::decode_closed_status_wire_request(*request,
                                                         {.received_file_descriptors = 1U})
                .has_value();
}

[[nodiscard]] auto exact_typed_responses_round_trip_without_descriptors() -> bool {
    const auto success =
        privilege::encode_closed_status_wire_response(privilege::ClosedStatusWireProof{});
    const auto refusal = privilege::encode_closed_status_wire_response(
        privilege::ClosedStatusWireRefusal{.error = privilege::Error::denied});
    const auto decoded_success = success.has_value()
                                     ? privilege::decode_closed_status_wire_response(*success, {})
                                     : privilege::Result<privilege::ClosedStatusWireReply>{
                                           std::unexpected{privilege::Error::unavailable}};
    const auto decoded_refusal = refusal.has_value()
                                     ? privilege::decode_closed_status_wire_response(*refusal, {})
                                     : privilege::Result<privilege::ClosedStatusWireReply>{
                                           std::unexpected{privilege::Error::unavailable}};
    const auto *const proof = decoded_success.has_value()
                                  ? std::get_if<privilege::ClosedStatusWireProof>(&*decoded_success)
                                  : nullptr;
    const auto *const typed_refusal =
        decoded_refusal.has_value()
            ? std::get_if<privilege::ClosedStatusWireRefusal>(&*decoded_refusal)
            : nullptr;
    return success.has_value() && success->size() == 5U && refusal.has_value() &&
           refusal->size() == 6U && proof != nullptr && typed_refusal != nullptr &&
           typed_refusal->error == privilege::Error::denied &&
           !privilege::decode_closed_status_wire_response(*success,
                                                          {.received_file_descriptors = 1U})
                .has_value();
}

} // namespace

auto main() -> int {
    return exact_request_has_no_payload_or_descriptors() &&
                   exact_typed_responses_round_trip_without_descriptors()
               ? 0
               : 1;
}
