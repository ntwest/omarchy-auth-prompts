#include "lifecycle_settlement_wire.hpp"

#include "types.hpp"

#include <cstddef>
#include <expected>
#include <utility>
#include <variant>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto settlement_status() -> privilege::LifecycleSettlementWireStatus {
    privilege::BootIdentity boot{.value = privilege::Bytes(32U, std::byte{0x31})};
    return {
        .boot = std::move(boot),
        .profile_epoch = 7U,
        .policy_generation = 9U,
        .active_committed_jobs = 3U,
    };
}

[[nodiscard]] auto request_is_exact_and_root_metadata_safe() -> bool {
    const auto encoded = privilege::encode_lifecycle_settlement_wire_request(
        privilege::LifecycleSettlementOperation::settle);
    if (!encoded.has_value() || encoded->size() != 6U ||
        !privilege::is_lifecycle_settlement_wire_candidate(*encoded)) {
        return false;
    }
    const auto restart = privilege::encode_lifecycle_settlement_wire_request(
        static_cast<privilege::LifecycleSettlementOperation>(3));
    if (!restart.has_value()) {
        return false;
    }
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{0});
    privilege::Bytes substituted = *encoded;
    substituted.back() = std::byte{4};
    const privilege::LifecycleSettlementPacketMetadata no_descriptors{};
    const auto decoded =
        privilege::decode_lifecycle_settlement_wire_request(*encoded, no_descriptors);
    return decoded.has_value() && *decoded == privilege::LifecycleSettlementOperation::settle &&
           !privilege::decode_lifecycle_settlement_wire_request(trailing, no_descriptors)
                .has_value() &&
           !privilege::decode_lifecycle_settlement_wire_request(substituted, no_descriptors)
                .has_value() &&
           !privilege::decode_lifecycle_settlement_wire_request(*encoded,
                                                                {.received_file_descriptors = 1U})
                .has_value();
}

[[nodiscard]] auto response_binds_operation_and_fence() -> bool {
    const auto encoded = privilege::encode_lifecycle_settlement_wire_response(
        privilege::LifecycleSettlementOperation::quiesce, settlement_status());
    const auto decoded = encoded.has_value()
                             ? privilege::decode_lifecycle_settlement_wire_response(*encoded, {})
                             : privilege::Result<privilege::LifecycleSettlementWireReply>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const success =
        decoded.has_value() ? std::get_if<privilege::LifecycleSettlementWireSuccess>(&*decoded)
                            : nullptr;
    return encoded.has_value() && encoded->size() == 59U && success != nullptr &&
           success->operation == privilege::LifecycleSettlementOperation::quiesce &&
           success->status.boot.value == settlement_status().boot.value &&
           success->status.profile_epoch == 7U && success->status.policy_generation == 9U &&
           success->status.active_committed_jobs == 3U;
}

[[nodiscard]] auto response_refuses_substitution_and_invalid_fences() -> bool {
    const auto encoded = privilege::encode_lifecycle_settlement_wire_response(
        privilege::LifecycleSettlementOperation::settle, settlement_status());
    if (!encoded.has_value()) {
        return false;
    }
    privilege::Bytes wrong_operation = *encoded;
    wrong_operation[6U] = std::byte{4};
    privilege::Bytes zero_generation = *encoded;
    zero_generation[45U] = std::byte{0};
    zero_generation[46U] = std::byte{0};
    zero_generation[47U] = std::byte{0};
    zero_generation[48U] = std::byte{0};
    zero_generation[49U] = std::byte{0};
    zero_generation[50U] = std::byte{0};
    zero_generation[51U] = std::byte{0};
    zero_generation[52U] = std::byte{0};
    privilege::Bytes trailing = *encoded;
    trailing.push_back(std::byte{0});
    auto invalid_status = settlement_status();
    invalid_status.policy_generation = 0U;
    return !privilege::decode_lifecycle_settlement_wire_response(wrong_operation, {}).has_value() &&
           !privilege::decode_lifecycle_settlement_wire_response(zero_generation, {}).has_value() &&
           !privilege::decode_lifecycle_settlement_wire_response(trailing, {}).has_value() &&
           !privilege::encode_lifecycle_settlement_wire_response(
                privilege::LifecycleSettlementOperation::settle, invalid_status)
                .has_value();
}

[[nodiscard]] auto refusal_echoes_only_a_valid_operation() -> bool {
    const auto encoded = privilege::encode_lifecycle_settlement_wire_response(
        privilege::LifecycleSettlementWireRefusal{
            .operation = privilege::LifecycleSettlementOperation::settle,
            .error = privilege::Error::denied,
        });
    const auto decoded = encoded.has_value()
                             ? privilege::decode_lifecycle_settlement_wire_response(*encoded, {})
                             : privilege::Result<privilege::LifecycleSettlementWireReply>{
                                   std::unexpected{privilege::Error::invalid_input}};
    const auto *const refusal =
        decoded.has_value() ? std::get_if<privilege::LifecycleSettlementWireRefusal>(&*decoded)
                            : nullptr;
    privilege::Bytes substituted = encoded.value_or(privilege::Bytes{});
    if (substituted.size() == 8U) {
        substituted[6U] = std::byte{0};
    }
    return refusal != nullptr &&
           refusal->operation == privilege::LifecycleSettlementOperation::settle &&
           refusal->error == privilege::Error::denied &&
           !privilege::decode_lifecycle_settlement_wire_response(substituted, {}).has_value();
}

} // namespace

auto main() -> int {
    const bool passed = request_is_exact_and_root_metadata_safe() &&
                        response_binds_operation_and_fence() &&
                        response_refuses_substitution_and_invalid_fences() &&
                        refusal_echoes_only_a_valid_operation();
    return passed ? 0 : 1;
}
