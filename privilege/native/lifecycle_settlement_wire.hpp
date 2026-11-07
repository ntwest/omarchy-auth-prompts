#pragma once

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

enum class LifecycleSettlementOperation : std::uint8_t {
    settle = 1,
    quiesce = 2,
    prepare_restart = 3,
};

struct LifecycleSettlementWireStatus final {
    BootIdentity boot;
    PolicyGeneration profile_epoch{};
    PolicyGeneration policy_generation{};
    std::size_t active_committed_jobs{};
};

struct LifecycleSettlementWireSuccess final {
    LifecycleSettlementOperation operation{LifecycleSettlementOperation::settle};
    LifecycleSettlementWireStatus status;
};

struct LifecycleSettlementWireRefusal final {
    LifecycleSettlementOperation operation{LifecycleSettlementOperation::settle};
    Error error{Error::denied};
};

using LifecycleSettlementWireReply =
    std::variant<LifecycleSettlementWireSuccess, LifecycleSettlementWireRefusal>;

struct LifecycleSettlementPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

[[nodiscard]] auto is_lifecycle_settlement_wire_candidate(ByteView frame) -> bool;
[[nodiscard]] auto encode_lifecycle_settlement_wire_request(LifecycleSettlementOperation operation)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_lifecycle_settlement_wire_request(ByteView frame,
                                         const LifecycleSettlementPacketMetadata &metadata)
    -> Result<LifecycleSettlementOperation>;
[[nodiscard]] auto
encode_lifecycle_settlement_wire_response(LifecycleSettlementOperation operation,
                                          const LifecycleSettlementWireStatus &status)
    -> Result<Bytes>;
[[nodiscard]] auto
encode_lifecycle_settlement_wire_response(const LifecycleSettlementWireRefusal &refusal)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_lifecycle_settlement_wire_response(ByteView frame,
                                          const LifecycleSettlementPacketMetadata &metadata)
    -> Result<LifecycleSettlementWireReply>;

} // namespace omarchy::privilege
