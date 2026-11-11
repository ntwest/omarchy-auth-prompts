#pragma once

#include "types.hpp"

#include <cstddef>
#include <variant>

namespace omarchy::privilege {

// PCST\x01 is a root-only, read-only check that the listener is the prepared closed runtime.
// PCSA\x01 proves that state; PCSR\x01 plus Error is a typed refusal.
struct ClosedStatusWireRefusal final {
    Error error{Error::denied};
};

struct ClosedStatusWireProof final {};

using ClosedStatusWireReply = std::variant<ClosedStatusWireProof, ClosedStatusWireRefusal>;

struct ClosedStatusPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

[[nodiscard]] auto is_closed_status_wire_candidate(ByteView frame) -> bool;
[[nodiscard]] auto encode_closed_status_wire_request() -> Result<Bytes>;
[[nodiscard]] auto decode_closed_status_wire_request(ByteView frame,
                                                     const ClosedStatusPacketMetadata &metadata)
    -> Result<void>;
[[nodiscard]] auto encode_closed_status_wire_response(ClosedStatusWireProof proof) -> Result<Bytes>;
[[nodiscard]] auto encode_closed_status_wire_response(const ClosedStatusWireRefusal &refusal)
    -> Result<Bytes>;
[[nodiscard]] auto decode_closed_status_wire_response(ByteView frame,
                                                      const ClosedStatusPacketMetadata &metadata)
    -> Result<ClosedStatusWireReply>;

} // namespace omarchy::privilege
