#pragma once

#include "types.hpp"

#include <variant>

namespace omarchy::privilege {

// PAHT\x01 is the fixed root-only, no-payload admission-handoff request. PAHA\x01 confirms
// that the broker durably acknowledged the pending activation before opening admission; PAHR\x01
// plus Error is a typed refusal. Neither direction permits descriptors.
struct AdmissionHandoffWireSuccess final {};

struct AdmissionHandoffWireRefusal final {
    Error error{Error::denied};
};

using AdmissionHandoffWireReply =
    std::variant<AdmissionHandoffWireSuccess, AdmissionHandoffWireRefusal>;

struct AdmissionHandoffPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

[[nodiscard]] auto is_admission_handoff_wire_candidate(ByteView frame) -> bool;
[[nodiscard]] auto encode_admission_handoff_wire_request() -> Result<Bytes>;
[[nodiscard]] auto decode_admission_handoff_wire_request(
    ByteView frame, const AdmissionHandoffPacketMetadata &metadata) -> Result<void>;
[[nodiscard]] auto encode_admission_handoff_wire_response(AdmissionHandoffWireSuccess success)
    -> Result<Bytes>;
[[nodiscard]] auto
encode_admission_handoff_wire_response(const AdmissionHandoffWireRefusal &refusal) -> Result<Bytes>;
[[nodiscard]] auto
decode_admission_handoff_wire_response(ByteView frame,
                                       const AdmissionHandoffPacketMetadata &metadata)
    -> Result<AdmissionHandoffWireReply>;

} // namespace omarchy::privilege
