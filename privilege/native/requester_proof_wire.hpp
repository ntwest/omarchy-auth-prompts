#pragma once

#include "requester_origin_proof.hpp"
#include "types.hpp"

#include <cstddef>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported packet facts from the local SOCK_SEQPACKET receive. The requester derives
// caller identity separately from its captured peer; this codec accepts no caller metadata.
struct RequesterProofPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// PRPQ/PRPA v1 carries the public target preflight fields and a canonical PIV invocation.
// It deliberately has no caller user/process/cgroup, requester policy file, enrollment, or
// signing-key field. The target policy generation is part of the public preflight notice.
struct RequesterProofWireRequest final {
    OriginPreflightNotice notice;
    Invocation invocation;
};

struct RequesterProofWireSuccess final {
    OriginAttestation attestation;
    Bytes record;
    Bytes signature;
};

struct RequesterProofWireRefusal final {
    Error error{Error::denied};
};

using RequesterProofWireResponse =
    std::variant<RequesterProofWireSuccess, RequesterProofWireRefusal>;

[[nodiscard]] auto is_requester_proof_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_requester_proof_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_requester_proof_wire_request(const RequesterProofWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_requester_proof_wire_request(ByteView frame,
                                                       const RequesterProofPacketMetadata &metadata)
    -> Result<RequesterProofWireRequest>;
[[nodiscard]] auto encode_requester_proof_wire_response(const RequesterProofWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_requester_proof_wire_response(ByteView frame, const RequesterProofPacketMetadata &metadata)
    -> Result<RequesterProofWireResponse>;

} // namespace omarchy::privilege
