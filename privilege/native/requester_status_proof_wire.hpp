#pragma once

#include "requester_status_proof.hpp"
#include "types.hpp"

#include <cstddef>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported packet facts from the requester-local SOCK_SEQPACKET receive. The proof
// service captures the caller from KernelPeer. PSPQ has no separate caller, UID, broker-key, or
// key-path selector; identities embedded in the signed target record remain untrusted here.
struct RequesterStatusProofPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// PSPQ/PSPA v1 carries one purported target-signed PST challenge and one purported requester
// PST proof. This codec checks canonical bytes only. The requester service verifies signatures
// and local enrollment. It is distinct from PSRQ/PSRS and PRPQ/PRPA traffic.
struct RequesterStatusProofWireRequest final {
    SignedTargetStatusChallenge challenge;
};

struct RequesterStatusProofWireSuccess final {
    SignedRequesterStatusProof proof;
};

struct RequesterStatusProofWireRefusal final {
    Error error{Error::denied};
};

using RequesterStatusProofWireResponse =
    std::variant<RequesterStatusProofWireSuccess, RequesterStatusProofWireRefusal>;

[[nodiscard]] auto is_requester_status_proof_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_requester_status_proof_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto
encode_requester_status_proof_wire_request(const RequesterStatusProofWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_requester_status_proof_wire_request(ByteView frame,
                                           const RequesterStatusProofPacketMetadata &metadata)
    -> Result<RequesterStatusProofWireRequest>;
[[nodiscard]] auto
encode_requester_status_proof_wire_response(const RequesterStatusProofWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_requester_status_proof_wire_response(ByteView frame,
                                            const RequesterStatusProofPacketMetadata &metadata)
    -> Result<RequesterStatusProofWireResponse>;

} // namespace omarchy::privilege
