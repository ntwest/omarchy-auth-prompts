#pragma once

#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported facts from the root-owned local seat-signing socket. This codec accepts no
// descriptors, so a caller cannot smuggle a key, helper, reply socket, or other authority.
struct SeatSigningPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

enum class SeatSigningOperation : std::uint8_t {
    boot_proof = 1U,
    observation = 2U,
    reserved = 0xFFU,
};

// The target challenge remains opaque to this codec. The root service verifies its exact signed
// bytes against root-owned enrollment before it issues a boot proof or retains it for observations.
struct SeatSigningBootProofWireRequest final {
    Bytes target_challenge_record;
    Bytes target_challenge_signature;
};

// A later observation carries only the target-issued freshness challenge. It has no target key,
// route, helper, user, PIN, or destination selector.
struct SeatSigningObservationWireRequest final {
    SeatFreshnessChallenge challenge;
};

using SeatSigningWireRequest =
    std::variant<SeatSigningBootProofWireRequest, SeatSigningObservationWireRequest>;

struct SeatSigningBootProofWireSuccess final {
    SignedSeatBootProof proof;
};

struct SeatSigningObservationWireSuccess final {
    SignedSeatObservation observation;
};

struct SeatSigningWireRefusal final {
    SeatSigningOperation operation{SeatSigningOperation::boot_proof};
    Error error{Error::denied};
};

using SeatSigningWireResponse =
    std::variant<SeatSigningBootProofWireSuccess, SeatSigningObservationWireSuccess,
                 SeatSigningWireRefusal>;

[[nodiscard]] auto is_seat_signing_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_seat_signing_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_seat_signing_wire_request(const SeatSigningWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_signing_wire_request(ByteView frame,
                                                    const SeatSigningPacketMetadata &metadata)
    -> Result<SeatSigningWireRequest>;
[[nodiscard]] auto encode_seat_signing_wire_response(const SeatSigningWireResponse &response)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_signing_wire_response(ByteView frame,
                                                     const SeatSigningPacketMetadata &metadata,
                                                     SeatSigningOperation expected)
    -> Result<SeatSigningWireResponse>;

} // namespace omarchy::privilege
