#pragma once

#include "seat_observation.hpp"
#include "types.hpp"

#include <cstddef>
#include <variant>

namespace omarchy::privilege {

// Kernel-reported packet facts from each local SOCK_SEQPACKET endpoint. SOFQ/SOFA frames are
// transport-agnostic and may cross the target-to-seat SSH stream; the endpoint that reads a
// local packet supplies these facts before accepting its contents.
struct SeatObservationPacketMetadata final {
    std::size_t received_file_descriptors{};
    bool packet_truncated{};
    bool control_truncated{};
};

// SOB v1 is the canonical detached-signature record. It binds the signature purpose, all target
// challenge context, and the observed state. The purpose byte is deliberately separate from the
// invocation, origin, approval, and status signature domains. Decoding is structural only; the
// target SeatObservationSession remains responsible for cryptographic verification and nonce use.
[[nodiscard]] auto encode_seat_observation_record(const SeatObservation &observation)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_observation_record(ByteView record) -> Result<SeatObservation>;

// SOFQ/SOFA v1 carries a target-issued freshness challenge and a seat's detached-signed answer.
// A response does not establish signature validity or consume a challenge; it only reconstructs
// canonical bytes so the target session can make those decisions.
struct SeatObservationWireRequest final {
    SeatFreshnessChallenge challenge;
};

struct SeatObservationWireSuccess final {
    SignedSeatObservation observation;
};

struct SeatObservationWireRefusal final {
    Error error{Error::denied};
};

using SeatObservationWireResponse =
    std::variant<SeatObservationWireSuccess, SeatObservationWireRefusal>;

[[nodiscard]] auto is_seat_observation_wire_request(ByteView frame) -> bool;
[[nodiscard]] auto is_seat_observation_wire_response(ByteView frame) -> bool;
[[nodiscard]] auto encode_seat_observation_wire_request(const SeatObservationWireRequest &request)
    -> Result<Bytes>;
[[nodiscard]] auto
decode_seat_observation_wire_request(ByteView frame, const SeatObservationPacketMetadata &metadata)
    -> Result<SeatObservationWireRequest>;
[[nodiscard]] auto
encode_seat_observation_wire_response(const SeatObservationWireResponse &response) -> Result<Bytes>;
[[nodiscard]] auto
decode_seat_observation_wire_response(ByteView frame, const SeatObservationPacketMetadata &metadata)
    -> Result<SeatObservationWireResponse>;

} // namespace omarchy::privilege
