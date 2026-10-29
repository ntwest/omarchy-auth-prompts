#pragma once

#include "types.hpp"

#include <cstdint>

namespace omarchy::privilege {

// SIC is a Laptop-root-issued registration proof for one already checked inbox relay. It is not
// an approval, a requester proof, or an output-role grant.
enum class SeatInboxControllerSignaturePurpose : std::uint8_t {
    seat_inbox_controller_v1 = 0xBBU,
};

struct SeatInboxControllerClaim final {
    RouteId route_id;
    RequestId scope_id;
    Nonce inbox_nonce;
    Nonce relay_nonce;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration common_generation{};
    MachineIdentity requester_broker;
    MachineIdentity seat_broker;
    ProcessIdentity controller;
    std::array<std::byte, 32> controller_executable_sha256{};
};

[[nodiscard]] auto encode_seat_inbox_controller_claim(const SeatInboxControllerClaim &claim)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_inbox_controller_claim(ByteView record)
    -> Result<SeatInboxControllerClaim>;

} // namespace omarchy::privilege
