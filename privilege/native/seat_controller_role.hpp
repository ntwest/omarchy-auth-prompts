#pragma once

#include "types.hpp"

#include <array>
#include <cstdint>
#include <optional>

namespace omarchy::privilege {

// SRC is a Laptop-root-issued, one-use dependency for a future output plane. It is neither an
// approval nor a capability: this foundation only preserves canonical public bytes.
enum class SeatControllerRoleSignaturePurpose : std::uint8_t {
    seat_output_role_v1 = 0xBCU,
};

enum class SeatControllerRoleSubpurpose : std::uint8_t {
    requester_proof = 1U,
    target_output_attach = 2U,
    requester_output_attach = 3U,
};

struct SeatControllerRoleGrant final {
    SeatControllerRoleSubpurpose subpurpose{SeatControllerRoleSubpurpose::requester_proof};
    RouteId route_id;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration common_generation{};
    MachineIdentity seat_broker;
    MachineIdentity requester_broker;
    MachineIdentity target_broker;
    ProcessIdentity controller;
    std::array<std::byte, 32> controller_executable_sha256{};
    Nonce grant_nonce;
    RequestId request_id;
    ChallengeDigest invocation_digest;
    std::optional<Nonce> ticket;
};

[[nodiscard]] auto encode_seat_controller_role_grant(const SeatControllerRoleGrant &grant)
    -> Result<Bytes>;
[[nodiscard]] auto decode_seat_controller_role_grant(ByteView record)
    -> Result<SeatControllerRoleGrant>;

} // namespace omarchy::privilege
