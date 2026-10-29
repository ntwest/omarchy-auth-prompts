#pragma once

#include "types.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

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

// A valid RootPolicy or a selected-seat label is not enough. A later integration must prove both
// active authority and the exact durable activation acknowledgement before it creates this role.
class SeatControllerRoleAdmissionGate {
  public:
    virtual ~SeatControllerRoleAdmissionGate() = default;
    [[nodiscard]] virtual auto authorize(const SeatControllerRoleGrant &grant) const
        -> Result<void> = 0;
};

// This shell cannot sign, mint, or extend a grant. Production construction remains impossible
// until the authority and durable-ack integration supplies the admission gate.
class SeatControllerRole final {
  private:
    class ConstructionToken final {
      private:
        friend class SeatControllerRole;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto create(SeatControllerRoleGrant grant,
                                     const SeatControllerRoleAdmissionGate &gate)
        -> Result<std::unique_ptr<SeatControllerRole>>;

    SeatControllerRole(SeatControllerRoleGrant grant, ConstructionToken) noexcept
        : grant_{std::move(grant)} {}

    [[nodiscard]] auto grant() const noexcept -> const SeatControllerRoleGrant & { return grant_; }

  private:
    SeatControllerRoleGrant grant_;
};

} // namespace omarchy::privilege
