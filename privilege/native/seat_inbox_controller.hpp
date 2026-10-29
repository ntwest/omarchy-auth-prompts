#pragma once

#include "types.hpp"

#include <cstdint>
#include <memory>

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

// Laptop root owns this narrow source. A valid RootPolicy or selected-seat label is not enough:
// the implementation must prove active authority and the matching durable activation
// acknowledgement for this exact controller before it permits SIC signing or registration.
class SeatInboxControllerAdmissionGate {
  public:
    virtual ~SeatInboxControllerAdmissionGate() = default;
    [[nodiscard]] virtual auto authorize(const SeatInboxControllerClaim &claim) const
        -> Result<void> = 0;
};

// This role has no default construction and no generic signing API. Production construction is
// deliberately impossible until the root authority/activation-record integration supplies the
// admission gate above.
class SeatInboxControllerRole final {
  private:
    class ConstructionToken final {
      private:
        friend class SeatInboxControllerRole;
        ConstructionToken() = default;
    };

  public:
    [[nodiscard]] static auto create(SeatInboxControllerClaim claim,
                                     const SeatInboxControllerAdmissionGate &gate)
        -> Result<std::unique_ptr<SeatInboxControllerRole>>;

    SeatInboxControllerRole(SeatInboxControllerClaim claim, ConstructionToken) noexcept
        : claim_{std::move(claim)} {}

    [[nodiscard]] auto claim() const noexcept -> const SeatInboxControllerClaim & { return claim_; }

  private:
    SeatInboxControllerClaim claim_;
};

} // namespace omarchy::privilege
