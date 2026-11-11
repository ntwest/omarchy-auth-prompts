#pragma once

#include "interactive_command_wire.hpp"
#include "seat_inbox_controller.hpp"
#include "types.hpp"

#include <array>
#include <memory>

namespace omarchy::privilege {

class SeatInboxSupervisor;

struct SeatInboxSignRequest final {
    InboxRelayDiscovery discovery;
};
struct SeatInboxSignSuccess final {
    Bytes claim_record;
    Bytes signature;
};
struct SeatInboxSignRefusal final {
    Error error{Error::denied};
};

struct SeatInboxIssuerFacts final {
    ProcessIdentity controller;
    std::array<std::byte, 32U> controller_executable_sha256{};
    RouteId route_id;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration generation{};
    MachineIdentity requester_broker;
    MachineIdentity seat_broker;
};

class SeatInboxControllerRecordSigner {
  public:
    virtual ~SeatInboxControllerRecordSigner() = default;
    [[nodiscard]] virtual auto sign_seat_inbox_controller_v1(ByteView canonical_record)
        -> Result<Bytes> = 0;
};

// This issuer has exactly one signature domain. It receives only a previously validated relay
// discovery and always supplies controller identity from retained root facts.
class RootSeatInboxIssuer final {
  public:
    [[nodiscard]] static auto
    create_for_testing(SeatInboxIssuerFacts facts,
                       std::unique_ptr<SeatInboxControllerRecordSigner> signer)
        -> Result<std::unique_ptr<RootSeatInboxIssuer>>;
    [[nodiscard]] static auto
    create_for_supervisor(SeatInboxSupervisor &supervisor,
                          std::unique_ptr<SeatInboxControllerRecordSigner> signer)
        -> Result<std::unique_ptr<RootSeatInboxIssuer>>;
    RootSeatInboxIssuer(const RootSeatInboxIssuer &) = delete;
    auto operator=(const RootSeatInboxIssuer &) -> RootSeatInboxIssuer & = delete;
    RootSeatInboxIssuer(RootSeatInboxIssuer &&) = delete;
    auto operator=(RootSeatInboxIssuer &&) -> RootSeatInboxIssuer & = delete;
    ~RootSeatInboxIssuer() = default;

    [[nodiscard]] auto issue(const SeatInboxSignRequest &request) -> Result<SeatInboxSignSuccess>;
    [[nodiscard]] auto issue_from_peer(const SeatInboxSignRequest &request,
                                       const ProcessIdentity &peer) -> Result<SeatInboxSignSuccess>;

    // Public solely for std::make_unique; factories are the only validated construction path.
    RootSeatInboxIssuer(SeatInboxIssuerFacts facts,
                        std::unique_ptr<SeatInboxControllerRecordSigner> signer) noexcept;
    RootSeatInboxIssuer(SeatInboxSupervisor &supervisor,
                        std::unique_ptr<SeatInboxControllerRecordSigner> signer) noexcept;

  private:
    SeatInboxIssuerFacts facts_;
    SeatInboxSupervisor *supervisor_{};
    std::unique_ptr<SeatInboxControllerRecordSigner> signer_;
};

} // namespace omarchy::privilege
