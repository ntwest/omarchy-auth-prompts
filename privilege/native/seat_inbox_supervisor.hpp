#pragma once

#include "broker.hpp"
#include "interactive_command_wire.hpp"
#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <array>
#include <map>
#include <memory>
#include <vector>

namespace omarchy::privilege {

struct SeatInboxMasterLease final {
    RouteId route_id;
    HardwareKeyFingerprint selected_key;
    PolicyGeneration common_generation{};
    MachineIdentity requester_broker;
    MachineIdentity seat_broker;
    ProcessIdentity master;
};

struct SeatInboxControllerLease final {
    ProcessIdentity controller;
    std::array<std::byte, 32U> controller_executable_sha256{};
};

class SeatInboxMasterVerifier {
  public:
    virtual ~SeatInboxMasterVerifier() = default;
    [[nodiscard]] virtual auto open_existing(const RouteEnrollment &route,
                                             const HardwareKeyFingerprint &selected_key)
        -> Result<SeatInboxMasterLease> = 0;
    [[nodiscard]] virtual auto current(const SeatInboxMasterLease &lease) -> Result<void> = 0;
};

class SeatInboxProcessSupervisor {
  public:
    virtual ~SeatInboxProcessSupervisor() = default;
    [[nodiscard]] virtual auto launch(const SeatInboxMasterLease &master)
        -> Result<SeatInboxControllerLease> = 0;
    [[nodiscard]] virtual auto current(const SeatInboxControllerLease &controller)
        -> Result<void> = 0;
    virtual auto close(const SeatInboxControllerLease &controller) -> void = 0;
};

// This is the root-owned lifecycle state. The test factory exposes only injected kernel/process
// seams; the production creator is added with the fixed master checker and child launcher.
class SeatInboxSupervisor final {
  public:
    SeatInboxSupervisor(const SeatInboxSupervisor &) = delete;
    auto operator=(const SeatInboxSupervisor &) -> SeatInboxSupervisor & = delete;
    SeatInboxSupervisor(SeatInboxSupervisor &&) = delete;
    auto operator=(SeatInboxSupervisor &&) -> SeatInboxSupervisor & = delete;
    ~SeatInboxSupervisor();

    [[nodiscard]] static auto
    create_for_testing(std::vector<RouteEnrollment> routes,
                       std::unique_ptr<SeatInboxMasterVerifier> masters,
                       std::unique_ptr<SeatInboxProcessSupervisor> processes)
        -> Result<std::unique_ptr<SeatInboxSupervisor>>;

    [[nodiscard]] auto handle(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse;
    // Returns only the currently retained, healthy facts for a discovery already bound by the
    // requester. This is intentionally not a lifecycle opener and never adopts a PID.
    [[nodiscard]] auto active_for_signing(const InboxRelayDiscovery &discovery)
        -> Result<std::pair<SeatInboxMasterLease, SeatInboxControllerLease>>;
    auto tick() -> void;

  private:
    struct ActiveController final {
        SeatInboxMasterLease master;
        SeatInboxControllerLease controller;
    };
    class ConstructionToken final {
      private:
        friend class SeatInboxSupervisor;
        ConstructionToken() = default;
    };

  public:
    SeatInboxSupervisor(std::vector<RouteEnrollment> routes,
                        std::unique_ptr<SeatInboxMasterVerifier> masters,
                        std::unique_ptr<SeatInboxProcessSupervisor> processes,
                        ConstructionToken) noexcept;

  private:
    [[nodiscard]] auto enrolled(const SeatInboxManagementRequest &request) const
        -> const RouteEnrollment *;
    [[nodiscard]] auto healthy(const ActiveController &active) -> Result<void>;
    auto close(std::map<std::array<std::byte, 16U>, ActiveController>::iterator active,
               const char *reason) -> void;
    [[nodiscard]] auto open(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse;
    [[nodiscard]] auto status(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse;
    [[nodiscard]] auto close_request(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse;

    std::vector<RouteEnrollment> routes_;
    std::unique_ptr<SeatInboxMasterVerifier> masters_;
    std::unique_ptr<SeatInboxProcessSupervisor> processes_;
    std::map<std::array<std::byte, 16U>, ActiveController> active_;
};

} // namespace omarchy::privilege
