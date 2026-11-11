#pragma once

#include "seat_inbox_management_wire.hpp"
#include "types.hpp"

#include <filesystem>
#include <memory>

namespace omarchy::privilege::detail {

class SeatInboxManagementEndpoint {
  public:
    virtual ~SeatInboxManagementEndpoint() = default;
    [[nodiscard]] virtual auto handle(const SeatInboxManagementRequest &request)
        -> SeatInboxManagementWireResponse = 0;
};

[[nodiscard]] auto serve_seat_inbox_management_connection_for_test(
    int descriptor, UserId expected_uid, SeatInboxManagementEndpoint &endpoint) -> Result<void>;

} // namespace omarchy::privilege::detail

namespace omarchy::privilege {

class SeatInboxSupervisor;

// Root owns this fixed management listener. Its caller may select only an enrolled route/key;
// the listener never trusts the caller's executable, process identity, or runtime cache.
class SeatInboxManagementSocket final {
  public:
    SeatInboxManagementSocket(const SeatInboxManagementSocket &) = delete;
    auto operator=(const SeatInboxManagementSocket &) -> SeatInboxManagementSocket & = delete;
    SeatInboxManagementSocket(SeatInboxManagementSocket &&) = delete;
    auto operator=(SeatInboxManagementSocket &&) -> SeatInboxManagementSocket & = delete;
    ~SeatInboxManagementSocket();

    [[nodiscard]] static auto create(UserId expected_uid, SeatInboxSupervisor &supervisor)
        -> Result<std::unique_ptr<SeatInboxManagementSocket>>;
    [[nodiscard]] static auto create_for_testing(const std::filesystem::path &path,
                                                 UserId expected_uid,
                                                 detail::SeatInboxManagementEndpoint &endpoint)
        -> Result<std::unique_ptr<SeatInboxManagementSocket>>;

    [[nodiscard]] auto listener_fd() const -> Result<int>;
    [[nodiscard]] auto progress() -> Result<void>;
    [[nodiscard]] auto serve_once() -> Result<void>;

  private:
    class Impl;
    class ConstructionToken final {
      private:
        friend class SeatInboxManagementSocket;
        ConstructionToken() = default;
    };

  public:
    SeatInboxManagementSocket(int listener, UserId expected_uid,
                              detail::SeatInboxManagementEndpoint &endpoint, ProcessId creator_pid,
                              ProcessStartIdentity creator_start, bool root_owned,
                              ConstructionToken) noexcept;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
