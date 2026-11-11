#pragma once

#include "root_seat_signing_controller.hpp"
#include "seat_signing_wire.hpp"
#include "types.hpp"

#include <filesystem>
#include <memory>

namespace omarchy::privilege {

namespace detail {

class SeatSigningControlEndpoint {
  public:
    virtual ~SeatSigningControlEndpoint() = default;
    [[nodiscard]] virtual auto handle(const SeatSigningWireRequest &request)
        -> SeatSigningWireResponse = 0;
    virtual auto tick() -> void = 0;
};

[[nodiscard]] auto serve_seat_signing_connection_for_test(int descriptor, UserId expected_uid,
                                                          SeatSigningControlEndpoint &endpoint)
    -> Result<void>;

} // namespace detail

// Root owns the fixed local SSQ listener. It accepts only the enrolled unprivileged account and
// contains no PIN, key selector, remote endpoint, or caller-supplied privilege policy.
class SeatSigningSocket final {
  public:
    SeatSigningSocket(const SeatSigningSocket &) = delete;
    auto operator=(const SeatSigningSocket &) -> SeatSigningSocket & = delete;
    SeatSigningSocket(SeatSigningSocket &&) = delete;
    auto operator=(SeatSigningSocket &&) -> SeatSigningSocket & = delete;
    ~SeatSigningSocket();

    [[nodiscard]] static auto create(UserId expected_uid, RootSeatSigningController &controller)
        -> Result<std::unique_ptr<SeatSigningSocket>>;
    [[nodiscard]] static auto create_for_testing(const std::filesystem::path &path,
                                                 UserId expected_uid,
                                                 detail::SeatSigningControlEndpoint &endpoint)
        -> Result<std::unique_ptr<SeatSigningSocket>>;

    [[nodiscard]] auto listener_fd() const -> Result<int>;
    [[nodiscard]] auto progress() -> Result<void>;
    [[nodiscard]] auto serve_once() -> Result<void>;

  private:
    class Impl;
    class ConstructionToken final {
      private:
        friend class SeatSigningSocket;
        ConstructionToken() = default;
    };

  public:
    SeatSigningSocket(int listener, UserId expected_uid,
                      detail::SeatSigningControlEndpoint &endpoint, ProcessId creator_pid,
                      ProcessStartIdentity creator_start, bool root_owned,
                      ConstructionToken) noexcept;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
