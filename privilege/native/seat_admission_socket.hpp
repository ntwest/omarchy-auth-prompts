#pragma once

#include "root_seat_admission_controller.hpp"
#include "seat_admission_wire.hpp"
#include "types.hpp"

#include <filesystem>
#include <memory>
#include <optional>

namespace omarchy::privilege {

namespace detail {

class SeatAdmissionResponseTask {
  public:
    virtual ~SeatAdmissionResponseTask() = default;
    [[nodiscard]] virtual auto poll() -> std::optional<SeatAdmissionWireResponse> = 0;
};

// This narrow seam exists only to exercise the real Unix-packet boundary. Production adapts the
// root-owned controller below; it does not expose a caller-selected controller over the socket.
class SeatAdmissionControlEndpoint {
  public:
    virtual ~SeatAdmissionControlEndpoint() = default;
    [[nodiscard]] virtual auto handle(const SeatAdmissionWireRequestMessage &request)
        -> SeatAdmissionWireResponse = 0;
    [[nodiscard]] virtual auto start(const SeatAdmissionWireRequestMessage &request)
        -> std::unique_ptr<SeatAdmissionResponseTask>;
    virtual auto tick() -> void = 0;
};

// Test-only connected-socket seam. It checks kernel credentials and process start identity before
// and after receiving exactly one SAQ packet, rejects ancillary data, then sends one canonical SAA
// response for a decoded request.
[[nodiscard]] auto serve_seat_admission_connection_for_test(int descriptor, UserId expected_uid,
                                                            SeatAdmissionControlEndpoint &endpoint)
    -> Result<void>;

} // namespace detail

// Root owns the fixed local SAQ listener. It has no PIN, reply endpoint, SSH transport, or key
// material. The later root daemon supplies its enrolled unprivileged UID and calls progress()
// from its readiness loop. Accepted peers are bounded and advanced without waiting for a packet.
class SeatAdmissionSocket final {
  public:
    SeatAdmissionSocket(const SeatAdmissionSocket &) = delete;
    auto operator=(const SeatAdmissionSocket &) -> SeatAdmissionSocket & = delete;
    SeatAdmissionSocket(SeatAdmissionSocket &&) = delete;
    auto operator=(SeatAdmissionSocket &&) -> SeatAdmissionSocket & = delete;
    ~SeatAdmissionSocket();

    [[nodiscard]] static auto create(UserId expected_uid, RootSeatAdmissionController &controller,
                                     SeatHardwareApprovalSigner *signer = nullptr)
        -> Result<std::unique_ptr<SeatAdmissionSocket>>;

    // Test-only path injection. Production can create only the fixed root-owned listener.
    [[nodiscard]] static auto create_for_testing(const std::filesystem::path &path,
                                                 UserId expected_uid,
                                                 detail::SeatAdmissionControlEndpoint &endpoint)
        -> Result<std::unique_ptr<SeatAdmissionSocket>>;

    // The borrowed listener descriptor is valid only until this socket is destroyed. It is for
    // readiness polling; callers must advance accepted peers through progress().
    [[nodiscard]] auto listener_fd() const -> Result<int>;

    // Accepts and advances ready local peers without blocking. An incomplete or refused peer is
    // isolated from later peers; accepted-peer storage and its deadline are fixed and bounded.
    [[nodiscard]] auto progress() -> Result<void>;

    // Compatibility spelling for a single nonblocking progress pass.
    [[nodiscard]] auto serve_once() -> Result<void>;

  private:
    class Impl;
    class ConstructionToken final {
      private:
        friend class SeatAdmissionSocket;
        ConstructionToken() = default;
    };

  public:
    SeatAdmissionSocket(int listener, UserId expected_uid,
                        detail::SeatAdmissionControlEndpoint &endpoint, ProcessId creator_pid,
                        ProcessStartIdentity creator_start, bool root_owned,
                        ConstructionToken) noexcept;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
