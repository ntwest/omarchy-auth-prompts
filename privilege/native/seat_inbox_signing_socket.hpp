#pragma once

#include "seat_inbox_issuer.hpp"

#include <filesystem>
#include <memory>

namespace omarchy::privilege {

class SeatInboxSigningSocket final {
  public:
    SeatInboxSigningSocket(const SeatInboxSigningSocket &) = delete;
    auto operator=(const SeatInboxSigningSocket &) -> SeatInboxSigningSocket & = delete;
    SeatInboxSigningSocket(SeatInboxSigningSocket &&) = delete;
    auto operator=(SeatInboxSigningSocket &&) -> SeatInboxSigningSocket & = delete;
    ~SeatInboxSigningSocket();
    [[nodiscard]] static auto create(UserId expected_uid, RootSeatInboxIssuer &issuer)
        -> Result<std::unique_ptr<SeatInboxSigningSocket>>;
    [[nodiscard]] static auto create_for_testing(const std::filesystem::path &path,
                                                 UserId expected_uid, RootSeatInboxIssuer &issuer)
        -> Result<std::unique_ptr<SeatInboxSigningSocket>>;
    [[nodiscard]] auto listener_fd() const -> Result<int>;
    [[nodiscard]] auto progress() -> Result<void>;

  private:
    class Impl;

  public:
    // The private Impl type keeps construction confined to the validated factories.
    explicit SeatInboxSigningSocket(std::unique_ptr<Impl> impl) noexcept;

  private:
    std::unique_ptr<Impl> impl_;
};

} // namespace omarchy::privilege
