#pragma once

#include "seat_observation.hpp"
#include "seat_popup_service.hpp"
#include "types.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <span>

namespace omarchy::privilege {

namespace detail {

// This is the only injectable boundary for the local monotonic clock and kernel entropy.
// Production adapters use the native implementation; tests use a deterministic implementation.
class SeatRuntimeSystem {
  public:
    virtual ~SeatRuntimeSystem() = default;
    [[nodiscard]] virtual auto monotonic_nanoseconds() const noexcept
        -> Result<std::chrono::nanoseconds> = 0;
    [[nodiscard]] virtual auto kernel_random(std::span<std::byte> output) const noexcept
        -> Result<std::size_t> = 0;
};

} // namespace detail

// Each source preserves the monotonic contract locally. A clock read failure or a regression is
// represented as the latest possible time, which makes the bounded admission paths expire.
class SeatRuntimeClock final {
  public:
    explicit SeatRuntimeClock(const detail::SeatRuntimeSystem &system) noexcept : system_{system} {}

    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds;

  private:
    const detail::SeatRuntimeSystem &system_;
    mutable std::atomic<std::chrono::nanoseconds::rep> last_nanoseconds_{-1};
};

// These production adapters expose no caller-controlled clock or entropy input. Their overloads
// accepting SeatRuntimeSystem are deterministic test seams; callers retain the source lifetime.
class SystemSeatPopupClock final : public SeatPopupClock {
  public:
    SystemSeatPopupClock() noexcept;
    explicit SystemSeatPopupClock(const detail::SeatRuntimeSystem &system) noexcept;

    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override;

  private:
    SeatRuntimeClock clock_;
};

class SystemSeatObservationClock final : public SeatObservationClock {
  public:
    SystemSeatObservationClock() noexcept;
    explicit SystemSeatObservationClock(const detail::SeatRuntimeSystem &system) noexcept;

    [[nodiscard]] auto now() const noexcept -> std::chrono::nanoseconds override;

  private:
    SeatRuntimeClock clock_;
};

class SystemSeatPopupNonceSource final : public SeatPopupNonceSource {
  public:
    SystemSeatPopupNonceSource() noexcept;
    explicit SystemSeatPopupNonceSource(const detail::SeatRuntimeSystem &system) noexcept;

    [[nodiscard]] auto next() -> Result<Nonce> override;

  private:
    const detail::SeatRuntimeSystem &system_;
};

class SystemSeatObservationNonceSource final : public SeatObservationNonceSource {
  public:
    SystemSeatObservationNonceSource() noexcept;
    explicit SystemSeatObservationNonceSource(const detail::SeatRuntimeSystem &system) noexcept;

    [[nodiscard]] auto next() -> Result<Nonce> override;

  private:
    const detail::SeatRuntimeSystem &system_;
};

} // namespace omarchy::privilege
