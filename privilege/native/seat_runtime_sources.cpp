#include "seat_runtime_sources.hpp"

#include "types.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <expected>
#include <span>
#include <sys/random.h>

namespace omarchy::privilege {
namespace {

class NativeSeatRuntimeSystem final : public detail::SeatRuntimeSystem {
  public:
    [[nodiscard]] auto monotonic_nanoseconds() const noexcept
        -> Result<std::chrono::nanoseconds> override {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch());
    }

    [[nodiscard]] auto kernel_random(const std::span<std::byte> output) const noexcept
        -> Result<std::size_t> override {
        const auto received = ::getrandom(output.data(), output.size(), 0U);
        if (received < 0) {
            return std::unexpected{Error::unavailable};
        }
        return static_cast<std::size_t>(received);
    }
};

[[nodiscard]] auto native_system() noexcept -> const detail::SeatRuntimeSystem & {
    static const NativeSeatRuntimeSystem system;
    return system;
}

[[nodiscard]] auto nonzero(const Nonce &nonce) noexcept -> bool {
    return std::ranges::any_of(nonce.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto next_nonce(const detail::SeatRuntimeSystem &system) -> Result<Nonce> {
    Nonce nonce{};
    const auto received = system.kernel_random(nonce.value);
    if (!received.has_value() || *received != nonce.value.size() || !nonzero(nonce)) {
        return std::unexpected{Error::unavailable};
    }
    return nonce;
}

} // namespace

auto SeatRuntimeClock::now() const noexcept -> std::chrono::nanoseconds {
    constexpr auto failed = std::chrono::nanoseconds::max().count();
    auto previous = last_nanoseconds_.load(std::memory_order_relaxed);
    if (previous == failed) {
        return std::chrono::nanoseconds::max();
    }
    const auto observed = system_.monotonic_nanoseconds();
    if (!observed.has_value() || *observed < std::chrono::nanoseconds{} ||
        observed->count() == failed) {
        last_nanoseconds_.store(failed, std::memory_order_relaxed);
        return std::chrono::nanoseconds::max();
    }
    const auto candidate = observed->count();
    for (;;) {
        if (previous == failed || (previous >= 0 && candidate < previous)) {
            last_nanoseconds_.store(failed, std::memory_order_relaxed);
            return std::chrono::nanoseconds::max();
        }
        if (last_nanoseconds_.compare_exchange_weak(previous, candidate, std::memory_order_relaxed,
                                                    std::memory_order_relaxed)) {
            return *observed;
        }
    }
}

SystemSeatPopupClock::SystemSeatPopupClock() noexcept : clock_{native_system()} {}

SystemSeatPopupClock::SystemSeatPopupClock(const detail::SeatRuntimeSystem &system) noexcept
    : clock_{system} {}

auto SystemSeatPopupClock::now() const noexcept -> std::chrono::nanoseconds { return clock_.now(); }

SystemSeatObservationClock::SystemSeatObservationClock() noexcept : clock_{native_system()} {}

SystemSeatObservationClock::SystemSeatObservationClock(
    const detail::SeatRuntimeSystem &system) noexcept
    : clock_{system} {}

auto SystemSeatObservationClock::now() const noexcept -> std::chrono::nanoseconds {
    return clock_.now();
}

SystemSeatPopupNonceSource::SystemSeatPopupNonceSource() noexcept : system_{native_system()} {}

SystemSeatPopupNonceSource::SystemSeatPopupNonceSource(
    const detail::SeatRuntimeSystem &system) noexcept
    : system_{system} {}

auto SystemSeatPopupNonceSource::next() -> Result<Nonce> { return next_nonce(system_); }

SystemSeatObservationNonceSource::SystemSeatObservationNonceSource() noexcept
    : system_{native_system()} {}

SystemSeatObservationNonceSource::SystemSeatObservationNonceSource(
    const detail::SeatRuntimeSystem &system) noexcept
    : system_{system} {}

auto SystemSeatObservationNonceSource::next() -> Result<Nonce> { return next_nonce(system_); }

} // namespace omarchy::privilege
