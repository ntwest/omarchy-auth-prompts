#include "seat_runtime_sources.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <iostream>
#include <span>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view label) -> bool {
    if (!condition) {
        std::cerr << "failed: " << label << '\n';
    }
    return condition;
}

class FixtureSystem final : public privilege::detail::SeatRuntimeSystem {
  public:
    [[nodiscard]] auto monotonic_nanoseconds() const noexcept
        -> privilege::Result<std::chrono::nanoseconds> override {
        ++clock_calls;
        return clock_result;
    }

    [[nodiscard]] auto kernel_random(const std::span<std::byte> output) const noexcept
        -> privilege::Result<std::size_t> override {
        ++random_calls;
        const std::size_t copied = std::min(output.size(), random_bytes.size());
        std::ranges::copy(std::span{random_bytes}.first(copied), output.begin());
        return random_result.has_value()
                   ? privilege::Result<std::size_t>{*random_result}
                   : privilege::Result<std::size_t>{std::unexpected{random_result.error()}};
    }

    mutable unsigned int clock_calls{};
    mutable unsigned int random_calls{};
    privilege::Result<std::chrono::nanoseconds> clock_result{std::chrono::seconds{5}};
    privilege::Result<std::size_t> random_result{32U};
    std::array<std::byte, 32> random_bytes{
        [] {
            std::array<std::byte, 32> result{};
            result.front() = std::byte{1};
            return result;
        }(),
    };
};

[[nodiscard]] auto nonce_is_nonzero(const privilege::Nonce &value) noexcept -> bool {
    return std::ranges::any_of(value.value,
                               [](const std::byte byte) { return byte != std::byte{}; });
}

auto test_clocks_preserve_monotonic_values_and_fail_closed() -> bool {
    FixtureSystem system;
    const privilege::SystemSeatPopupClock popup{system};
    const privilege::SystemSeatObservationClock observation{system};
    const auto first_popup = popup.now();
    system.clock_result = std::chrono::seconds{6};
    const auto next_popup = popup.now();
    const auto observation_value = observation.now();
    system.clock_result = std::chrono::seconds{4};
    const auto regressed_popup = popup.now();
    system.clock_result = std::unexpected{privilege::Error::unavailable};
    const auto unavailable_observation = observation.now();
    system.clock_result = std::chrono::seconds{7};
    const auto popup_after_failure = popup.now();
    const auto observation_after_failure = observation.now();
    return check(first_popup == std::chrono::seconds{5}, "popup uses local monotonic clock") &&
           check(next_popup == std::chrono::seconds{6}, "popup clock advances") &&
           check(observation_value == std::chrono::seconds{6}, "observation uses local clock") &&
           check(regressed_popup == std::chrono::nanoseconds::max(),
                 "popup clock regression expires") &&
           check(unavailable_observation == std::chrono::nanoseconds::max(),
                 "observation clock failure expires") &&
           check(popup_after_failure == std::chrono::nanoseconds::max(),
                 "popup clock failure is absorbing") &&
           check(observation_after_failure == std::chrono::nanoseconds::max(),
                 "observation clock failure is absorbing") &&
           check(system.clock_calls == 5U, "clock reads are direct and bounded");
}

auto test_nonce_sources_require_one_exact_nonzero_kernel_read() -> bool {
    FixtureSystem system;
    privilege::SystemSeatPopupNonceSource popup{system};
    privilege::SystemSeatObservationNonceSource observation{system};
    const auto first = popup.next();
    const auto second = observation.next();
    system.random_result = 31U;
    const auto short_read = popup.next();
    system.random_result = std::unexpected{privilege::Error::unavailable};
    const auto failed_read = observation.next();
    system.random_result = 32U;
    system.random_bytes.fill(std::byte{});
    const auto zero_nonce = popup.next();
    return check(first.has_value() && nonce_is_nonzero(*first), "popup accepts exact entropy") &&
           check(second.has_value() && nonce_is_nonzero(*second),
                 "observation accepts exact entropy") &&
           check(!short_read.has_value() && short_read.error() == privilege::Error::unavailable,
                 "short entropy read is refused") &&
           check(!failed_read.has_value() && failed_read.error() == privilege::Error::unavailable,
                 "entropy failure is refused") &&
           check(!zero_nonce.has_value() && zero_nonce.error() == privilege::Error::unavailable,
                 "zero entropy nonce is refused") &&
           check(system.random_calls == 5U, "each nonce consumes one kernel read");
}

} // namespace

auto main() -> int {
    return test_clocks_preserve_monotonic_values_and_fail_closed() &&
                   test_nonce_sources_require_one_exact_nonzero_kernel_read()
               ? 0
               : 1;
}
