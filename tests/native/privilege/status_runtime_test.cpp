#include "status_runtime.hpp"

#include <chrono>
#include <cstddef>
#include <iostream>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool value, const std::string_view label) -> bool {
    if (!value) {
        std::cerr << "failed: " << label << '\n';
    }
    return value;
}

[[nodiscard]] auto nonzero(const privilege::Nonce &nonce) -> bool {
    for (const std::byte value : nonce.value) {
        if (value != std::byte{}) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] auto system_nonce_is_full_length_and_nonzero() -> bool {
    privilege::SystemStatusNonceSource source;
    const auto first = source.next();
    const auto second = source.next();
    return check(first.has_value() && second.has_value(), "getrandom supplies two nonces") &&
           check(first->value.size() == 32U && second->value.size() == 32U,
                 "status nonces are 256-bit") &&
           check(nonzero(*first) && nonzero(*second), "status nonces reject the all-zero value") &&
           check(first->value != second->value, "status nonce samples are distinct");
}

[[nodiscard]] auto steady_clock_is_monotonic_and_nonnegative() -> bool {
    privilege::SteadyStatusClock clock;
    const auto before = clock.now();
    const auto after = clock.now();
    return check(before >= std::chrono::nanoseconds{0}, "status clock is nonnegative") &&
           check(after >= before, "status clock does not move backward");
}

} // namespace

auto main() -> int {
    return system_nonce_is_full_length_and_nonzero() && steady_clock_is_monotonic_and_nonnegative()
               ? 0
               : 1;
}
