#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <expected>
#include <span>
#include <type_traits>
#include <vector>

namespace privilege = omarchy::privilege;

auto main() -> int {
    static_assert(std::is_same_v<privilege::Bytes, std::vector<std::byte>>);
    static_assert(std::is_same_v<privilege::ByteView, std::span<const std::byte>>);
    static_assert(std::is_same_v<privilege::Argv, std::vector<privilege::Bytes>>);
    static_assert(sizeof(privilege::RequestId) == 16U);
    static_assert(sizeof(privilege::RouteId) == 16U);

    const privilege::Result<int> accepted{42};
    const bool accepted_value = accepted.has_value() && *accepted == 42;

    const privilege::Result<int> denied{
        std::unexpected{privilege::Error::denied},
    };
    const bool denied_value = !denied.has_value() && denied.error() == privilege::Error::denied;

    const bool limits_match =
        privilege::Limits::maximum_frame_bytes == 65'536U &&
        privilege::Limits::maximum_arguments == 64U &&
        privilege::Limits::maximum_argument_bytes == 4'096U &&
        privilege::Limits::maximum_aggregate_argument_bytes == 16'384U &&
        privilege::Limits::maximum_rendered_command_bytes == 16'384U &&
        privilege::Limits::maximum_route_duration == std::chrono::hours{24} &&
        privilege::Limits::default_route_duration == std::chrono::minutes{10} &&
        privilege::Limits::default_approval_deadline == std::chrono::minutes{2} &&
        privilege::Limits::maximum_pending_jobs_per_uid == 16U &&
        privilege::Limits::maximum_active_routes_per_uid == 8U;

    return accepted_value && denied_value && limits_match ? 0 : 1;
}
