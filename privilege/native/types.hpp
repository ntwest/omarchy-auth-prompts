#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <expected>
#include <span>
#include <vector>

namespace omarchy::privilege {

using Bytes = std::vector<std::byte>;
using ByteView = std::span<const std::byte>;
using Argv = std::vector<Bytes>;

struct RequestId final {
    std::array<std::byte, 16> value{};
};

struct RouteId final {
    std::array<std::byte, 16> value{};
};

enum class Error {
    invalid_input,
    unsupported_operation,
    denied,
    expired,
    cancelled,
    unavailable,
    unknown_execution_outcome,
};

template <typename Value> using Result = std::expected<Value, Error>;

struct Limits final {
    static constexpr std::size_t maximum_frame_bytes{65'536U};
    static constexpr std::size_t maximum_arguments{64U};
    static constexpr std::size_t maximum_argument_bytes{4'096U};
    static constexpr std::size_t maximum_aggregate_argument_bytes{16'384U};
    static constexpr std::size_t maximum_rendered_command_bytes{16'384U};
    static constexpr auto maximum_route_duration = std::chrono::seconds{86'400};
    static constexpr auto default_route_duration = std::chrono::seconds{600};
    static constexpr auto default_approval_deadline = std::chrono::seconds{120};
    static constexpr std::size_t maximum_pending_jobs_per_uid{16U};
    static constexpr std::size_t maximum_active_routes_per_uid{8U};
};

struct Invocation;
struct Challenge;
struct Approval;
struct Route;
struct ProfileId;
struct AuthorityInstance;
struct Scope;
struct OwnedJob;
struct ExecutionResult;

} // namespace omarchy::privilege
