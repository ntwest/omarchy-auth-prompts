#pragma once

#include "seat_inbox_master_verifier.hpp"
#include "seat_inbox_runtime.hpp"

#include <filesystem>
#include <memory>
#include <vector>

namespace omarchy::privilege {

struct SeatInboxProcessConfiguration final {
    std::filesystem::path runtime_base;
    std::vector<SeatInboxMappedRoute> mappings;
};

[[nodiscard]] auto
create_root_owned_seat_inbox_process_supervisor(SeatInboxProcessConfiguration configuration)
    -> Result<std::unique_ptr<SeatInboxProcessSupervisor>>;

namespace detail {
struct SeatInboxChildFixture final {
    std::filesystem::path executable;
    std::vector<std::string> arguments;
    UserId uid{};
    RouteId route_id;
    Bytes readiness;
};
[[nodiscard]] auto create_seat_inbox_process_supervisor_for_testing(SeatInboxChildFixture fixture)
    -> Result<std::unique_ptr<SeatInboxProcessSupervisor>>;
} // namespace detail

[[nodiscard]] auto create_root_owned_seat_inbox_supervisor(std::vector<RouteEnrollment> routes,
                                                           SeatInboxConfiguration configuration)
    -> Result<std::unique_ptr<SeatInboxSupervisor>>;
[[nodiscard]] auto seat_inbox_child_readiness(const SeatInboxMasterLease &master) -> Result<Bytes>;

} // namespace omarchy::privilege
