#pragma once

#include "seat_inbox_master_verifier.hpp"

#include <memory>
#include <string_view>
#include <vector>

namespace omarchy::privilege {

namespace detail {
[[nodiscard]] auto seat_inbox_private_handle_matches_for_testing(std::string_view raw,
                                                                 std::string_view public_key)
    -> bool;
[[nodiscard]] auto seat_inbox_record_control_for_testing(std::string_view record,
                                                         const std::filesystem::path &root)
    -> Result<std::filesystem::path>;
[[nodiscard]] auto
seat_inbox_borrowed_peer_matches_for_testing(const SeatInboxRuntimeRecord &record) -> bool;
[[nodiscard]] auto seat_inbox_borrowed_directory_mode_for_testing(std::uint32_t mode, UserId owner,
                                                                  UserId expected) -> bool;
} // namespace detail

class SeatInboxControlCommandRunner {
  public:
    virtual ~SeatInboxControlCommandRunner() = default;
    // Returns only the PID reported by the fixed no-auth `ssh -O check` operation.
    [[nodiscard]] virtual auto check(const SeatInboxMappedRoute &mapping,
                                     const SeatInboxRuntimeRecord &record) -> Result<ProcessId> = 0;
};

struct SeatInboxMasterBackendConfiguration final {
    std::filesystem::path runtime_base;
    std::vector<SeatInboxMappedRoute> mappings;
};

// Constructs the real root-owned record, process, and control-check dependencies. Test creation
// permits a sealed temporary runtime root and an injected control command only; it never accepts
// caller-selected mapping data through the lifecycle socket.
[[nodiscard]] auto
create_root_owned_seat_inbox_master_backend(SeatInboxMasterBackendConfiguration configuration)
    -> Result<SeatInboxMasterVerifierDependencies>;
[[nodiscard]] auto
create_seat_inbox_master_backend_for_testing(SeatInboxMasterBackendConfiguration configuration,
                                             std::unique_ptr<SeatInboxControlCommandRunner> runner)
    -> Result<SeatInboxMasterVerifierDependencies>;

} // namespace omarchy::privilege
