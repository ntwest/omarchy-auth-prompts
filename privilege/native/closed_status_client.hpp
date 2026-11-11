#pragma once

#include "types.hpp"

#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
#include <filesystem>
#endif

namespace omarchy::privilege {

// Proves the fixed root endpoint is a live prepared closed broker. It never changes broker state.
[[nodiscard]] auto prove_fixed_closed_broker_for_activation() -> Result<void>;

#ifdef OMARCHY_PRIVILEGE_CLOSED_STATUS_CLIENT_TEST_HARNESS
class ClosedStatusClientTestAccess final {
  public:
    // This uninstalled seam selects a fixture endpoint and executable while retaining the exact
    // production peer capture, pidfd, frame, timeout, and descriptor checks.
    [[nodiscard]] static auto prove_closed_broker(const std::filesystem::path &endpoint,
                                                  const std::filesystem::path &executable)
        -> Result<void>;
    // The fixture-only handshake proves its accepted connection is closed before the client
    // starts its readable-event poll. Neither descriptor is available in production builds.
    [[nodiscard]] static auto prove_closed_broker_after_peer_closes(
        const std::filesystem::path &endpoint, const std::filesystem::path &executable,
        int ready_to_poll_descriptor, int peer_closed_descriptor) -> Result<void>;
};
#endif

} // namespace omarchy::privilege
