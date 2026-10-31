#pragma once

#ifdef OMARCHY_PRIVILEGE_ADMISSION_HANDOFF_TEST_HARNESS
#include <chrono>

namespace omarchy::privilege {

class AdmissionHandoffClientTestAccess final {
  public:
    // This uninstalled seam exercises only the existing reply receiver on an owned test socket.
    [[nodiscard]] static auto receives_handoff_success(int descriptor,
                                                       std::chrono::milliseconds timeout) -> bool;
};

} // namespace omarchy::privilege
#endif
