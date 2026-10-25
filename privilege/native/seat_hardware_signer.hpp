#pragma once

#include "broker.hpp"
#include "root_seat_admission_controller.hpp"

#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>

namespace omarchy::privilege {

// The selected handle is derived from root enrollment, never from a signing request. The
// fixed helper accepts only builtin hardware and always requests both PIN verification and UP.
class RootSeatHardwareSigner final : public SeatHardwareApprovalSigner {
  public:
    explicit RootSeatHardwareSigner(RootPolicy policy) : policy_{std::move(policy)} {}
    [[nodiscard]] auto sign(const ApprovalRecordV2 &record, ByteView pin,
                            const SeatHardwareApprovalGuard &guard) -> Result<Bytes> override;

  private:
    RootPolicy policy_;
    std::mutex hardware_mutex_;
};

namespace detail {

// Exercises only process/descriptor handling with an inert helper executable. Production uses
// fixed root-owned paths and checked enrollment through RootSeatHardwareSigner above.
[[nodiscard]] auto run_seat_hardware_helper_for_testing(const std::filesystem::path &helper,
                                                        const std::filesystem::path &handle,
                                                        ByteView record, ByteView pin,
                                                        const SeatHardwareApprovalGuard &guard,
                                                        std::chrono::milliseconds timeout)
    -> Result<Bytes>;

} // namespace detail
} // namespace omarchy::privilege
