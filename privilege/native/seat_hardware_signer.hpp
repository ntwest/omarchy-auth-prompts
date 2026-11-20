#pragma once

#include "broker.hpp"
#include "root_seat_admission_controller.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>

namespace omarchy::privilege {

// The helper's PHD\x01 record: the stage it reached and the provider's error at that stage.
struct SeatHelperDiagnostic final {
    std::uint8_t stage{};
    std::int32_t error{};
};

// One helper run. A diagnostic exists only when the helper exited non-zero and wrote one.
struct SeatHelperOutcome final {
    Result<Bytes> signature;
    std::optional<SeatHelperDiagnostic> diagnostic;
};

// The selected handle is derived from root enrollment, never from a signing request. The
// fixed helper accepts only builtin hardware. PIN mode requests PIN verification and UP.
// Touch mode requests UP and sends no PIN.
class RootSeatHardwareSigner final : public SeatHardwareApprovalSigner {
  public:
    explicit RootSeatHardwareSigner(RootPolicy policy) : policy_{std::move(policy)} {}
    [[nodiscard]] auto sign(const ApprovalRecordV2 &record, ByteView pin,
                            const SeatHardwareApprovalGuard &guard) -> Result<Bytes> override;
    // Holds the hardware for the whole try loop. It pins the FIDO device census once and binds
    // the selected keys' root handles before the first helper run; any failure ends signing.
    // An empty only span selects every listed key.
    [[nodiscard]] auto
    sign_listed(const ChallengeV2 &challenge, ByteView pin, const SeatHardwareApprovalGuard &guard,
                std::chrono::nanoseconds time_left, ApprovalVerification verification,
                bool *touch_missed, std::span<const HardwareKeyFingerprint> only)
        -> Result<SignedSeatKeyApproval> override;

  private:
    RootPolicy policy_;
    std::mutex hardware_mutex_;
};

namespace detail {

// Exercises only process/descriptor handling with an inert helper executable. Production uses
// fixed root-owned paths and checked enrollment through RootSeatHardwareSigner above.
[[nodiscard]] auto run_seat_hardware_helper_for_testing(
    const std::filesystem::path &helper, const std::filesystem::path &handle, ByteView record,
    ByteView pin, const SeatHardwareApprovalGuard &guard, std::chrono::milliseconds timeout,
    ApprovalVerification verification = ApprovalVerification::pin) -> Result<Bytes>;

// The v4 try loop. With exactly one FIDO device and no key filter it tries the hint key, then
// every other listed key in list order; with none or several devices it tries only the hint.
// A non-empty filter tries those keys even when several devices are present, hint first when the
// hint is one of them. Before each try it needs at least 10 s left, an unchanged device census
// and a live guard. Only a helper refusal at stage 7 with error -4, the provider's answer for a
// credential the key does not hold, moves on to the next key. Every other outcome ends the loop,
// and the first signature is returned. touch_missed is set when the loop ends only because of
// that refusal.
[[nodiscard]] auto sign_trying_keys(
    const ChallengeV2 &challenge, std::size_t device_count,
    const std::function<SeatHelperOutcome(const ApprovalRecordV2 &, std::chrono::milliseconds)>
        &run_one,
    const std::function<Result<void>()> &device_unchanged, const SeatHardwareApprovalGuard &guard,
    const std::function<std::chrono::nanoseconds()> &time_left,
    std::span<const HardwareKeyFingerprint> only = {}, bool *touch_missed = nullptr)
    -> Result<SignedSeatKeyApproval>;

} // namespace detail
} // namespace omarchy::privilege
