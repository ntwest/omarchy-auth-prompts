#pragma once

#include "scope.hpp"
#include "types.hpp"

#include <cstdint>
#include <filesystem>

namespace omarchy::privilege {

enum class RecoveryAdmission : std::uint8_t {
    admit,
    refuse,
};

// The request and success reply contain exactly five bytes.  A refusal is PRCR plus its fixed
// protocol version and one fixed typed denial byte, so neither side accepts caller-selected data.
[[nodiscard]] auto recovery_request_frame() -> ByteView;
[[nodiscard]] auto recovery_success_frame() -> ByteView;
[[nodiscard]] auto recovery_refusal_frame() -> ByteView;
[[nodiscard]] auto is_recovery_request(ByteView frame) -> bool;

// The systemd-activated service calls this before capturing the fixed request.  Its production
// deadline is fixed so an idle peer cannot occupy the single-threaded service indefinitely.
[[nodiscard]] auto wait_for_recovery_request(int socket) -> bool;
auto reject_timed_out_recovery_connection(int socket) noexcept -> void;

// This function reads only the fixed administrator enrollment, root NSS, procfs, and persisted
// scope state.  It never falls back to the live broker or active caller classification.
[[nodiscard]] auto classify_recovery_peer(const KernelPeer &peer) -> Result<RecoveryAdmission>;

class RecoveryAuthorization {
  public:
    virtual ~RecoveryAuthorization() = default;
    [[nodiscard]] virtual auto authorize() -> Result<void> = 0;
};

class RecoverySettler {
  public:
    virtual ~RecoverySettler() = default;
    [[nodiscard]] virtual auto recover_to_disabled() -> Result<void> = 0;
};

// Kept separately from direct-peer capture to give tests a narrow ordering seam.  Production
// always derives admission from classify_recovery_peer before it reaches this operation.
[[nodiscard]] auto complete_recovery(RecoveryAdmission admission, RecoveryAuthorization &polkit,
                                     RecoverySettler &settler) -> Result<Bytes>;

// This is the production composition point.  It invokes stock polkit only after a positive
// direct-peer admission and then runs the one fixed lifecycle operation.
[[nodiscard]] auto serve_recovery_connection(KernelPeer &peer) -> Result<Bytes>;

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
struct RecoveryAdmissionTestEnvironment final {
    std::filesystem::path enrollment_path;
    UserId secure_owner{};
    UserId ntw_uid{};
};

struct RecoveryHelperWaitTestResult final {
    bool settled{};
    bool unknown{};
    unsigned int wait_calls{};
    unsigned int cleanup_calls{};
};

class RecoveryAdmissionTestAccess final {
  public:
    static auto install(RecoveryAdmissionTestEnvironment environment) -> void;
    static auto clear() -> void;
    [[nodiscard]] static auto interrupted_helper_wait() -> RecoveryHelperWaitTestResult;
    [[nodiscard]] static auto pending_helper_wait() -> RecoveryHelperWaitTestResult;
    [[nodiscard]] static auto failed_helper_wait() -> RecoveryHelperWaitTestResult;
    [[nodiscard]] static auto failed_pidfd_cancels_unreleased_helper() -> bool;
    // Privileged cgroup creation and cgroup.kill behavior is proved later in an isolated VM.
    // These fixture-only calls exercise the production release ordering through its containment
    // operations seam without touching the host cgroup hierarchy.
    [[nodiscard]] static auto containment_orders_gate_and_cleanup() -> bool;
    [[nodiscard]] static auto failed_containment_never_releases_or_targets_jobs() -> bool;
    [[nodiscard]] static auto cleanup_failures_retry_before_the_channel_can_reply() -> bool;
    [[nodiscard]] static auto unresolved_cleanup_blocks_the_channel_reply() -> bool;
    [[nodiscard]] static auto populated_owned_cgroup_blocks_restart_release() -> bool;
    [[nodiscard]] static auto idle_receive_is_rejected() -> bool;
    // The disposable VM uses this macro-only entry to exercise the fixed helper's real Linux
    // cgroup containment. Production service and client targets never define this macro.
    [[nodiscard]] static auto fixed_helper_containment() -> Result<void>;
};
#endif

} // namespace omarchy::privilege
