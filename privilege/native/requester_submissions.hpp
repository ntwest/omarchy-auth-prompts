#pragma once

#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sys/types.h>

namespace omarchy::privilege {

// This is the immutable requester-side admission record. It precedes status-proof signing and
// supplies the durable data a later root service must compare with its live local peer.
struct RequesterSubmission final {
    RequestId request_id;
    RouteId route_id;
    UserId requester_uid{};
    MachineIdentity target_broker;
    ProcessIdentity original_caller;
    CgroupIdentity requester_cgroup_identity{};
    ChallengeDigest invocation_digest;
    BootIdentity target_boot_identity;
    PolicyGeneration policy_generation{};
};

class RequesterSubmissionStore final {
  private:
    struct VerifiedDirectory final {
        int descriptor;
    };

  public:
    // Every entry, including a POR marker or interrupted publication temporary, consumes this
    // root-owned durable budget. Records are not removed until a separate retention policy exists.
    static constexpr std::size_t maximum_entries{4'096U};

    [[nodiscard]] static auto open(const std::filesystem::path &root)
        -> Result<std::unique_ptr<RequesterSubmissionStore>>;

    // Only open() can make the private directory token after checking every component.
    explicit RequesterSubmissionStore(VerifiedDirectory directory) noexcept;

    RequesterSubmissionStore(const RequesterSubmissionStore &) = delete;
    auto operator=(const RequesterSubmissionStore &) -> RequesterSubmissionStore & = delete;
    RequesterSubmissionStore(RequesterSubmissionStore &&) = delete;
    auto operator=(RequesterSubmissionStore &&) -> RequesterSubmissionStore & = delete;
    ~RequesterSubmissionStore();

    // A service process may record each admitted request once. Duplicate IDs, including an
    // identical duplicate, refuse so a future signer cannot be induced to change an admission.
    [[nodiscard]] auto record(const RequesterSubmission &submission) -> Result<void>;

    // The returned value was decoded while mutex_ was held from one immutable, atomically
    // published record. A later proof signer must compare requester_uid and original_caller with
    // a fresh KernelPeer before it signs; this store intentionally does not accept RPC input.
    [[nodiscard]] auto lookup(const RequestId &request_id)
        -> Result<std::optional<RequesterSubmission>>;

    // Reserves the one permitted POR issuance before the signer receives the canonical bytes.
    // A failed reservation or a crash after reservation fails closed: the request cannot obtain
    // another POR. Status recovery does not consult these reservations.
    [[nodiscard]] auto reserve_origin_proof(const RequestId &request_id) -> Result<void>;

  private:
    [[nodiscard]] auto owned_by_current_process() const noexcept -> bool;
    [[nodiscard]] auto has_capacity_for_new_entry() const -> Result<void>;

    int directory_descriptor_;
    pid_t owner_pid_;
    std::mutex mutex_;
    std::set<std::array<std::byte, 16>> recorded_ids_;
};

} // namespace omarchy::privilege
