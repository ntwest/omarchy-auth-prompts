#pragma once

#include "upgrade_records.hpp"

#include <memory>
#include <string>
#include <string_view>

namespace omarchy::privilege {

enum class LegacyRuntimeDocumentSource {
    original,
    verified_target,
};

// The guard fills target digests only after it has verified the immutable target manifest and
// complete advance chain. Each live document must match its selected digest exactly.
struct LegacyRuntimePublicationBindings final {
    LegacyRuntimeDocumentSource root_policy{LegacyRuntimeDocumentSource::original};
    LegacyRuntimeDocumentSource public_enrollment{LegacyRuntimeDocumentSource::original};
    LegacyRuntimeDocumentSource profile_image{LegacyRuntimeDocumentSource::original};
    bool completed_advance_chain_verified{};
    std::string target_root_policy_sha256;
    std::string target_public_enrollment_sha256;
    std::string target_profile_image_sha256;
};

class LegacyClosureEvidence;

// `plan_sha256` resolves the sole root-owned staged inventory. The closure must bind the pinned
// Broker and seat executables to that inventory before it asks the legacy Broker to close. The
// returned proof owns the exact pidfds and non-pruning outcome lock until it is encoded and
// published by the guard.
[[nodiscard]] auto close_legacy_runtime(const UpgradePlan &plan, std::string_view plan_sha256)
    -> Result<LegacyClosureEvidence>;
// Rechecks a close-evidence file already selected through a verified immutable native receipt.
// The returned RAII proof retains the reacquired non-pruning outcome lock through the caller's
// next native transition or receipt publication.
[[nodiscard]] auto revalidate_legacy_closure(std::string_view encoded_evidence,
                                             const UpgradePlan &plan, std::string_view plan_sha256,
                                             const LegacyRuntimePublicationBindings &publication,
                                             PolicyGeneration current_epoch,
                                             bool require_authority_retired)
    -> Result<LegacyClosureEvidence>;

class LegacyClosureEvidence final {
  public:
    LegacyClosureEvidence(const LegacyClosureEvidence &) = delete;
    auto operator=(const LegacyClosureEvidence &) -> LegacyClosureEvidence & = delete;
    LegacyClosureEvidence(LegacyClosureEvidence &&) noexcept;
    auto operator=(LegacyClosureEvidence &&) noexcept -> LegacyClosureEvidence &;
    ~LegacyClosureEvidence();

    // Produces the exact native closure evidence while the retained pidfds and outcome lock are
    // still held. The guard publishes these bytes before the proof is destroyed.
    [[nodiscard]] auto encode(const UpgradePlan &plan, std::string_view plan_sha256) const
        -> Result<std::string>;
    // Validates an evidence file selected through a content-addressed guard receipt.
    [[nodiscard]] static auto validate_encoded(std::string_view contents, const UpgradePlan &plan,
                                               std::string_view plan_sha256) -> Result<void>;

  private:
    struct Impl;

    explicit LegacyClosureEvidence(std::unique_ptr<Impl> implementation) noexcept;

    std::unique_ptr<Impl> implementation_;

    friend auto close_legacy_runtime(const UpgradePlan &plan, std::string_view plan_sha256)
        -> Result<LegacyClosureEvidence>;
    friend auto revalidate_legacy_closure(std::string_view encoded_evidence,
                                          const UpgradePlan &plan, std::string_view plan_sha256,
                                          const LegacyRuntimePublicationBindings &publication,
                                          PolicyGeneration current_epoch,
                                          bool require_authority_retired)
        -> Result<LegacyClosureEvidence>;
};

#ifdef OMARCHY_PRIVILEGE_UPGRADE_LEGACY_RUNTIME_TEST_HARNESS
// This uninstalled fixture seam models raw legacy packets and kernel/systemd observations only.
// Production always derives them from fixed paths, SO_PEERCRED, pidfds, and systemd.
struct LegacyRuntimeTestBackend final {
    Bytes maintenance_reply;
    bool root_peer{true};
    bool boot_matches_plan{true};
    bool epoch_matches_plan{true};
    bool policy_digest_matches_plan{true};
    bool public_digest_matches_plan{true};
    bool profile_digest_matches_plan{true};
    // The uninstalled backend reports whether root-owned immutable aliases passed the
    // stable-inode, bounded-link-count, raw-digest, and fs-verity measurement.
    bool profile_image_aliases_measured{true};
    bool broker_matches_plan{true};
    bool broker_executable_matches_inventory{true};
    bool broker_pidfd_alive{true};
    bool seat_matches_plan{true};
    bool seat_executable_matches_inventory{true};
    bool seat_pidfd_alive{true};
    bool broker_mask_absent{true};
    bool seat_mask_absent{true};
    bool broker_mask_succeeds{true};
    bool seat_mask_succeeds{true};
    bool broker_mask_metadata_matches{true};
    bool seat_mask_metadata_matches{true};
    bool broker_descendants_pinned{true};
    bool seat_descendants_pinned{true};
    bool managed_scopes_pinned{true};
    bool broker_stop_succeeds{true};
    bool seat_stop_succeeds{true};
    bool broker_pidfd_dead{true};
    bool seat_pidfd_dead{true};
    bool broker_descendants_dead{true};
    bool seat_descendants_dead{true};
    bool managed_scopes_dead{true};
    bool cgroups_empty{true};
    bool listener_absent{true};
    bool outcome_lock_matches{true};
    bool outcomes_terminal{true};
    unsigned int maintenance_requests{};
    unsigned int broker_mask_calls{};
    unsigned int seat_mask_calls{};
    unsigned int descendant_pin_checks{};
    unsigned int broker_stop_calls{};
    unsigned int seat_stop_calls{};
    unsigned int pidfd_dead_checks{};
    unsigned int cgroup_checks{};
    unsigned int listener_checks{};
    unsigned int outcome_lock_checks{};
    unsigned int outcome_checks{};
    unsigned int epoch_advances{};
};
class LegacyRuntimeTestAccess final {
  public:
    [[nodiscard]] static auto close(LegacyRuntimeTestBackend &backend) -> Result<void>;
    [[nodiscard]] static auto
    publication_matches(const UpgradePlan &plan,
                        const LegacyRuntimePublicationBindings &publication,
                        std::string_view policy_digest, std::string_view public_digest,
                        std::string_view profile_digest) -> bool;
};
#endif
} // namespace omarchy::privilege
