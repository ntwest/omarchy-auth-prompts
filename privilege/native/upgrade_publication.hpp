#pragma once

#include "upgrade_records.hpp"

#include <string>
#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
#include <filesystem>
#include <sys/types.h>
#endif

namespace omarchy::privilege {

[[nodiscard]] auto publish_upgrade_receipt(const std::string &plan_sha256, GuardOperation operation,
                                           std::uint64_t after_epoch, std::string_view evidence,
                                           std::string_view receipt) -> Result<std::string>;

#ifdef OMARCHY_PRIVILEGE_UPGRADE_PUBLICATION_TEST_HARNESS
struct UpgradePublicationTestBackend final {
    bool parents_safe{true};
    bool evidence_reused_exact{true};
    bool receipt_reused_exact{true};
    unsigned int evidence_before_receipt{};
    unsigned int receipt_before_current{};
    unsigned int parent_fsyncs{};
    bool parent_fsync_succeeds{true};
    unsigned int current_fsyncs{};
    bool fail_current{};
};
struct UpgradePublicationTestFaults final {
    unsigned int fail_fsync_call{};
    unsigned int fsync_calls{};
    bool fail_target_fsync{};
    dev_t target_device{};
    ino_t target_inode{};
};
class UpgradePublicationTestAccess final {
  public:
    struct Paths final {
        std::filesystem::path state_root;
        uid_t expected_uid{};
        UpgradePublicationTestFaults *faults{};
    };
    [[nodiscard]] static auto publish(UpgradePublicationTestBackend &backend,
                                      const std::string &plan_sha256, GuardOperation operation,
                                      std::uint64_t after_epoch, std::string_view evidence,
                                      std::string_view receipt) -> Result<std::string>;
    [[nodiscard]] static auto publish_at(const Paths &paths, const std::string &plan_sha256,
                                         GuardOperation operation, std::uint64_t after_epoch,
                                         std::string_view evidence, std::string_view receipt)
        -> Result<std::string>;
};
#endif
} // namespace omarchy::privilege
