#include "activation_transaction.hpp"
#include "current_policy_witness.hpp"
#include "types.hpp"

#include <chrono>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <sys/stat.h>
#include <system_error>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto bytes(const std::byte value, const std::size_t size) -> privilege::Bytes {
    return {size, value};
}

[[nodiscard]] auto witness() -> privilege::CurrentPolicyWitness {
    return {
        .profile = {.value = bytes(std::byte{0x11}, 64U)},
        .profile_epoch = 7U,
        .authority_instance_generation = 7U,
        .root_policy_generation = 7U,
        .boot = {.value = bytes(std::byte{0x22}, 32U)},
        .root_policy_digest = bytes(std::byte{0x33}, 32U),
        .public_enrollment_digest = bytes(std::byte{0x44}, 32U),
        .authority_record_digest = bytes(std::byte{0x55}, 32U),
    };
}

class TemporaryDirectory final {
  public:
    TemporaryDirectory() {
        std::random_device random;
        path_ = std::filesystem::temp_directory_path() /
                ("omarchy-activation-begin-" + std::to_string(random()) + "-" +
                 std::to_string(random()));
        std::error_code error;
        if (!std::filesystem::create_directory(path_, error) ||
            ::chmod(path_.c_str(), 0755U) != 0) {
            path_.clear();
            return;
        }
        const std::ofstream nobackup{path_ / ".nobackup"};
    }
    TemporaryDirectory(const TemporaryDirectory &) = delete;
    auto operator=(const TemporaryDirectory &) -> TemporaryDirectory & = delete;
    ~TemporaryDirectory() {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    [[nodiscard]] auto valid() const -> bool { return !path_.empty(); }
    [[nodiscard]] auto path() const -> const std::filesystem::path & { return path_; }

  private:
    std::filesystem::path path_;
};

[[nodiscard]] auto matching_evidence_writes_and_rereads_pending() -> bool {
    const TemporaryDirectory directory;
    const privilege::LifecycleRecordTestPaths paths{
        .witness = directory.path() / "current-policy-witness-v1",
        .transaction = directory.path() / "activation-transaction-v1",
    };
    const auto published = privilege::LifecycleRecordTestAccess::write_witness(paths, witness());
    const auto begun = published.has_value()
                           ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                 paths, witness(), witness(), privilege::Result<void>{})
                           : privilege::Result<privilege::ActivationTransaction>{
                                 std::unexpected{published.error()}};
    const auto reread = privilege::LifecycleRecordTestAccess::read_transaction(paths);
    struct stat metadata{};
    const bool private_regular = ::lstat(paths.transaction.c_str(), &metadata) == 0 &&
                                 S_ISREG(metadata.st_mode) && (metadata.st_mode & 0777U) == 0600U;
    return directory.valid() && begun.has_value() &&
           begun->state == privilege::ActivationTransactionState::pending && reread.has_value() &&
           reread->state == privilege::ActivationTransactionState::pending &&
           reread->witness.authority_record_digest == witness().authority_record_digest &&
           private_regular;
}

[[nodiscard]] auto mismatched_evidence_preserves_the_prior_transaction() -> bool {
    const TemporaryDirectory directory;
    const privilege::LifecycleRecordTestPaths paths{
        .witness = directory.path() / "current-policy-witness-v1",
        .transaction = directory.path() / "activation-transaction-v1",
    };
    const privilege::ActivationTransaction prior{
        .state = privilege::ActivationTransactionState::acknowledged,
        .witness = witness(),
    };
    const auto published = privilege::LifecycleRecordTestAccess::write_witness(paths, witness());
    const auto written = privilege::LifecycleRecordTestAccess::write_transaction(paths, prior);
    auto changed_boot = witness();
    changed_boot.boot.value.front() ^= std::byte{0x01};
    auto changed_enrollment = witness();
    changed_enrollment.public_enrollment_digest.front() ^= std::byte{0x01};
    const auto stale_boot = published.has_value() && written.has_value()
                                ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                      paths, changed_boot, witness(), privilege::Result<void>{})
                                : privilege::Result<privilege::ActivationTransaction>{
                                      std::unexpected{privilege::Error::unavailable}};
    const auto mismatch = published.has_value() && written.has_value()
                              ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                    paths, changed_enrollment, witness(), privilege::Result<void>{})
                              : privilege::Result<privilege::ActivationTransaction>{
                                    std::unexpected{privilege::Error::unavailable}};
    const bool removed_witness = std::filesystem::remove(paths.witness);
    const auto missing = removed_witness
                             ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                   paths, witness(), witness(), privilege::Result<void>{})
                             : privilege::Result<privilege::ActivationTransaction>{
                                   std::unexpected{privilege::Error::unavailable}};
    std::ofstream malformed_file{paths.witness};
    malformed_file << "not-a-witness\n";
    malformed_file.close();
    const bool malformed_private = ::chmod(paths.witness.c_str(), 0600U) == 0;
    const auto malformed = malformed_private
                               ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                     paths, witness(), witness(), privilege::Result<void>{})
                               : privilege::Result<privilege::ActivationTransaction>{
                                     std::unexpected{privilege::Error::unavailable}};
    const auto restored = privilege::LifecycleRecordTestAccess::write_witness(paths, witness());
    const bool made_unsafe = restored.has_value() && ::chmod(paths.witness.c_str(), 0644U) == 0;
    const auto unsafe = made_unsafe
                            ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                  paths, witness(), witness(), privilege::Result<void>{})
                            : privilege::Result<privilege::ActivationTransaction>{
                                  std::unexpected{privilege::Error::unavailable}};
    const bool repaired = ::chmod(paths.witness.c_str(), 0600U) == 0;
    const bool removed_for_fifo = repaired && std::filesystem::remove(paths.witness);
    const bool fifo_created = removed_for_fifo && ::mkfifo(paths.witness.c_str(), 0600U) == 0;
    const auto fifo_started = std::chrono::steady_clock::now();
    const auto fifo = fifo_created
                          ? privilege::LifecycleRecordTestAccess::begin_pending_transaction(
                                paths, witness(), witness(), privilege::Result<void>{})
                          : privilege::Result<privilege::ActivationTransaction>{
                                std::unexpected{privilege::Error::unavailable}};
    const auto fifo_elapsed = std::chrono::steady_clock::now() - fifo_started;
    const auto reread = privilege::LifecycleRecordTestAccess::read_transaction(paths);
    return directory.valid() && !stale_boot.has_value() && !mismatch.has_value() &&
           !missing.has_value() && !malformed.has_value() && !unsafe.has_value() && repaired &&
           fifo_created && !fifo.has_value() && fifo_elapsed < std::chrono::seconds{1} &&
           reread.has_value() &&
           reread->state == privilege::ActivationTransactionState::acknowledged &&
           reread->witness.authority_record_digest == prior.witness.authority_record_digest;
}

} // namespace

auto main() -> int {
    return matching_evidence_writes_and_rereads_pending() &&
                   mismatched_evidence_preserves_the_prior_transaction()
               ? 0
               : 1;
}
