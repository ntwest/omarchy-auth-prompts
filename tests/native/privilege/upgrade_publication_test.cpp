#include "upgrade_publication.hpp"

#include "types.hpp"
#include "upgrade_records.hpp"

#include <array>
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto plan_sha256() -> std::string {
    std::string result;
    result.assign(64U, 'a');
    return result;
}

[[nodiscard]] auto receipt(const std::string_view evidence,
                           const privilege::GuardReconciliation reconciliation)
    -> privilege::Result<std::string> {
    return privilege::encode_guard_receipt({
        .operation = privilege::GuardOperation::reconcile,
        .machine = privilege::UpgradeMachine::main,
        .plan_sha256 = plan_sha256(),
        .candidate_sha256 = std::string(64U, 'b'),
        .nonce = std::string(64U, 'c'),
        .boot_sha256 = std::string(64U, 'd'),
        .before_epoch = 1U,
        .after_epoch = 1U,
        .policy_generation = 1U,
        .proof_kind = privilege::GuardProofKind::reconciliation,
        .reconciliation = reconciliation,
        .active_committed_jobs = 0U,
        .evidence_sha256 = privilege::sha256_hex(evidence),
    });
}

[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto create_directory(const std::filesystem::path &path, const mode_t mode) -> bool {
    return ::mkdir(path.c_str(), mode) == 0 && ::chmod(path.c_str(), mode) == 0;
}

[[nodiscard]] auto native_path(const std::filesystem::path &state_root) -> std::filesystem::path {
    return state_root / "var" / "lib" / "omarchy-privilege" / "upgrades" / plan_sha256() / "native";
}

[[nodiscard]] auto create_test_tree() -> std::optional<std::filesystem::path> {
    const std::filesystem::path temporary_directory = std::filesystem::temp_directory_path();
    std::optional<std::filesystem::path> root;
    for (std::size_t attempt{}; attempt < 100U; ++attempt) {
        const std::filesystem::path candidate =
            temporary_directory /
            ("omarchy-publication-" + std::to_string(::getpid()) + "-" + std::to_string(attempt));
        if (::mkdir(candidate.c_str(), 0700U) == 0) {
            root = candidate;
            break;
        }
        if (errno != EEXIST) {
            return std::nullopt;
        }
    }
    if (!root.has_value()) {
        return std::nullopt;
    }
    const int marker =
        ::open((*root / ".nobackup").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U);
    const std::filesystem::path var = *root / "var";
    const std::filesystem::path lib = var / "lib";
    const std::filesystem::path service = lib / "omarchy-privilege";
    if (marker < 0 || ::close(marker) != 0 || ::chmod(root->c_str(), 0700U) != 0 ||
        !create_directory(var, 0755U) || !create_directory(lib, 0755U) ||
        !create_directory(service, 0755U)) {
        std::error_code cleanup_error;
        std::filesystem::remove_all(*root, cleanup_error);
        return std::nullopt;
    }
    return root;
}

auto remove_test_tree(const std::filesystem::path &root) -> void {
    std::error_code cleanup_error;
    std::filesystem::remove_all(root, cleanup_error);
}

[[nodiscard]] auto file_contents(const std::filesystem::path &path) -> std::optional<std::string> {
    std::ifstream input(path, std::ios::binary);
    if (!input.is_open()) {
        return std::nullopt;
    }
    return std::string{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

[[nodiscard]] auto create_private_file(const std::filesystem::path &path,
                                       const std::string_view contents) -> bool {
    const int descriptor = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U);
    if (descriptor < 0) {
        return false;
    }
    const ssize_t written = ::write(descriptor, contents.data(), contents.size());
    const bool closed = ::close(descriptor) == 0;
    return std::cmp_equal(written, contents.size()) && closed && ::chmod(path.c_str(), 0600U) == 0;
}

[[nodiscard]] auto has_private_directory(const std::filesystem::path &path) -> bool {
    struct stat metadata{};
    return ::stat(path.c_str(), &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           (metadata.st_mode & 07777U) == 0700U;
}

[[nodiscard]] auto has_private_file(const std::filesystem::path &path) -> bool {
    struct stat metadata{};
    return ::stat(path.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode) &&
           metadata.st_nlink == 1U && (metadata.st_mode & 07777U) == 0600U;
}

struct FileIdentity final {
    dev_t device{};
    ino_t inode{};

    auto operator==(const FileIdentity &) const -> bool = default;
};

[[nodiscard]] auto file_identity(const std::filesystem::path &path) -> std::optional<FileIdentity> {
    struct stat metadata{};
    return ::stat(path.c_str(), &metadata) == 0 ? std::optional<FileIdentity>{{
                                                      .device = metadata.st_dev,
                                                      .inode = metadata.st_ino,
                                                  }}
                                                : std::nullopt;
}

[[nodiscard]] auto paths_for(const std::filesystem::path &state_root)
    -> privilege::UpgradePublicationTestAccess::Paths {
    return {
        .state_root = state_root,
        .expected_uid = ::geteuid(),
    };
}

[[nodiscard]] auto publishes_only_a_bound_ordered_record() -> bool {
    constexpr std::string_view evidence{"evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    if (!encoded.has_value()) {
        return false;
    }
    privilege::UpgradePublicationTestBackend backend;
    const auto published = privilege::UpgradePublicationTestAccess::publish(
        backend, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    return check(published.has_value() && *published == privilege::sha256_hex(*encoded) &&
                     backend.evidence_before_receipt == 1U &&
                     backend.receipt_before_current == 1U && backend.parent_fsyncs == 3U &&
                     backend.current_fsyncs == 1U,
                 "publication binds hashes before durable current publication");
}

[[nodiscard]] auto unsafe_or_nonidentical_state_refuses() -> bool {
    constexpr std::string_view evidence{"evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    if (!encoded.has_value()) {
        return false;
    }
    privilege::UpgradePublicationTestBackend unsafe;
    unsafe.parents_safe = false;
    privilege::UpgradePublicationTestBackend changed;
    changed.receipt_reused_exact = false;
    const auto unsafe_result = privilege::UpgradePublicationTestAccess::publish(
        unsafe, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    const auto changed_result = privilege::UpgradePublicationTestAccess::publish(
        changed, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    return check(!unsafe_result.has_value() && unsafe.evidence_before_receipt == 0U &&
                     !changed_result.has_value() && changed.current_fsyncs == 0U,
                 "unsafe parents and changed immutable records refuse");
}

[[nodiscard]] auto mutable_current_pointer_preserves_immutable_history() -> bool {
    const auto state_root = create_test_tree();
    if (!state_root.has_value()) {
        return check(false, "temporary publication tree is created");
    }
    const std::filesystem::path native = native_path(*state_root);
    constexpr std::array reconciliations{
        privilege::GuardReconciliation::old_active,
        privilege::GuardReconciliation::old_closed,
        privilege::GuardReconciliation::prepared,
        privilege::GuardReconciliation::acknowledged,
    };
    std::array<std::string, reconciliations.size()> hashes{};
    std::array<std::string, reconciliations.size()> evidences{};
    std::array<std::string, reconciliations.size()> receipts{};
    bool passed{true};
    for (std::size_t index{}; index < reconciliations.size(); ++index) {
        evidences[index] = "reconcile-evidence-" + std::to_string(index);
        const auto encoded = receipt(evidences[index], reconciliations[index]);
        if (!encoded.has_value()) {
            passed = false;
            break;
        }
        receipts[index] = *encoded;
        hashes[index] = privilege::sha256_hex(receipts[index]);
        const auto published = privilege::UpgradePublicationTestAccess::publish_at(
            paths_for(*state_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
            evidences[index], receipts[index]);
        const auto current = file_contents(native / "current" / "reconcile");
        passed = published.has_value() && *published == hashes[index] && current.has_value() &&
                 *current == "receipt_sha256=" + hashes[index] + "\n";
        if (!passed) {
            break;
        }
        if (index == 0U) {
            const auto repeated = privilege::UpgradePublicationTestAccess::publish_at(
                paths_for(*state_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
                evidences[index], receipts[index]);
            passed = repeated.has_value() && *repeated == hashes[index];
            if (!passed) {
                break;
            }
        }
    }
    const auto first_evidence =
        file_contents(native / "evidence" / (privilege::sha256_hex(evidences[0]) + ".evidence"));
    const auto first_receipt = file_contents(native / "receipts" / (hashes[0] + ".receipt"));
    const bool result =
        check(passed && first_evidence == std::optional<std::string>{evidences[0]} &&
                  first_receipt == std::optional<std::string>{receipts[0]},
              "current reconciliation advances without mutating prior receipt evidence");
    remove_test_tree(*state_root);
    return result;
}

[[nodiscard]] auto filesystem_metadata_attacks_refuse() -> bool {
    constexpr std::string_view evidence{"metadata-evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    if (!encoded.has_value()) {
        return false;
    }
    const auto symlink_native = create_test_tree();
    const auto mode_native = create_test_tree();
    const auto link_native = create_test_tree();
    const auto unsafe_native = create_test_tree();
    if (!symlink_native.has_value() || !mode_native.has_value() || !link_native.has_value() ||
        !unsafe_native.has_value()) {
        for (const auto *const native :
             {&symlink_native, &mode_native, &link_native, &unsafe_native}) {
            if (native->has_value()) {
                remove_test_tree(**native);
            }
        }
        return check(false, "temporary attack trees are created");
    }
    const std::filesystem::path symlink_path = native_path(*symlink_native);
    const std::filesystem::path mode_path = native_path(*mode_native);
    const std::filesystem::path link_path = native_path(*link_native);
    const std::filesystem::path unsafe_path =
        *unsafe_native / "var" / "lib" / "omarchy-privilege" / "upgrades";
    const auto symlink_created =
        create_directory(symlink_path.parent_path().parent_path(), 0700U) &&
        create_directory(symlink_path.parent_path(), 0700U) &&
        ::symlink("/dev/null", symlink_path.c_str()) == 0;
    const auto symlink_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*symlink_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
        evidence, *encoded);

    const auto mode_first = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*mode_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const auto evidence_name = privilege::sha256_hex(evidence) + ".evidence";
    const auto mode_changed = ::chmod((mode_path / "evidence" / evidence_name).c_str(), 0644U) == 0;
    const auto mode_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*mode_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);

    const auto link_first = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*link_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const auto receipt_name = privilege::sha256_hex(*encoded) + ".receipt";
    const auto link_created = ::link((link_path / "receipts" / receipt_name).c_str(),
                                     (link_path / "receipts" / "second-link").c_str()) == 0;
    const auto link_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*link_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);

    const auto unsafe_first = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*unsafe_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
        evidence, *encoded);
    const auto unsafe_changed = ::chmod(unsafe_path.c_str(), 0755U) == 0;
    const auto unsafe_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*unsafe_native), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
        evidence, *encoded);
    const bool result =
        check(symlink_created && !symlink_result.has_value() && mode_first.has_value() &&
                  mode_changed && !mode_result.has_value() && link_first.has_value() &&
                  link_created && !link_result.has_value() && unsafe_first.has_value() &&
                  unsafe_changed && !unsafe_result.has_value(),
              "symlink link-count mode and unsafe-parent metadata refuse");
    remove_test_tree(*symlink_native);
    remove_test_tree(*mode_native);
    remove_test_tree(*link_native);
    remove_test_tree(*unsafe_native);
    return result;
}

[[nodiscard]] auto canonical_state_parent_contract_accepts_only_0755() -> bool {
    constexpr std::string_view evidence{"canonical-parent-evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    if (!encoded.has_value()) {
        return false;
    }
    const auto valid_root = create_test_tree();
    const auto private_global_root = create_test_tree();
    const auto owner_mismatch_root = create_test_tree();
    const auto symlink_root = create_test_tree();
    const auto private_child_root = create_test_tree();
    if (!valid_root.has_value() || !private_global_root.has_value() ||
        !owner_mismatch_root.has_value() || !symlink_root.has_value() ||
        !private_child_root.has_value()) {
        constexpr std::size_t state_root_count{5U};
        const std::array<const std::optional<std::filesystem::path> *, state_root_count>
            state_roots{
                &valid_root,   &private_global_root, &owner_mismatch_root,
                &symlink_root, &private_child_root,
        };
        for (const auto *const state_root : state_roots) {
            if (state_root->has_value()) {
                remove_test_tree(**state_root);
            }
        }
        return check(false, "temporary canonical-parent trees are created");
    }
    const std::filesystem::path private_global =
        *private_global_root / "var" / "lib" / "omarchy-privilege";
    const std::filesystem::path valid_native = native_path(*valid_root);
    const std::filesystem::path symlink_native = native_path(*symlink_root);
    const std::filesystem::path private_child =
        *private_child_root / "var" / "lib" / "omarchy-privilege" / "upgrades";
    const auto valid_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*valid_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const std::string evidence_name = privilege::sha256_hex(evidence) + ".evidence";
    const std::string receipt_name = privilege::sha256_hex(*encoded) + ".receipt";
    const bool valid_private_layout =
        has_private_directory(valid_native.parent_path().parent_path()) &&
        has_private_directory(valid_native.parent_path()) && has_private_directory(valid_native) &&
        has_private_directory(valid_native / "evidence") &&
        has_private_directory(valid_native / "receipts") &&
        has_private_directory(valid_native / "current") &&
        has_private_file(valid_native / "evidence" / evidence_name) &&
        has_private_file(valid_native / "receipts" / receipt_name) &&
        has_private_file(valid_native / "current" / "reconcile");
    const auto private_global_changed = ::chmod(private_global.c_str(), 0700U) == 0;
    const auto private_global_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*private_global_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
        evidence, *encoded);
    auto mismatched_owner_paths = paths_for(*owner_mismatch_root);
    mismatched_owner_paths.expected_uid = ::geteuid() == 0U ? 1U : 0U;
    const auto owner_mismatch_result = privilege::UpgradePublicationTestAccess::publish_at(
        mismatched_owner_paths, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const auto symlink_created =
        create_directory(symlink_native.parent_path().parent_path(), 0700U) &&
        create_directory(symlink_native.parent_path(), 0700U) &&
        ::symlink("/dev/null", symlink_native.c_str()) == 0;
    const auto symlink_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*symlink_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const auto private_child_changed =
        create_directory(private_child, 0700U) && ::chmod(private_child.c_str(), 0755U) == 0;
    const auto private_child_result = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*private_child_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U,
        evidence, *encoded);
    const bool result =
        check(valid_result.has_value() && valid_private_layout && private_global_changed &&
                  !private_global_result.has_value() && !owner_mismatch_result.has_value() &&
                  symlink_created && !symlink_result.has_value() && private_child_changed &&
                  !private_child_result.has_value(),
              "canonical 0755 state parent and private publication descendants enforce metadata");
    remove_test_tree(*valid_root);
    remove_test_tree(*private_global_root);
    remove_test_tree(*owner_mismatch_root);
    remove_test_tree(*symlink_root);
    remove_test_tree(*private_child_root);
    return result;
}

[[nodiscard]] auto restrictive_umask_still_creates_private_publication_directories() -> bool {
    constexpr std::string_view evidence{"restrictive-umask-evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    const auto state_root = create_test_tree();
    if (!encoded.has_value() || !state_root.has_value()) {
        return check(false, "temporary restrictive-umask tree and receipt are created");
    }
    const mode_t original_umask = ::umask(0777U);
    const auto published = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*state_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    (void)::umask(original_umask);
    const std::filesystem::path native = native_path(*state_root);
    const bool result = check(
        published.has_value() && has_private_directory(native.parent_path().parent_path()) &&
            has_private_directory(native.parent_path()) && has_private_directory(native) &&
            has_private_directory(native / "evidence") &&
            has_private_directory(native / "receipts") && has_private_directory(native / "current"),
        "restrictive umask does not weaken or block private publication directories");
    remove_test_tree(*state_root);
    return result;
}

[[nodiscard]] auto stale_pid_temporary_does_not_block_current_publication() -> bool {
    constexpr std::string_view evidence{"stale-temporary-evidence"};
    constexpr std::string_view stale_contents{"stale"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    const auto state_root = create_test_tree();
    if (!encoded.has_value() || !state_root.has_value()) {
        return check(false, "temporary stale-current tree and receipt are created");
    }
    const std::filesystem::path native = native_path(*state_root);
    const std::filesystem::path upgrades = native.parent_path().parent_path();
    const std::filesystem::path plan = native.parent_path();
    const std::filesystem::path current = native / "current";
    const std::filesystem::path stale = current / (".reconcile.tmp-" + std::to_string(::getpid()));
    const bool prepared = create_directory(upgrades, 0700U) && create_directory(plan, 0700U) &&
                          create_directory(native, 0700U) && create_directory(current, 0700U) &&
                          create_private_file(stale, stale_contents);
    const auto published = privilege::UpgradePublicationTestAccess::publish_at(
        paths_for(*state_root), plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence,
        *encoded);
    const bool result =
        check(prepared && published.has_value() && file_contents(stale) == stale_contents,
              "stale PID temporary is preserved while current publication advances");
    remove_test_tree(*state_root);
    return result;
}

[[nodiscard]] auto retry_refuses_when_existing_evidence_fsync_fails() -> bool {
    constexpr std::string_view evidence{"durability-retry-evidence"};
    const auto encoded = receipt(evidence, privilege::GuardReconciliation::old_active);
    const auto state_root = create_test_tree();
    if (!encoded.has_value() || !state_root.has_value()) {
        return check(false, "temporary durability-retry tree and receipt are created");
    }
    privilege::UpgradePublicationTestFaults faults{
        .fail_fsync_call = 8U,
    };
    auto paths = paths_for(*state_root);
    paths.faults = &faults;
    const auto first = privilege::UpgradePublicationTestAccess::publish_at(
        paths, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    const std::filesystem::path native = native_path(*state_root);
    const std::filesystem::path evidence_record =
        native / "evidence" / (privilege::sha256_hex(evidence) + ".evidence");
    const std::filesystem::path current_record = native / "current" / "reconcile";
    const auto before_retry = file_identity(evidence_record);
    const bool current_absent_after_first = !std::filesystem::exists(current_record);
    faults.fail_fsync_call = 0U;
    faults.fail_target_fsync = before_retry.has_value();
    if (before_retry.has_value()) {
        faults.target_device = before_retry->device;
        faults.target_inode = before_retry->inode;
    }
    const auto second = privilege::UpgradePublicationTestAccess::publish_at(
        paths, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    const bool current_absent_after_second = !std::filesystem::exists(current_record);
    faults.fail_target_fsync = false;
    const auto third = privilege::UpgradePublicationTestAccess::publish_at(
        paths, plan_sha256(), privilege::GuardOperation::reconcile, 1U, evidence, *encoded);
    const auto after_retry = file_identity(evidence_record);
    const bool result =
        check(!first.has_value() && before_retry.has_value() && current_absent_after_first &&
                  !second.has_value() && current_absent_after_second && third.has_value() &&
                  after_retry == before_retry && has_private_file(evidence_record) &&
                  has_private_file(native / "receipts" /
                                   (privilege::sha256_hex(*encoded) + ".receipt")) &&
                  has_private_file(native / "current" / "reconcile"),
              "retry refuses an existing-evidence fsync failure before current publication");
    remove_test_tree(*state_root);
    return result;
}

} // namespace

auto main() -> int {
    return publishes_only_a_bound_ordered_record() && unsafe_or_nonidentical_state_refuses() &&
                   mutable_current_pointer_preserves_immutable_history() &&
                   filesystem_metadata_attacks_refuse() &&
                   canonical_state_parent_contract_accepts_only_0755() &&
                   restrictive_umask_still_creates_private_publication_directories() &&
                   stale_pid_temporary_does_not_block_current_publication() &&
                   retry_refuses_when_existing_evidence_fsync_fails()
               ? 0
               : 1;
}
