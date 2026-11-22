#include <sys/wait.h>

#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "broker_server.hpp"
#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_lock.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <array>
#include <csignal>
#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto positive_work_is_never_stopped() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 1U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.stop_calls == 0U && backend.mask_calls == 0U,
                 "positive committed work is never stopped");
}

[[nodiscard]] auto completed_maintenance_retires_the_old_runtime_without_authority_reuse() -> bool {
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 8U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    privilege::LifecycleColdRuntimeTestBackend backend;
    const auto recovered =
        privilege::LifecycleColdRuntimeTestAccess::recover_completed(status, backend);
    return check(recovered.has_value() && backend.maintenance_status_calls == 1U &&
                     backend.stop_calls == 2U && backend.outcome_checks == 1U &&
                     backend.cold_proof_calls == 1U && backend.retirement_lock_checks == 1U &&
                     backend.cold_lock_checks == 1U && !backend.recovery_lock_held,
                 "completed maintenance retires an older broker and rechecks "
                 "cold closure");
}

[[nodiscard]] auto incomplete_maintenance_never_retires_a_runtime() -> bool {
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 8U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    privilege::LifecycleColdRuntimeTestBackend authority;
    authority.maintenance_authority_matches = false;
    const auto unproven =
        privilege::LifecycleColdRuntimeTestAccess::recover_completed(status, authority);
    privilege::LifecycleColdRuntimeTestBackend pmnt;
    pmnt.maintenance_status_matches = false;
    const auto refused = privilege::LifecycleColdRuntimeTestAccess::recover_completed(status, pmnt);
    privilege::LifecycleColdRuntimeTestBackend unresolved;
    unresolved.fence_matches = false;
    const auto unsettled =
        privilege::LifecycleColdRuntimeTestAccess::recover_completed(status, unresolved);
    privilege::LifecycleColdRuntimeTestBackend committed;
    auto active = status;
    active.active_committed_jobs = 1U;
    const auto busy =
        privilege::LifecycleColdRuntimeTestAccess::recover_completed(active, committed);
    return check(!unproven.has_value() && authority.maintenance_status_calls == 0U &&
                     !refused.has_value() && pmnt.mask_calls == 0U && pmnt.stop_calls == 0U &&
                     pmnt.cold_proof_calls == 0U && !unsettled.has_value() &&
                     unresolved.stop_calls == 0U && !busy.has_value() && committed.stop_calls == 0U,
                 "incomplete authority, unsettled records and committed work "
                 "refuse closure");
}

[[nodiscard]] auto complete_idle_retirement_requires_every_proof() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(retired.has_value() && backend.mask_calls == 2U && backend.stop_calls == 2U &&
                     backend.pidfd_dead_checks == 2U && backend.cgroup_checks == 1U &&
                     backend.listener_checks == 1U && backend.outcome_checks == 1U &&
                     backend.unmask_calls == 0U,
                 "idle retirement retains broker and seat masks until replacement "
                 "activation");
}

[[nodiscard]] auto failed_proof_restores_only_our_mask_and_refuses() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    backend.listener_absent = false;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.mask_calls == 2U && backend.stop_calls == 2U &&
                     backend.unmask_calls == 0U,
                 "a surviving listener preserves the paired close fence");
}

[[nodiscard]] auto absent_or_unsettled_evidence_never_masks() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    backend.fence_matches = false;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.mask_calls == 0U && backend.stop_calls == 0U,
                 "missing settled modern evidence refuses before a unit action");
}

[[nodiscard]] auto unverified_seat_never_reaches_broker_masking() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    backend.seat_matches = false;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.mask_calls == 0U && backend.stop_calls == 0U,
                 "an unverified seat refuses before either runtime mask is published");
}

[[nodiscard]] auto live_pidfd_refuses_and_restores_our_mask() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    backend.broker_pidfd_dead = false;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.stop_calls == 2U &&
                     backend.pidfd_dead_checks == 2U && backend.unmask_calls == 0U,
                 "a live pidfd preserves the paired close fence");
}

// This fails if retirement can leave a mask which it cannot later prove it
// created.
[[nodiscard]] auto unrecorded_runtime_mask_refuses_before_stop() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    backend.mask_ownership_recorded = false;
    const privilege::LifecycleSettlementStatus status{
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 10,
                .start_identity = 11U,
            },
    };
    const auto retired = privilege::LifecycleColdRuntimeTestAccess::retire(status, backend);
    return check(!retired.has_value() && backend.mask_calls == 2U &&
                     backend.ownership_records == 2U && backend.stop_calls == 0U,
                 "an unrecorded runtime mask never reaches unit retirement");
}

// A journal retained before unlinking makes a retry safe only when the
// remaining pair is complete, already absent, or has exactly the record left
// after its matching mask was removed.
[[nodiscard]] auto interrupted_historical_release_retains_a_safe_retry_proof() -> bool {
    using Access = privilege::LifecycleColdRuntimeTestAccess;
    return check(Access::historical_release_state_is_safe(true, true) &&
                     Access::historical_release_state_is_safe(true, false) &&
                     Access::historical_release_state_is_safe(false, false) &&
                     !Access::historical_release_state_is_safe(false, true),
                 "a release retry accepts only attested partial states");
}

[[nodiscard]] auto historical_transition_presence_distinguishes_absent_from_malformed() -> bool {
    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() /
        ("omarchy-privilege-transition-test-" + std::to_string(::getpid()));
    std::error_code creation_error;
    if (!std::filesystem::create_directory(directory, creation_error)) {
        return false;
    }
    const int descriptor =
        ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        std::error_code cleanup_error;
        (void)std::filesystem::remove(directory, cleanup_error);
        return false;
    }
    using Access = privilege::LifecycleColdRuntimeTestAccess;
    const auto absent = Access::historical_transition_is_present(descriptor);
    {
        std::ofstream marker{directory / ".nobackup"};
        marker << '\n';
    }
    {
        std::ofstream malformed{directory / "historical-transition-v1"};
        malformed << "forged\n";
    }
    const auto malformed = Access::historical_transition_is_present(descriptor);
    (void)::close(descriptor);
    std::error_code cleanup_error;
    std::filesystem::remove_all(directory, cleanup_error);
    return check(absent.has_value() && !*absent && malformed.has_value() && *malformed &&
                     !cleanup_error,
                 "an absent historical pointer may use current proof, but a "
                 "malformed present "
                 "pointer must remain on the historical path");
}

[[nodiscard]] auto historical_release_rejects_a_replaced_present_transition() -> bool {
    using Access = privilege::LifecycleColdRuntimeTestAccess;
    const privilege::HistoricalRuntimeMaskTransition verified{
        .binding =
            {
                .kind = privilege::HistoricalRuntimeMaskTransitionKind::cold,
                .machine = "main",
                .candidate_sha256 = std::string(64U, 'a'),
                .plan_sha256 = std::string(64U, 'b'),
                .nonce = std::string(64U, 'c'),
                .boot_sha256 = std::string(64U, 'd'),
                .target_epoch = 3U,
                .target_policy_generation = 3U,
                .old_policy_sha256 = std::string(64U, 'e'),
                .target_policy_sha256 = std::string(64U, 'f'),
                .completed_receipt_sha256 = std::string(64U, '0'),
                .completed_evidence_sha256 = std::string(64U, '1'),
            },
        .broker_ownership_sha256 = std::string(64U, '2'),
        .seat_ownership_sha256 = std::string(64U, '3'),
        .broker_mask_device = 4U,
        .broker_mask_inode = 5U,
        .seat_mask_device = 6U,
        .seat_mask_inode = 7U,
    };
    auto replacement = verified;
    replacement.binding.nonce = std::string(64U, '4');
    return check(Access::historical_release_transition_matches(verified, verified) &&
                     !Access::historical_release_transition_matches(verified, replacement),
                 "release rejects a different present transition after guard "
                 "verification");
}

[[nodiscard]] auto historical_transition_lock_serializes_publisher_and_release() -> bool {
    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() /
        ("omarchy-privilege-transition-lock-test-" + std::to_string(::getpid()));
    std::error_code creation_error;
    if (!std::filesystem::create_directory(directory, creation_error)) {
        return false;
    }
    {
        std::ofstream marker{directory / ".nobackup"};
        marker << '\n';
    }
    const int descriptor =
        ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat metadata{};
    using Access = privilege::LifecycleColdRuntimeTestAccess;
    const auto locked =
        descriptor >= 0 && ::fstat(descriptor, &metadata) == 0
            ? Access::lock_historical_transition_directory(descriptor, metadata)
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    const int child = locked.has_value() ? ::fork() : -1;
    if (child == 0) {
        (void)::close(descriptor);
        const int contender =
            ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const bool acquired =
            contender >= 0 &&
            Access::lock_historical_transition_directory(contender, metadata).has_value();
        if (acquired) {
            std::ofstream partial_retirement{directory / "partial-retirement"};
            partial_retirement << "mutated\n";
        }
        if (contender >= 0) {
            (void)::close(contender);
        }
        _exit(acquired ? 1 : 0);
    }
    int status{};
    const bool child_rejected = child > 0 && ::waitpid(child, &status, 0) == child &&
                                WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (descriptor >= 0) {
        (void)::close(descriptor);
    }
    std::error_code observation_error;
    const bool partial_mutation_absent =
        !std::filesystem::exists(directory / "partial-retirement", observation_error);
    std::error_code cleanup_error;
    std::filesystem::remove_all(directory, cleanup_error);
    return check(locked.has_value() && child_rejected && partial_mutation_absent &&
                     !observation_error && !cleanup_error,
                 "a raced publisher cannot partially mutate state after the "
                 "retained selection "
                 "lock rejects it");
}

using Backend = privilege::LifecycleColdRuntimeTestBackend;
using Access = privilege::LifecycleColdRuntimeTestAccess;

[[nodiscard]] auto fresh_boot_status() -> privilege::LifecycleSettlementStatus {
    return {
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker =
            {
                .uid = 0U,
                .pid = 0,
                .start_identity = 0U,
            },
    };
}

// The caller owns the lifecycle lock, so a scripted run starts with it held.
[[nodiscard]] auto held_backend() -> Backend {
    Backend backend;
    backend.recovery_lock_held = true;
    return backend;
}

[[nodiscard]] auto no_masks_or_records_remain(const Backend &backend) -> bool {
    return !backend.broker_mask_present && !backend.seat_mask_present &&
           backend.ownership_records_live == 0U;
}

[[nodiscard]] auto fresh_boot_succeeds_by_masking_rechecking_then_retiring() -> bool {
    auto backend = held_backend();
    const auto established = Access::establish_fresh_boot(fresh_boot_status(), backend);
    return check(established.has_value() && backend.fresh_boot_calls == "IMR" &&
                     backend.historical_retirements == 1U && backend.mask_calls == 2U &&
                     backend.broker_mask_present && backend.seat_mask_present &&
                     backend.ownership_records_live == 2U && backend.unmask_calls == 0U &&
                     backend.stop_calls == 0U,
                 "a fresh boot masks both units, rechecks, then retires settled history");
}

[[nodiscard]] auto fresh_boot_refuses_each_failed_precondition_without_mutation() -> bool {
    struct Case final {
        const char *name;
        void (*break_it)(Backend &);
        const char *calls;
    };
    const std::vector<Case> cases{
        {
            "not root",
            [](Backend &b) { b.fresh_boot_is_root = false; },
            "",
        },
        {
            "lifecycle lock not held",
            [](Backend &b) { b.recovery_lock_held = false; },
            "",
        },
        {
            "policy boot differs",
            [](Backend &b) { b.policy_boot_matches = false; },
            "",
        },
        {
            "mode or authority not maintenance",
            [](Backend &b) { b.maintenance_authority_matches = false; },
            "",
        },
        {
            "listener present",
            [](Backend &b) { b.listener_absent = false; },
            "",
        },
        {
            "broker running",
            [](Backend &b) { b.broker_running = true; },
            "",
        },
        {
            "seat running",
            [](Backend &b) { b.seat_running = true; },
            "",
        },
        {
            "broker invocation loaded",
            [](Backend &b) { b.broker_has_loaded_invocation = true; },
            "",
        },
        {
            "seat invocation loaded",
            [](Backend &b) { b.seat_has_loaded_invocation = true; },
            "",
        },
        {
            "broker mask present",
            [](Backend &b) { b.broker_mask_present = true; },
            "",
        },
        {
            "seat mask present",
            [](Backend &b) { b.seat_mask_present = true; },
            "",
        },
        {
            "ownership record present",
            [](Backend &b) { b.ownership_record_present = true; },
            "",
        },
        {
            "cgroups not empty",
            [](Backend &b) { b.cgroups_empty = false; },
            "",
        },
        {
            "outcomes not terminal",
            [](Backend &b) { b.outcomes_terminal = false; },
            "",
        },
        // A unit that ran, stopped and was garbage-collected reads as no loaded invocation. Only
        // a current-boot record in the outcome store or the ledger shows that it ran.
        {
            "garbage-collected unit leaves a current-boot outcome record",
            [](Backend &b) { b.outcome_boot_record_present = true; },
            "",
        },
        {
            "garbage-collected unit leaves a current-boot ledger record",
            [](Backend &b) { b.ledger_boot_record_present = true; },
            "I",
        },
        {
            "ledger cannot initialize",
            [](Backend &b) { b.ledger_initializable = false; },
            "I",
        },
    };
    const auto status = fresh_boot_status();
    bool all_refused = true;
    for (const Case &entry : cases) {
        auto backend = held_backend();
        entry.break_it(backend);
        const auto established = Access::establish_fresh_boot(status, backend);
        all_refused =
            check(!established.has_value() && backend.mask_calls == 0U &&
                      backend.unmask_calls == 0U && backend.historical_retirements == 0U &&
                      backend.ownership_records == 0U && backend.ownership_records_live == 0U &&
                      backend.fresh_boot_calls == entry.calls,
                  entry.name) &&
            all_refused;
    }
    return all_refused;
}

[[nodiscard]] auto fresh_boot_failure_after_masking_rolls_back_exactly_this_call() -> bool {
    struct Case final {
        const char *name;
        void (*break_it)(Backend &);
        const char *calls;
    };
    const std::vector<Case> cases{
        {
            "a unit starts after the masks",
            [](Backend &b) { b.unit_starts_after_masking = true; },
            "IMU",
        },
        {
            "an invocation loads after the masks",
            [](Backend &b) { b.invocation_after_masking = true; },
            "IMU",
        },
        {
            "a listener appears after the masks",
            [](Backend &b) { b.listener_after_masking = true; },
            "IMU",
        },
        {
            "a cgroup fills after the masks",
            [](Backend &b) { b.cgroups_nonempty_after_masking = true; },
            "IMU",
        },
        {
            "outcomes turn nonterminal after the masks",
            [](Backend &b) { b.outcomes_nonterminal_after_masking = true; },
            "IMU",
        },
        {
            "a ledger record appears after the masks",
            [](Backend &b) { b.ledger_record_after_masking = true; },
            "IMU",
        },
        {
            "an unsettled ledger record refuses retirement",
            [](Backend &b) { b.ledger_settled = false; },
            "IMRU",
        },
    };
    const auto status = fresh_boot_status();
    bool all_rolled_back = true;
    for (const Case &entry : cases) {
        auto backend = held_backend();
        entry.break_it(backend);
        const auto established = Access::establish_fresh_boot(status, backend);
        all_rolled_back =
            check(!established.has_value() && backend.mask_calls == 2U &&
                      backend.unmask_calls == 2U && backend.historical_retirements == 0U &&
                      no_masks_or_records_remain(backend) &&
                      backend.fresh_boot_calls == entry.calls,
                  entry.name) &&
            all_rolled_back;
    }
    return all_rolled_back;
}

[[nodiscard]] auto fresh_boot_partial_masking_is_undone_and_a_retry_succeeds() -> bool {
    struct Case final {
        const char *name;
        void (*break_it)(Backend &);
        void (*repair)(Backend &);
        unsigned int unmasks;
    };
    const std::vector<Case> cases{
        {
            "broker mask fails",
            [](Backend &b) { b.broker_mask_succeeds = false; },
            [](Backend &b) { b.broker_mask_succeeds = true; },
            1U,
        },
        {
            "broker record fails",
            [](Backend &b) { b.broker_record_succeeds = false; },
            [](Backend &b) { b.broker_record_succeeds = true; },
            1U,
        },
        {
            "seat mask fails",
            [](Backend &b) { b.seat_mask_succeeds = false; },
            [](Backend &b) { b.seat_mask_succeeds = true; },
            2U,
        },
        {
            "seat record fails",
            [](Backend &b) { b.seat_record_succeeds = false; },
            [](Backend &b) { b.seat_record_succeeds = true; },
            2U,
        },
    };
    const auto status = fresh_boot_status();
    bool all_recover = true;
    for (const Case &entry : cases) {
        auto backend = held_backend();
        entry.break_it(backend);
        const auto failed = Access::establish_fresh_boot(status, backend);
        const bool undone = !failed.has_value() && backend.unmask_calls == entry.unmasks &&
                            no_masks_or_records_remain(backend) &&
                            backend.historical_retirements == 0U;
        entry.repair(backend);
        backend.fresh_boot_calls.clear();
        const auto retried = Access::establish_fresh_boot(status, backend);
        all_recover =
            check(undone && retried.has_value() && backend.fresh_boot_calls == "IMR" &&
                      backend.broker_mask_present && backend.seat_mask_present &&
                      backend.ownership_records_live == 2U && backend.historical_retirements == 1U,
                  entry.name) &&
            all_recover;
    }
    return all_recover;
}

[[nodiscard]] auto fresh_boot_ownership_directory_check_refuses_every_unsafe_shape() -> bool {
    const std::filesystem::path root = std::filesystem::temp_directory_path() /
                                       ("omarchy-fresh-boot-records-" + std::to_string(::getpid()));
    std::error_code error;
    std::filesystem::remove_all(root, error);
    std::filesystem::create_directories(root / "clean", error);
    if (error) {
        return check(false, "create ownership directory fixtures");
    }
    {
        std::ofstream const plain{root / "not-a-directory"};
    }
    std::filesystem::create_directory_symlink(root / "clean", root / "symlinked", error);
    const bool clean = Access::fresh_boot_ownership_directory_is_clean((root / "clean").string());
    const bool missing =
        Access::fresh_boot_ownership_directory_is_clean((root / "missing").string());
    const bool file =
        Access::fresh_boot_ownership_directory_is_clean((root / "not-a-directory").string());
    const bool symlink =
        Access::fresh_boot_ownership_directory_is_clean((root / "symlinked").string());
    bool records_refused = true;
    for (const char *const name : {
             "broker.ownership",
             "seat.ownership",
             "historical-release-v1",
             "historical-transition-v1",
         }) {
        const auto directory = root / (std::string{"with-"} + name);
        std::filesystem::create_directory(directory, error);
        {
            std::ofstream const record{directory / name};
        }
        records_refused =
            check(!Access::fresh_boot_ownership_directory_is_clean(directory.string()), name) &&
            records_refused;
        const auto dangling = root / (std::string{"dangling-"} + name);
        std::filesystem::create_directory(dangling, error);
        std::filesystem::create_symlink("/nonexistent", dangling / name, error);
        records_refused = check(!Access::fresh_boot_ownership_directory_is_clean(dangling.string()),
                                "a dangling record symlink is still a record") &&
                          records_refused;
    }
    std::filesystem::remove_all(root, error);
    return check(clean && !missing && !file && !symlink && records_refused && !error,
                 "only a real directory with none of the four records is clean");
}

using Binding = privilege::LifecycleRecordedBindingForTest;

[[nodiscard]] auto read_whole_file(const std::filesystem::path &path) -> std::string {
    std::ifstream input{path, std::ios::binary};
    return std::string{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

[[nodiscard]] auto record_probe(const std::string_view unit, const std::string_view digest)
    -> privilege::LifecycleRecordedBindingProbe {
    privilege::LifecycleRecordedBindingProbe probe;
    probe.unit = std::string{unit};
    probe.record_unit = std::string{unit};
    probe.record_boot_sha256 = std::string(64U, 'a');
    probe.record_epoch = 7U;
    probe.record_generation = 7U;
    probe.record_policy_sha256 = std::string{digest};
    return probe;
}

[[nodiscard]] auto has_digest(const std::filesystem::path &path, const char digit) -> bool {
    return read_whole_file(path).contains("policy_sha256=" + std::string(64U, digit) + "\n");
}

[[nodiscard]] auto record_rewrite_is_atomic_and_retryable() -> bool {
    const std::filesystem::path root =
        std::filesystem::temp_directory_path() / ("omarchy-rerecord-" + std::to_string(::getpid()));
    std::error_code error;
    std::filesystem::remove_all(root, error);
    std::filesystem::create_directories(root, error);
    if (error) {
        return check(false, "create rewrite fixture");
    }
    const std::string unit{"omarchy-privilege-broker.service"};
    const std::string seat_unit{"omarchy-privilege-seat.service"};
    const auto broker_file = root / "broker.ownership";
    const auto seat_file = root / "seat.ownership";
    const auto temporary = root / ".broker.ownership.rerecord";
    const auto stale = [&](const std::string_view role, const std::string_view name) {
        return Access::rewrite_runtime_mask_record(root.string(), role,
                                                   record_probe(name, std::string(64U, 'c')));
    };
    const bool seeded = stale("broker.ownership", unit).has_value() &&
                        stale("seat.ownership", seat_unit).has_value();
    // A temporary left by a crash is replaced, never trusted.
    {
        std::ofstream const leftover{temporary};
    }
    const auto replaced = Access::rewrite_runtime_mask_record(
        root.string(), "broker.ownership", record_probe(unit, std::string(64U, 'd')));
    const bool replaced_ok =
        replaced.has_value() && has_digest(broker_file, 'd') && !std::filesystem::exists(temporary);
    // A temporary that cannot be replaced fails and leaves the old record intact.
    std::filesystem::create_directory(temporary, error);
    const auto blocked = Access::rewrite_runtime_mask_record(
        root.string(), "broker.ownership", record_probe(unit, std::string(64U, 'e')));
    const bool blocked_ok = !blocked.has_value() && has_digest(broker_file, 'd');
    std::filesystem::remove_all(temporary, error);
    // A write that fails part way leaves the old record intact and no temporary behind.
    const pid_t child = ::fork();
    if (child == 0) {
        // SIGXFSZ is 25 on Linux; the tidy header map offers no C++ header for the macro.
        constexpr int file_size_signal{25};
        const bool ready = std::signal(file_size_signal, SIG_IGN) != SIG_ERR;
        const rlimit tiny{.rlim_cur = 16U, .rlim_max = 16U};
        const auto failed =
            ready && ::setrlimit(RLIMIT_FSIZE, &tiny) == 0
                ? Access::rewrite_runtime_mask_record(root.string(), "broker.ownership",
                                                      record_probe(unit, std::string(64U, 'f')))
                : privilege::Result<void>{};
        _exit(failed.has_value() ? 1 : 0);
    }
    int status{};
    const bool failed_in_child = child > 0 && ::waitpid(child, &status, 0) == child &&
                                 WIFEXITED(status) && WEXITSTATUS(status) == 0;
    const bool write_failure_ok =
        failed_in_child && has_digest(broker_file, 'd') && !std::filesystem::exists(temporary);
    // Half-rewritten pair: broker current, seat stale. The pair classifies as rebindable and the
    // retry finishes it.
    const auto half = Access::combine_recorded_bindings(Binding::current, Binding::rebindable);
    const bool retried =
        Access::rewrite_runtime_mask_record(root.string(), "broker.ownership",
                                            record_probe(unit, std::string(64U, 'g')))
            .has_value() &&
        Access::rewrite_runtime_mask_record(root.string(), "seat.ownership",
                                            record_probe(seat_unit, std::string(64U, 'g')))
            .has_value();
    const bool pair_ok = half == Binding::rebindable && retried && has_digest(broker_file, 'g') &&
                         has_digest(seat_file, 'g');
    std::filesystem::remove_all(root, error);
    return check(seeded && replaced_ok,
                 "a leftover temporary is replaced and the record updated") &&
           check(blocked_ok, "an unreplaceable temporary fails and keeps the old record") &&
           check(write_failure_ok, "a failed write keeps the old record and leaves no temporary") &&
           check(pair_ok, "a half-rewritten pair is rebindable and the retry completes it");
}

[[nodiscard]] auto rerecord_succeeds_by_rewriting_records_only() -> bool {
    auto backend = held_backend();
    const auto result = Access::rerecord_ownership(fresh_boot_status(), backend);
    auto current = held_backend();
    current.recorded_binding = Binding::current;
    const auto unchanged = Access::rerecord_ownership(fresh_boot_status(), current);
    // Polkit may still run the managed snapshot when the quiescer runs; a verified prepared
    // authority for this generation is the same authority the cold proof accepts.
    auto prepared = held_backend();
    prepared.maintenance_authority_matches = false;
    prepared.prepared_authority_matches = true;
    const auto prepared_result = Access::rerecord_ownership(fresh_boot_status(), prepared);
    auto neither = held_backend();
    neither.maintenance_authority_matches = false;
    const auto neither_result = Access::rerecord_ownership(fresh_boot_status(), neither);
    return check(prepared_result.has_value() && prepared.rerecord_rewrites == 1U,
                 "a verified prepared authority is accepted like maintenance mode") &&
           check(!neither_result.has_value() && neither.rerecord_rewrites == 0U,
                 "neither a prepared authority nor maintenance mode is refused") &&
           check(result.has_value() && backend.rerecord_rewrites == 1U &&
                     backend.mask_calls == 0U && backend.unmask_calls == 0U &&
                     backend.stop_calls == 0U,
                 "a stale policy binding is rewritten once and no mask is touched") &&
           check(unchanged.has_value() && current.rerecord_rewrites == 0U,
                 "records that already bind the current policy are left alone");
}

[[nodiscard]] auto rerecord_refuses_each_failed_precondition_without_a_record_change() -> bool {
    struct Case final {
        const char *name;
        void (*break_it)(Backend &);
    };
    const std::vector<Case> cases{
        {
            "not root",
            [](Backend &b) { b.fresh_boot_is_root = false; },
        },
        {
            "policy fails the root-policy check",
            [](Backend &b) { b.policy_check_passes = false; },
        },
        {
            "masks change between classification and rewrite",
            [](Backend &b) { b.masks_change_before_rewrite = true; },
        },
        {
            "lifecycle lock not held",
            [](Backend &b) { b.recovery_lock_held = false; },
        },
        {
            "policy boot differs",
            [](Backend &b) { b.policy_boot_matches = false; },
        },
        {
            "mode or authority not maintenance",
            [](Backend &b) { b.maintenance_authority_matches = false; },
        },
        {
            "foreign or mismatched masks",
            [](Backend &b) { b.recorded_binding = Binding::foreign; },
        },
        {
            "listener present",
            [](Backend &b) { b.listener_absent = false; },
        },
        {
            "broker running",
            [](Backend &b) { b.broker_running = true; },
        },
        {
            "seat running",
            [](Backend &b) { b.seat_running = true; },
        },
        {
            "cgroups not empty",
            [](Backend &b) { b.cgroups_empty = false; },
        },
        {
            "outcomes not terminal",
            [](Backend &b) { b.outcomes_terminal = false; },
        },
        {
            "unsettled ledger record",
            [](Backend &b) { b.unsettled_ledger_record_present = true; },
        },
        {
            "rewrite fails",
            [](Backend &b) { b.rerecord_rewrite_succeeds = false; },
        },
    };
    bool all_refused = true;
    for (const Case &entry : cases) {
        auto backend = held_backend();
        entry.break_it(backend);
        const auto result = Access::rerecord_ownership(fresh_boot_status(), backend);
        all_refused = check(!result.has_value() && backend.rerecord_rewrites == 0U &&
                                backend.mask_calls == 0U && backend.unmask_calls == 0U,
                            entry.name) &&
                      all_refused;
    }
    return all_refused;
}

[[nodiscard]] auto recorded_binding_classification_keeps_every_other_mismatch_foreign() -> bool {
    const auto base = [] -> privilege::LifecycleRecordedBindingProbe {
        return {
            .unit = "omarchy-privilege-broker.service",
            .record_unit = "omarchy-privilege-broker.service",
            .record_boot_sha256 = std::string(64U, 'a'),
            .record_epoch = 7U,
            .record_generation = 7U,
            .record_policy_sha256 = std::string(64U, 'c'),
            .current_boot_sha256 = std::string(64U, 'a'),
            .epoch = 7U,
            .generation = 7U,
            .current_policy_sha256 = std::string(64U, 'd'),
        };
    };
    struct Case final {
        const char *name;
        void (*change)(privilege::LifecycleRecordedBindingProbe &);
        Binding expected;
    };
    const std::vector<Case> cases{
        {
            "only the policy digest differs",
            [](auto &) {},
            Binding::rebindable,
        },
        {
            "an older generation and epoch with a new digest",
            [](auto &p) {
                p.record_epoch = 5U;
                p.record_generation = 4U;
            },
            Binding::foreign,
        },
        {
            "an older epoch alone with a new digest",
            [](auto &p) { p.record_epoch = 5U; },
            Binding::foreign,
        },
        {
            "an older generation alone with a new digest",
            [](auto &p) { p.record_generation = 4U; },
            Binding::foreign,
        },
        {
            "an older generation whose digest still matches",
            [](auto &p) {
                p.record_generation = 4U;
                p.record_policy_sha256 = p.current_policy_sha256;
            },
            Binding::current,
        },
        {
            "the digest already matches",
            [](auto &p) { p.record_policy_sha256 = p.current_policy_sha256; },
            Binding::current,
        },
        {
            "another boot",
            [](auto &p) { p.record_boot_sha256 = std::string(64U, 'e'); },
            Binding::foreign,
        },
        {
            "another unit",
            [](auto &p) { p.record_unit = "omarchy-privilege-seat.service"; },
            Binding::foreign,
        },
        {
            "another mask device",
            [](auto &p) { p.mask_device = 9U; },
            Binding::foreign,
        },
        {
            "another mask inode",
            [](auto &p) { p.mask_inode = 9U; },
            Binding::foreign,
        },
        {
            "a missing mask",
            [](auto &p) { p.mask_present = false; },
            Binding::foreign,
        },
        {
            "a missing record",
            [](auto &p) { p.record_present = false; },
            Binding::foreign,
        },
        {
            "a generation that runs ahead",
            [](auto &p) { p.record_generation = 8U; },
            Binding::foreign,
        },
        {
            "an epoch that runs ahead",
            [](auto &p) { p.record_epoch = 8U; },
            Binding::foreign,
        },
    };
    bool all_match = true;
    for (const Case &entry : cases) {
        auto probe = base();
        entry.change(probe);
        all_match = check(Access::classify_recorded_binding(probe) == entry.expected, entry.name) &&
                    all_match;
    }
    return all_match;
}

[[nodiscard]] auto idle_cgroup_allows_only_selected_leader() -> bool {
    const auto path = std::filesystem::temp_directory_path() /
                      ("omarchy-idle-cgroup-" + std::to_string(::getpid()));
    const auto nested = path / "nested";
    std::error_code error;
    if (!std::filesystem::create_directories(nested, error)) {
        return false;
    }
    {
        std::ofstream root{path / "cgroup.procs"};
        root << "42\n";
        const std::ofstream child{nested / "cgroup.procs"};
    }
    const bool exactly_one = Access::cgroup_tree_contains_only(path, 42);
    const bool wrong_leader = Access::cgroup_tree_contains_only(path, 43);
    const bool supposedly_empty = Access::cgroup_tree_contains_only(path, 0);
    {
        std::ofstream child{nested / "cgroup.procs"};
        child << "51\n";
    }
    const bool nested_process = Access::cgroup_tree_contains_only(path, 42);
    std::filesystem::remove_all(path, error);
    return check(exactly_one && !wrong_leader && !supposedly_empty && !nested_process && !error,
                 "recovery allows only the exact service leader in the root cgroup");
}

[[nodiscard]] auto pending_publication_binds_one_ledger() -> bool {
    const auto path = std::filesystem::temp_directory_path() /
                      ("omarchy-pending-recovery-" + std::to_string(::getpid()));
    if (::mkdir(path.c_str(), 0755U) != 0) {
        return false;
    }
    const int directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    privilege::AuthenticationSettlementEvidence evidence{};
    evidence.request_id.value.fill(std::byte{1});
    privilege::InterruptedAuthenticationAudit ledger{
        .evidence = evidence,
        .bytes = "authenticating",
    };
    ledger.evidence.boot.value = privilege::Bytes(32U, std::byte{2});
    ledger.evidence.profile_epoch = 4U;
    ledger.evidence.policy_generation = 4U;
    privilege::ClosingManagedAuthorityObservation authority{
        .process =
            {
                .uid = 0U,
                .pid = 353,
                .start_identity = 981U,
            },
        .mount_namespace = 441U,
        .system_bus_owner = privilege::Bytes(4U, std::byte{3}),
        .boot = ledger.evidence.boot,
        .generation = 4U,
        .record_digest = privilege::Bytes(32U, std::byte{5}),
    };
    const auto missing =
        Access::verify_pending_interrupted_authentication(directory, ledger, authority);
    const auto first =
        Access::publish_pending_interrupted_authentication(directory, ledger, authority);
    const auto retry =
        Access::publish_pending_interrupted_authentication(directory, ledger, authority);
    const auto matching =
        Access::verify_pending_interrupted_authentication(directory, ledger, authority);
    ++authority.process.start_identity;
    const auto replacement =
        Access::verify_pending_interrupted_authentication(directory, ledger, authority);
    --authority.process.start_identity;
    ++authority.generation;
    const auto wrong_generation =
        Access::verify_pending_interrupted_authentication(directory, ledger, authority);
    --authority.generation;
    ledger.bytes = "changed";
    const auto mismatched =
        Access::verify_pending_interrupted_authentication(directory, ledger, authority);
    const auto conflict =
        Access::publish_pending_interrupted_authentication(directory, ledger, authority);
    const auto record = path / privilege::interrupted_recovery_name;
    std::ifstream file{record, std::ios::binary};
    const std::string persisted{std::istreambuf_iterator<char>{file}, {}};
    static_cast<void>(::close(directory));
    std::error_code cleanup;
    std::filesystem::remove_all(path, cleanup);
    constexpr std::string_view header{
        "OMARCHY-INTERRUPTED-AUTHENTICATION-RECOVERY-V1\nstate=pending\n"
        "request_id=01010101010101010101010101010101\nledger_sha256="};
    return check(!missing.has_value() && first.has_value() && retry.has_value() &&
                     matching.has_value() && !mismatched.has_value() && !replacement.has_value() &&
                     !wrong_generation.has_value() &&
                     conflict == std::unexpected{privilege::Error::denied} &&
                     persisted.starts_with(header) &&
                     persisted.contains("\nauthority_pid=353\nauthority_start=981\n") &&
                     persisted.ends_with('\n') && !cleanup,
                 "pending recovery binds the original ledger and the exact authority");
}

[[nodiscard]] auto interrupted_archive_keeps_the_first_complete_record() -> bool {
    const auto path = std::filesystem::temp_directory_path() /
                      ("omarchy-interrupted-archive-" + std::to_string(::getpid()));
    if (::mkdir(path.c_str(), 0700U) != 0) {
        return false;
    }
    const int directory = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    privilege::RequestId id{};
    id.value.fill(std::byte{1});
    const auto record = path / "01010101010101010101010101010101";
    constexpr std::string_view contents{"ledger\noutcome\0bytes", 20U};
    const auto first = Access::publish_interrupted_archive(directory, id, contents);
    const auto retry = Access::publish_interrupted_archive(directory, id, contents);
    const auto conflict = Access::publish_interrupted_archive(directory, id, "changed");
    std::ifstream file{record, std::ios::binary};
    const std::string persisted{std::istreambuf_iterator<char>{file}, {}};
    const bool replaced_with_fifo =
        ::unlink(record.c_str()) == 0 && ::mkfifo(record.c_str(), 0600U) == 0;
    const auto unsafe = Access::publish_interrupted_archive(directory, id, contents);
    static_cast<void>(::close(directory));
    std::error_code cleanup;
    std::filesystem::remove_all(path, cleanup);
    return check(first.has_value() && retry.has_value() && persisted == contents,
                 "archive publishes full binary bytes and permits exact retry") &&
           check(conflict == std::unexpected{privilege::Error::denied} && replaced_with_fifo &&
                     unsafe == std::unexpected{privilege::Error::denied},
                 "archive refuses different bytes and unsafe entries");
}

[[nodiscard]] auto interrupted_outcome_requires_exact_binding() -> bool {
    auto boot = privilege::authority_record_digest("01234567-89ab-cdef-1020-304050607080\n");
    if (!boot.has_value()) {
        return false;
    }
    privilege::AuthenticationSettlementEvidence entry{};
    entry.request_id.value.fill(std::byte{1});
    entry.route_id.value.fill(std::byte{2});
    entry.scope_id.value.fill(std::byte{3});
    entry.caller_uid = 1000U;
    entry.caller_pid = 41;
    entry.caller_start_identity = 42U;
    entry.caller_cgroup = 43U;
    entry.boot.value = *boot;
    const privilege::MachineIdentity requester{};
    const privilege::FinishedOutcomeAudit outcome{
        .request_id = entry.request_id,
        .bytes = {},
        .boot_identity =
            {
                std::byte{0x01},
                std::byte{0x23},
                std::byte{0x45},
                std::byte{0x67},
                std::byte{0x89},
                std::byte{0xab},
                std::byte{0xcd},
                std::byte{0xef},
                std::byte{0x10},
                std::byte{0x20},
                std::byte{0x30},
                std::byte{0x40},
                std::byte{0x50},
                std::byte{0x60},
                std::byte{0x70},
                std::byte{0x80},
            },
        .owner =
            {
                .route_id = entry.route_id,
                .scope_id = entry.scope_id,
                .scope_cgroup = entry.caller_cgroup,
                .requester_broker = requester,
                .caller_uid = entry.caller_uid,
                .original_caller =
                    {
                        .uid = entry.caller_uid,
                        .pid = entry.caller_pid,
                        .start_identity = entry.caller_start_identity,
                    },
            },
        .terminal = privilege::Finished{privilege::Signaled{.signal = 15}},
    };
    using Audit = privilege::FinishedOutcomeAudit;
    using Mutation = void (*)(Audit &);
    constexpr std::array<Mutation, 9> mutations{
        [](Audit &item) { item.request_id.value.front() = std::byte{}; },
        [](Audit &item) { item.owner.route_id.value.front() = std::byte{}; },
        [](Audit &item) { item.owner.scope_id.value.front() = std::byte{}; },
        [](Audit &item) { ++item.owner.caller_uid; },
        [](Audit &item) { ++item.owner.original_caller.uid; },
        [](Audit &item) { ++item.owner.original_caller.pid; },
        [](Audit &item) { ++item.owner.original_caller.start_identity; },
        [](Audit &item) { ++item.owner.scope_cgroup; },
        [](Audit &item) { item.boot_identity.front() = std::byte{}; },
    };
    bool passed = check(privilege::verify_interrupted_outcome_binding(entry, outcome).has_value(),
                        "matching request, boot, scope and caller bind");
    for (const auto mutate : mutations) {
        auto changed = outcome;
        mutate(changed);
        const auto result = privilege::verify_interrupted_outcome_binding(entry, changed);
        passed = check(result == std::unexpected{privilege::Error::denied},
                       "each changed evidence field independently refuses") &&
                 passed;
    }
    return passed;
}

} // namespace

auto main() -> int {
    return idle_cgroup_allows_only_selected_leader() && pending_publication_binds_one_ledger() &&
                   interrupted_archive_keeps_the_first_complete_record() &&
                   interrupted_outcome_requires_exact_binding() &&
                   completed_maintenance_retires_the_old_runtime_without_authority_reuse() &&
                   incomplete_maintenance_never_retires_a_runtime() &&
                   positive_work_is_never_stopped() &&
                   complete_idle_retirement_requires_every_proof() &&
                   failed_proof_restores_only_our_mask_and_refuses() &&
                   absent_or_unsettled_evidence_never_masks() &&
                   unverified_seat_never_reaches_broker_masking() &&
                   live_pidfd_refuses_and_restores_our_mask() &&
                   unrecorded_runtime_mask_refuses_before_stop() &&
                   interrupted_historical_release_retains_a_safe_retry_proof() &&
                   historical_transition_presence_distinguishes_absent_from_malformed() &&
                   historical_release_rejects_a_replaced_present_transition() &&
                   historical_transition_lock_serializes_publisher_and_release() &&
                   fresh_boot_succeeds_by_masking_rechecking_then_retiring() &&
                   fresh_boot_refuses_each_failed_precondition_without_mutation() &&
                   fresh_boot_failure_after_masking_rolls_back_exactly_this_call() &&
                   fresh_boot_partial_masking_is_undone_and_a_retry_succeeds() &&
                   fresh_boot_ownership_directory_check_refuses_every_unsafe_shape() &&
                   record_rewrite_is_atomic_and_retryable() &&
                   rerecord_succeeds_by_rewriting_records_only() &&
                   rerecord_refuses_each_failed_precondition_without_a_record_change() &&
                   recorded_binding_classification_keeps_every_other_mismatch_foreign()
               ? 0
               : 1;
}
