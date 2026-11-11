#include <sys/wait.h>

#include "broker_server.hpp"
#include "lifecycle_cold_runtime.hpp"
#include "types.hpp"

#include <cstddef>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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
        .broker = {.uid = 0U, .pid = 10, .start_identity = 11U},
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

[[nodiscard]] auto fresh_boot_status() -> privilege::LifecycleSettlementStatus {
    return {
        .boot = {.value = privilege::Bytes(32U, std::byte{1})},
        .profile_epoch = 7U,
        .policy_generation = 7U,
        .active_committed_jobs = 0U,
        .broker = {.uid = 0U, .pid = 0, .start_identity = 0U},
    };
}

[[nodiscard]] auto fresh_boot_succeeds_by_retiring_then_masking_under_the_lock() -> bool {
    privilege::LifecycleColdRuntimeTestBackend backend;
    const auto status = fresh_boot_status();
    const auto established =
        privilege::LifecycleColdRuntimeTestAccess::establish_fresh_boot(status, backend);
    return check(established.has_value() && backend.fresh_boot_calls == "IRM" &&
                     backend.historical_retirements == 1U && backend.mask_calls == 2U &&
                     backend.ownership_records == 2U && !backend.recovery_lock_held &&
                     backend.stop_calls == 0U,
                 "a fresh boot retires settled history, then masks both units, under the lock");
}

[[nodiscard]] auto fresh_boot_refuses_each_failed_precondition_without_mutation() -> bool {
    using Backend = privilege::LifecycleColdRuntimeTestBackend;
    struct Case final {
        const char *name;
        void (*break_it)(Backend &);
        const char *calls;
    };
    const std::vector<Case> cases{
        {"not root", [](Backend &b) { b.fresh_boot_is_root = false; }, ""},
        {"lock unavailable", [](Backend &b) { b.fresh_boot_lock_available = false; }, ""},
        {"policy boot differs", [](Backend &b) { b.policy_boot_matches = false; }, ""},
        {
            "mode or authority not maintenance",
            [](Backend &b) { b.maintenance_authority_matches = false; },
            "",
        },
        {"listener present", [](Backend &b) { b.listener_absent = false; }, ""},
        {"broker running", [](Backend &b) { b.broker_running = true; }, ""},
        {"seat running", [](Backend &b) { b.seat_running = true; }, ""},
        {"broker ran this boot", [](Backend &b) { b.broker_ran_this_boot = true; }, ""},
        {"seat ran this boot", [](Backend &b) { b.seat_ran_this_boot = true; }, ""},
        {"broker mask present", [](Backend &b) { b.broker_mask_present = true; }, ""},
        {"seat mask present", [](Backend &b) { b.seat_mask_present = true; }, ""},
        {"ownership record present", [](Backend &b) { b.ownership_record_present = true; }, ""},
        {"cgroups not empty", [](Backend &b) { b.cgroups_empty = false; }, ""},
        {"outcomes not terminal", [](Backend &b) { b.outcomes_terminal = false; }, ""},
        {"ledger cannot initialize", [](Backend &b) { b.ledger_initializable = false; }, "I"},
        {"ledger record unsettled", [](Backend &b) { b.ledger_settled = false; }, "IR"},
    };
    const auto status = fresh_boot_status();
    bool all_refused = true;
    for (const Case &entry : cases) {
        Backend backend;
        entry.break_it(backend);
        const auto established =
            privilege::LifecycleColdRuntimeTestAccess::establish_fresh_boot(status, backend);
        all_refused =
            check(!established.has_value() && backend.mask_calls == 0U &&
                      backend.ownership_records == 0U && backend.historical_retirements == 0U &&
                      !backend.recovery_lock_held && backend.fresh_boot_calls == entry.calls,
                  entry.name) &&
            all_refused;
    }
    return all_refused;
}

[[nodiscard]] auto fresh_boot_masking_failure_leaves_a_denial() -> bool {
    privilege::LifecycleColdRuntimeTestBackend first;
    first.broker_mask_succeeds = false;
    privilege::LifecycleColdRuntimeTestBackend second;
    second.seat_mask_succeeds = false;
    const auto status = fresh_boot_status();
    const auto first_result =
        privilege::LifecycleColdRuntimeTestAccess::establish_fresh_boot(status, first);
    const auto second_result =
        privilege::LifecycleColdRuntimeTestAccess::establish_fresh_boot(status, second);
    return check(!first_result.has_value() && first.mask_calls == 1U &&
                     first.ownership_records == 0U && !second_result.has_value() &&
                     second.mask_calls == 2U && second.ownership_records == 1U &&
                     second.stop_calls == 0U,
                 "a failed mask leaves a denial and never proceeds to the next unit");
}

} // namespace

auto main() -> int {
    return completed_maintenance_retires_the_old_runtime_without_authority_reuse() &&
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
                   fresh_boot_succeeds_by_retiring_then_masking_under_the_lock() &&
                   fresh_boot_refuses_each_failed_precondition_without_mutation() &&
                   fresh_boot_masking_failure_leaves_a_denial()
               ? 0
               : 1;
}
