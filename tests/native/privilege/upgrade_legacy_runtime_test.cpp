#include "upgrade_legacy_runtime.hpp"

#include "types.hpp"
#include "upgrade_records.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto pmna(const std::uint8_t admission, const std::uint8_t scopes,
                        const std::uint32_t jobs) -> privilege::Bytes {
    return {
        std::byte{'P'},
        std::byte{'M'},
        std::byte{'N'},
        std::byte{'A'},
        std::byte{1},
        static_cast<std::byte>(admission),
        static_cast<std::byte>(scopes),
        static_cast<std::byte>(jobs >> 24U),
        static_cast<std::byte>(jobs >> 16U),
        static_cast<std::byte>(jobs >> 8U),
        static_cast<std::byte>(jobs),
    };
}

[[nodiscard]] auto closure_plan() -> privilege::UpgradePlan {
    privilege::UpgradePlan plan;
    plan.candidate_sha256 = std::string(64U, 'a');
    plan.legacy_inventory_sha256 = std::string(64U, 'b');
    plan.boot_sha256 = std::string(64U, 'c');
    plan.nonce = std::string(64U, 'd');
    plan.old_policy_sha256 = std::string(64U, 'e');
    plan.old_public_sha256 = std::string(64U, 'f');
    plan.old_profile_sha256 = std::string(64U, '0');
    plan.old_epoch = 7U;
    plan.target_generation = 8U;
    plan.identity_manifest_sha256 = std::string(64U, '1');
    plan.backup_manifest_sha256 = std::string(64U, '2');
    plan.target_manifest_sha256 = std::string(64U, '3');
    plan.old_broker_pid = 101;
    plan.old_broker_start = 1001U;
    plan.old_seat_pid = 102;
    plan.old_seat_start = 1002U;
    plan.old_authority_pid = 103;
    plan.old_authority_start = 1003U;
    plan.old_authority_bus_owner = ":1.7";
    plan.old_authority_namespace_device = 11U;
    plan.old_authority_namespace_inode = 12U;
    return plan;
}

[[nodiscard]] auto canonical_closure_evidence(const privilege::UpgradePlan &plan,
                                              const std::string_view plan_sha256) -> std::string {
    return "version=1\n"
           "kind=legacy_closure\n"
           "plan_sha256=" +
           std::string(plan_sha256) +
           "\n"
           "inventory_sha256=" +
           plan.legacy_inventory_sha256 +
           "\n"
           "boot_sha256=" +
           plan.boot_sha256 +
           "\n"
           "old_epoch=" +
           std::to_string(plan.old_epoch) +
           "\n"
           "broker_pid=" +
           std::to_string(plan.old_broker_pid) +
           "\n"
           "broker_start=" +
           std::to_string(plan.old_broker_start) +
           "\n"
           "broker_pidfd_dead=1\n"
           "seat_pid=" +
           std::to_string(plan.old_seat_pid) +
           "\n"
           "seat_start=" +
           std::to_string(plan.old_seat_start) +
           "\n"
           "seat_pidfd_dead=1\n"
           "broker_descendants_dead=1\n"
           "seat_descendants_dead=1\n"
           "managed_scopes_dead=1\n"
           "cgroups_empty=1\n"
           "listener_absent=1\n"
           "outcome_lock_device=14\n"
           "outcome_lock_inode=15\n"
           "outcomes_terminal=1\n"
           "active_committed_jobs=0\n"
           "authority_pid=" +
           std::to_string(plan.old_authority_pid) +
           "\n"
           "authority_start=" +
           std::to_string(plan.old_authority_start) +
           "\n"
           "authority_bus_owner=" +
           plan.old_authority_bus_owner +
           "\n"
           "authority_namespace_device=" +
           std::to_string(plan.old_authority_namespace_device) +
           "\n"
           "authority_namespace_inode=" +
           std::to_string(plan.old_authority_namespace_inode) +
           "\n"
           "authority_identity_verified=1\n";
}

[[nodiscard]] auto closure_evidence_is_canonical_and_bound() -> bool {
    const privilege::UpgradePlan plan = closure_plan();
    const std::string plan_sha256(64U, 'a');
    const std::string evidence = canonical_closure_evidence(plan, plan_sha256);
    std::string reordered = evidence;
    const std::size_t kind = reordered.find("kind=legacy_closure\n");
    reordered.erase(kind, std::string("kind=legacy_closure\n").size());
    reordered.append("kind=legacy_closure\n");
    std::string false_death = evidence;
    false_death.replace(false_death.find("broker_pidfd_dead=1"),
                        std::string("broker_pidfd_dead=1").size(), "broker_pidfd_dead=0");
    std::string substituted_authority = evidence;
    substituted_authority.replace(substituted_authority.find("authority_bus_owner=:1.7"),
                                  std::string("authority_bus_owner=:1.7").size(),
                                  "authority_bus_owner=:1.8");
    std::string zero_lock = evidence;
    zero_lock.replace(zero_lock.find("outcome_lock_device=14"),
                      std::string("outcome_lock_device=14").size(), "outcome_lock_device=0");
    return check(
        privilege::LegacyClosureEvidence::validate_encoded(evidence, plan, plan_sha256)
                .has_value() &&
            !privilege::LegacyClosureEvidence::validate_encoded(reordered, plan, plan_sha256)
                 .has_value() &&
            !privilege::LegacyClosureEvidence::validate_encoded(false_death, plan, plan_sha256)
                 .has_value() &&
            !privilege::LegacyClosureEvidence::validate_encoded(substituted_authority, plan,
                                                                plan_sha256)
                 .has_value() &&
            !privilege::LegacyClosureEvidence::validate_encoded(zero_lock, plan, plan_sha256)
                 .has_value(),
        "closure evidence is canonical, plan-bound, and cannot substitute authority or omit "
        "the original outcome lock");
}

// A receipt-verified complete advance may leave independent document publication mid-copy. Each
// role must still match either the pinned old digest or the verified target manifest digest.
[[nodiscard]] auto publication_binding_allows_only_verified_known_bytes() -> bool {
    const privilege::UpgradePlan plan = closure_plan();
    privilege::LegacyRuntimePublicationBindings mixed{
        .root_policy = privilege::LegacyRuntimeDocumentSource::verified_target,
        .public_enrollment = privilege::LegacyRuntimeDocumentSource::original,
        .profile_image = privilege::LegacyRuntimeDocumentSource::verified_target,
        .completed_advance_chain_verified = true,
        .target_root_policy_sha256 = std::string(64U, '4'),
        .target_public_enrollment_sha256 = std::string(64U, '5'),
        .target_profile_image_sha256 = std::string(64U, '6'),
    };
    const bool mixed_known = privilege::LegacyRuntimeTestAccess::publication_matches(
        plan, mixed, mixed.target_root_policy_sha256, plan.old_public_sha256,
        mixed.target_profile_image_sha256);
    const bool unknown_rejected = !privilege::LegacyRuntimeTestAccess::publication_matches(
        plan, mixed, std::string(64U, '7'), plan.old_public_sha256,
        mixed.target_profile_image_sha256);
    mixed.completed_advance_chain_verified = false;
    const bool unverified_target_rejected =
        !privilege::LegacyRuntimeTestAccess::publication_matches(
            plan, mixed, mixed.target_root_policy_sha256, plan.old_public_sha256,
            mixed.target_profile_image_sha256);
    return check(mixed_known && unknown_rejected && unverified_target_rejected,
                 "only receipt-verified old or target publication bytes can resume legacy proof");
}

// This fails if a positive committed count, an open scope, or a malformed PMNA
// packet reaches a systemd stop. The production mutation it catches is
// accepting any non-exact closure reply.
[[nodiscard]] auto closure_refuses_before_retirement() -> bool {
    privilege::LegacyRuntimeTestBackend backend;
    backend.maintenance_reply = pmna(1U, 1U, 1U);
    const auto blocked_for_work = privilege::LegacyRuntimeTestAccess::close(backend);
    backend.maintenance_reply = pmna(1U, 0U, 0U);
    const auto blocked_for_open_scope = privilege::LegacyRuntimeTestAccess::close(backend);
    backend.maintenance_reply = pmna(1U, 1U, 0U);
    backend.maintenance_reply.push_back(std::byte{});
    const auto blocked_for_trailing_byte = privilege::LegacyRuntimeTestAccess::close(backend);
    return check(!blocked_for_work.has_value() && !blocked_for_open_scope.has_value() &&
                     !blocked_for_trailing_byte.has_value() && backend.maintenance_requests == 3U &&
                     backend.broker_stop_calls == 0U && backend.seat_stop_calls == 0U &&
                     backend.epoch_advances == 0U,
                 "PMNA closure is exact and positive work is never stopped");
}

// This fails if retirement succeeds without retaining the exact old pidfds,
// emptying both managed units/cgroups, removing the listener, and reopening the
// same terminal-only OutcomeStore lock.
[[nodiscard]] auto idle_closure_requires_complete_retirement_proof() -> bool {
    privilege::LegacyRuntimeTestBackend backend;
    backend.maintenance_reply = pmna(1U, 1U, 0U);
    const auto closed = privilege::LegacyRuntimeTestAccess::close(backend);
    return check(closed.has_value() && backend.maintenance_requests == 1U &&
                     backend.broker_stop_calls == 1U && backend.seat_stop_calls == 1U &&
                     backend.pidfd_dead_checks == 2U && backend.cgroup_checks == 1U &&
                     backend.listener_checks == 1U && backend.outcome_lock_checks == 1U &&
                     backend.outcome_checks == 1U && backend.epoch_advances == 0U,
                 "legacy closure proves exact retirement without advancing an epoch");
}

// This fails if a post-stop observation is silently treated as proof. The
// production mutations it catches are accepting a surviving pidfd, listener,
// cgroup, or a different/unresolved outcome lock.
[[nodiscard]] auto post_stop_proofs_each_refuse() -> bool {
    using Member = bool privilege::LegacyRuntimeTestBackend::*;
    constexpr std::array<Member, 6U> required{
        &privilege::LegacyRuntimeTestBackend::broker_pidfd_dead,
        &privilege::LegacyRuntimeTestBackend::seat_pidfd_dead,
        &privilege::LegacyRuntimeTestBackend::cgroups_empty,
        &privilege::LegacyRuntimeTestBackend::listener_absent,
        &privilege::LegacyRuntimeTestBackend::outcome_lock_matches,
        &privilege::LegacyRuntimeTestBackend::outcomes_terminal,
    };
    for (const Member member : required) {
        privilege::LegacyRuntimeTestBackend backend;
        backend.maintenance_reply = pmna(1U, 1U, 0U);
        backend.*member = false;
        if (privilege::LegacyRuntimeTestAccess::close(backend).has_value() ||
            backend.epoch_advances != 0U) {
            return check(false, "every post-stop legacy proof refuses when absent");
        }
    }
    return true;
}

// This fails if a stale, rebooted, or policy-substituted plan can ask the old
// Broker to close. The production mutation it catches is omitting any current
// plan-fence measurement before PMNT.
[[nodiscard]] auto plan_fence_refuses_before_pmnt() -> bool {
    using Member = bool privilege::LegacyRuntimeTestBackend::*;
    constexpr std::array<Member, 6U> required{
        &privilege::LegacyRuntimeTestBackend::boot_matches_plan,
        &privilege::LegacyRuntimeTestBackend::epoch_matches_plan,
        &privilege::LegacyRuntimeTestBackend::policy_digest_matches_plan,
        &privilege::LegacyRuntimeTestBackend::public_digest_matches_plan,
        &privilege::LegacyRuntimeTestBackend::profile_digest_matches_plan,
        &privilege::LegacyRuntimeTestBackend::profile_image_aliases_measured,
    };
    for (const Member member : required) {
        privilege::LegacyRuntimeTestBackend backend;
        backend.maintenance_reply = pmna(1U, 1U, 0U);
        backend.*member = false;
        if (privilege::LegacyRuntimeTestAccess::close(backend).has_value() ||
            backend.maintenance_requests != 0U || backend.broker_mask_calls != 0U ||
            backend.seat_mask_calls != 0U) {
            return check(false, "stale plan fence refuses before PMNT or masking");
        }
    }
    return true;
}

// The uninstalled kernel-measurement seam models immutable profile aliases. A
// valid measured image may have cache and live links, but an unmeasured or
// excessive alias count must fail before it sends PMNT.
[[nodiscard]] auto measured_profile_aliases_are_accepted_only_after_validation() -> bool {
    privilege::LegacyRuntimeTestBackend rejected;
    rejected.maintenance_reply = pmna(1U, 1U, 0U);
    rejected.profile_image_aliases_measured = false;
    const auto rejected_close = privilege::LegacyRuntimeTestAccess::close(rejected);

    privilege::LegacyRuntimeTestBackend accepted;
    accepted.maintenance_reply = pmna(1U, 1U, 0U);
    accepted.profile_image_aliases_measured = true;
    const auto accepted_close = privilege::LegacyRuntimeTestAccess::close(accepted);
    return check(!rejected_close.has_value() && rejected.maintenance_requests == 0U &&
                     accepted_close.has_value() && accepted.maintenance_requests == 1U,
                 "only measured immutable profile aliases can pass the pre-PMNT fence");
}

// This fails if an old service can restart, or an uncaptured child/scope can
// survive, while legacy retirement succeeds.
[[nodiscard]] auto retirement_masks_and_pins_every_old_descendant() -> bool {
    using Member = bool privilege::LegacyRuntimeTestBackend::*;
    constexpr std::array<Member, 8U> required{
        &privilege::LegacyRuntimeTestBackend::broker_mask_absent,
        &privilege::LegacyRuntimeTestBackend::seat_mask_absent,
        &privilege::LegacyRuntimeTestBackend::broker_mask_metadata_matches,
        &privilege::LegacyRuntimeTestBackend::seat_mask_metadata_matches,
        &privilege::LegacyRuntimeTestBackend::broker_descendants_pinned,
        &privilege::LegacyRuntimeTestBackend::seat_descendants_pinned,
        &privilege::LegacyRuntimeTestBackend::managed_scopes_pinned,
        &privilege::LegacyRuntimeTestBackend::managed_scopes_dead,
    };
    for (const Member member : required) {
        privilege::LegacyRuntimeTestBackend backend;
        backend.maintenance_reply = pmna(1U, 1U, 0U);
        backend.*member = false;
        if (privilege::LegacyRuntimeTestAccess::close(backend).has_value()) {
            return check(false, "restart masks and descendant proofs are required");
        }
    }
    privilege::LegacyRuntimeTestBackend complete;
    complete.maintenance_reply = pmna(1U, 1U, 0U);
    const auto closed = privilege::LegacyRuntimeTestAccess::close(complete);
    return check(closed.has_value() && complete.broker_mask_calls == 1U &&
                     complete.seat_mask_calls == 1U && complete.descendant_pin_checks == 3U,
                 "retirement masks both units and pins every old descendant");
}

} // namespace

auto main() -> int {
    return closure_refuses_before_retirement() && closure_evidence_is_canonical_and_bound() &&
                   publication_binding_allows_only_verified_known_bytes() &&
                   idle_closure_requires_complete_retirement_proof() &&
                   post_stop_proofs_each_refuse() && plan_fence_refuses_before_pmnt() &&
                   measured_profile_aliases_are_accepted_only_after_validation() &&
                   retirement_masks_and_pins_every_old_descendant()
               ? 0
               : 1;
}
