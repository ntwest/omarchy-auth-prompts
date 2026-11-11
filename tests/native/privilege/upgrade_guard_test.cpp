#include "activation_transaction.hpp"
#include "current_policy_witness.hpp"
#include "types.hpp"
#include "upgrade_guard.hpp"
#include "upgrade_records.hpp"

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const char *const name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

// This fails if a positive count, a changed pidfd/boot/executable, an occupied
// cgroup, or a different OutcomeStore lock lets a mutating transition reach
// publication.
[[nodiscard]] auto mutating_transitions_require_complete_cold_proof() -> bool {
    privilege::UpgradeGuardTestBackend backend;
    const auto blocked_for_work = privilege::UpgradeGuardTestAccess::close_legacy(backend);
    backend.active_committed_jobs = 0U;
    backend.pidfd_matches = false;
    const auto blocked_for_pidfd = privilege::UpgradeGuardTestAccess::close_legacy(backend);
    backend.pidfd_matches = true;
    backend.cgroups_empty = false;
    const auto blocked_for_cgroup = privilege::UpgradeGuardTestAccess::close_legacy(backend);
    backend.cgroups_empty = true;
    backend.outcome_lock_matches = false;
    const auto blocked_for_lock = privilege::UpgradeGuardTestAccess::close_legacy(backend);
    return check(!blocked_for_work.has_value() && !blocked_for_pidfd.has_value() &&
                     !blocked_for_cgroup.has_value() && !blocked_for_lock.has_value() &&
                     backend.publication_attempts == 0U,
                 "legacy closure refuses incomplete cold proof without publication");
}

// This fails if a cold adoption initializes a ledger without a distinct legacy
// proof, or if reconciliation treats an ambiguous acknowledgement as safe for a
// mutation.
[[nodiscard]] auto adoption_and_reconciliation_refuse_ambiguous_authority() -> bool {
    privilege::UpgradeGuardTestBackend backend;
    backend.active_committed_jobs = 0U;
    backend.legacy_closure_proved = false;
    const auto blocked_adoption = privilege::UpgradeGuardTestAccess::cold_adopt(backend);
    backend.legacy_closure_proved = true;
    backend.acknowledgement = privilege::GuardReconciliation::prepared;
    const auto blocked_reconciliation =
        privilege::UpgradeGuardTestAccess::reconcile_for_mutation(backend);
    return check(!blocked_adoption.has_value() && !blocked_reconciliation.has_value() &&
                     backend.ledger_initializations == 0U && backend.publication_attempts == 0U,
                 "adoption and mutation refuse missing proof or ambiguous "
                 "acknowledgement");
}

// This fails if an epoch transition can be claimed without a closed runtime,
// exactly one maintenance transition, and a fresh post-transition fence.
[[nodiscard]] auto advance_requires_a_closed_runtime_and_one_epoch_step() -> bool {
    privilege::UpgradeGuardTestBackend backend;
    backend.active_committed_jobs = 0U;
    backend.legacy_closure_proved = true;
    backend.acknowledgement = privilege::GuardReconciliation::old_closed;
    backend.before_epoch = 41U;
    backend.after_epoch = 41U;
    const auto blocked_without_close = privilege::UpgradeGuardTestAccess::advance(backend);
    backend.close_receipt_proved = true;
    const auto advanced = privilege::UpgradeGuardTestAccess::advance(backend);
    const auto duplicate = privilege::UpgradeGuardTestAccess::advance(backend);
    return check(!blocked_without_close.has_value() && advanced.has_value() &&
                     !duplicate.has_value() && backend.maintenance_transitions == 1U &&
                     backend.before_epoch == 41U && backend.after_epoch == 42U,
                 "advance requires close proof and performs exactly one epoch transition");
}

// This fails if a legacy cold adoption initializes a modern ledger without the
// entire receipt chain, dead old authority/helpers, and the original terminal
// outcome proof; or if a modern retirement skips its audited fence.
[[nodiscard]] auto cold_and_retirement_require_their_distinct_native_proofs() -> bool {
    privilege::UpgradeGuardTestBackend backend;
    backend.active_committed_jobs = 0U;
    backend.legacy_closure_proved = true;
    backend.close_receipt_proved = true;
    backend.acknowledgement = privilege::GuardReconciliation::old_closed;
    backend.before_epoch = 7U;
    backend.after_epoch = 8U;
    backend.required_advance_receipts = 1U;
    const auto blocked_cold = privilege::UpgradeGuardTestAccess::cold_adopt(backend);
    backend.contiguous_advance_receipts = 1U;
    backend.old_authority_retired = true;
    backend.old_helpers_retired = true;
    const auto adopted = privilege::UpgradeGuardTestAccess::cold_adopt(backend);
    backend.modern_settlement_proved = false;
    const auto blocked_retire = privilege::UpgradeGuardTestAccess::retire(backend);
    backend.modern_settlement_proved = true;
    const auto retired = privilege::UpgradeGuardTestAccess::retire(backend);
    return check(!blocked_cold.has_value() && adopted.has_value() && !blocked_retire.has_value() &&
                     retired.has_value() && backend.ledger_initializations == 1U &&
                     backend.historical_retirements == 1U,
                 "cold adoption and retirement require separate complete native proofs");
}

// Immutable image metadata permits retained cache/live/backup aliases. Kernel
// fs-verity measurement remains mandatory in the production path verifier.
[[nodiscard]] auto image_metadata_allows_aliases_only_with_safe_metadata() -> bool {
    using Access = privilege::UpgradeGuardTestAccess;
    return check(Access::image_metadata_is_safe(1U, 1, true, false, true) &&
                     Access::image_metadata_is_safe(2U, 67'108'864, true, false, true) &&
                     Access::image_metadata_is_safe(17U, 4096, true, false, true) &&
                     !Access::image_metadata_is_safe(0U, 4096, true, false, true) &&
                     !Access::image_metadata_is_safe(3U, 0, true, false, true) &&
                     !Access::image_metadata_is_safe(3U, 67'108'865, true, false, true) &&
                     !Access::image_metadata_is_safe(3U, 4096, false, false, true) &&
                     !Access::image_metadata_is_safe(3U, 4096, true, true, true) &&
                     !Access::image_metadata_is_safe(3U, 4096, true, false, false),
                 "image metadata permits positive alias counts and rejects unsafe files");
}

[[nodiscard]] auto make_reconciliation_fixture() -> privilege::GuardReconciliationTestFixture {
    privilege::GuardReconciliationTestFixture fixture;
    auto &plan = fixture.plan;
    plan.candidate_sha256 = std::string(64U, 'a');
    plan.legacy_inventory_sha256 = std::string(64U, 'b');
    plan.boot_sha256 = std::string(64U, 'c');
    plan.nonce = std::string(64U, 'b');
    plan.old_policy_sha256 = std::string(64U, 'd');
    plan.old_public_sha256 = std::string(64U, 'e');
    plan.old_profile_sha256 = std::string(64U, 'f');
    plan.old_epoch = 7U;
    plan.target_generation = 9U;
    plan.identity_manifest_sha256 = std::string(64U, 'a');
    plan.backup_manifest_sha256 = std::string(64U, 'b');
    plan.old_broker_pid = 123;
    plan.old_broker_start = 100U;
    plan.old_authority_pid = 456;
    plan.old_authority_start = 101U;
    plan.old_authority_bus_owner = ":1.2";
    plan.old_authority_namespace_device = 1U;
    plan.old_authority_namespace_inode = 2U;
    fixture.target_manifest = "version=1\nmachine=main\ntarget_generation=9\n";
    const auto artifact = [&](const std::string_view role, const char value) {
        fixture.target_manifest +=
            "artifact=" + std::string{role} + "|" + std::string(64U, value) + "\n";
    };
    artifact("administrator_enrollment", '4');
    artifact("policy_enrollment", '4');
    artifact("policy_image", '3');
    artifact("policy_manifest", '4');
    artifact("policy_review", '4');
    artifact("public_enrollment", '2');
    artifact("root_policy", '1');
    artifact("seat_inbox_configuration", '4');
    fixture.target_manifest +=
        "user_release=abcdef0\nuser_release_manifest_sha256=" + std::string(64U, '4') + "\n";
    plan.target_manifest_sha256 = privilege::sha256_hex(fixture.target_manifest);
    fixture.request.operation = privilege::GuardOperation::reconcile;
    fixture.request.candidate_sha256 = plan.candidate_sha256;
    fixture.request.plan_sha256 =
        privilege::sha256_hex(privilege::encode_upgrade_plan(plan).value_or(""));
    fixture.epoch = plan.old_epoch;
    fixture.live_policy_sha256 = plan.old_policy_sha256;
    fixture.live_public_sha256 = plan.old_public_sha256;
    fixture.live_image_sha256 = plan.old_profile_sha256;
    return fixture;
}

auto add_reconciliation_record(privilege::GuardReconciliationTestFixture &fixture,
                               const privilege::GuardOperation operation,
                               const std::uint64_t before, const std::uint64_t after,
                               const privilege::GuardProofKind proof, const std::string &evidence)
    -> void {
    const privilege::GuardReceipt receipt{
        .operation = operation,
        .machine = fixture.plan.machine,
        .plan_sha256 = fixture.request.plan_sha256,
        .candidate_sha256 = fixture.plan.candidate_sha256,
        .nonce = fixture.plan.nonce,
        .boot_sha256 = fixture.plan.boot_sha256,
        .before_epoch = before,
        .after_epoch = after,
        .policy_generation = 7U,
        .proof_kind = proof,
        .reconciliation = privilege::GuardReconciliation::not_applicable,
        .active_committed_jobs = 0U,
        .evidence_sha256 = privilege::sha256_hex(evidence),
    };
    const auto encoded = privilege::encode_guard_receipt(receipt).value_or("");
    fixture.records.push_back({privilege::sha256_hex(encoded), encoded, evidence});
}

auto add_advance_record(privilege::GuardReconciliationTestFixture &fixture,
                        const std::uint64_t before, const bool retired = true) -> void {
    const std::string evidence = "kind=epoch_transition\nbefore_epoch=" + std::to_string(before) +
                                 "\nafter_epoch=" + std::to_string(before + 1U) +
                                 "\nold_authority_pidfd_dead=" + (retired ? "1\n" : "0\n");
    add_reconciliation_record(fixture, privilege::GuardOperation::advance, before, before + 1U,
                              privilege::GuardProofKind::epoch_transition, evidence);
}

[[nodiscard]] auto encoded_transaction(const bool target, const bool pending = false,
                                       const bool changed_authority = false) -> std::string {
    privilege::CurrentPolicyWitness witness;
    witness.profile.value = privilege::Bytes(64U, std::byte{0xaa});
    witness.profile_epoch = target ? 9U : 7U;
    witness.authority_instance_generation = witness.profile_epoch;
    witness.root_policy_generation = witness.profile_epoch;
    witness.boot.value = privilege::Bytes(32U, std::byte{0xcc});
    witness.root_policy_digest = privilege::Bytes(32U, target ? std::byte{0x11} : std::byte{0xdd});
    witness.public_enrollment_digest =
        privilege::Bytes(32U, target ? std::byte{0x22} : std::byte{0xee});
    witness.authority_record_digest =
        privilege::Bytes(32U, changed_authority ? std::byte{0xab} : std::byte{0xaa});
    return privilege::encode_activation_transaction(
               {
                   pending ? privilege::ActivationTransactionState::pending
                           : privilege::ActivationTransactionState::acknowledged,
                   witness,
               })
        .value_or("");
}

[[nodiscard]] auto encoded_witness(const bool target, const bool changed_authority = false)
    -> std::string {
    const auto transaction = privilege::parse_activation_transaction(
        encoded_transaction(target, false, changed_authority));
    return transaction.has_value()
               ? privilege::encode_current_policy_witness(transaction->witness).value_or("")
               : "";
}

[[nodiscard]] auto is_closed(privilege::GuardReconciliationTestFixture &fixture) -> bool {
    const auto result = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    return result.has_value() && *result == privilege::GuardReconciliation::old_closed;
}

// Fails if production dispatch repins the nonzero original authority after a
// published advance, or skips the complete advance chain before a
// post-retirement reproof and cold adoption resume.
[[nodiscard]] auto legacy_reconciliation_dispatch_follows_published_retirement_chain() -> bool {
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::legacy_closure,
                              "fixture=legacy_kernel_closure\n");
    const bool closed_before = is_closed(fixture) && fixture.pre_retirement_reproofs == 1U;
    add_advance_record(fixture, 7U);
    fixture.epoch = 8U;
    fixture.old_authority_alive = false;
    const bool advanced = is_closed(fixture) && fixture.post_retirement_reproofs == 1U;
    add_advance_record(fixture, 8U);
    fixture.epoch = 9U;
    const bool cold_ready = is_closed(fixture) && fixture.post_retirement_reproofs == 2U;
    add_reconciliation_record(fixture, privilege::GuardOperation::cold, 9U, 9U,
                              privilege::GuardProofKind::legacy_adoption,
                              "kind=legacy_adoption\nactive_committed_jobs=0\n");
    fixture.live_public_sha256 = std::string(64U, '2');
    const bool partial_publication = is_closed(fixture);
    fixture.live_policy_sha256 = std::string(64U, '1');
    fixture.live_image_sha256 = std::string(64U, '3');
    return check(closed_before && advanced && cold_ready && partial_publication &&
                     is_closed(fixture),
                 "legacy production reconciliation selects retired reproof only "
                 "after the published chain");
}

// A later epoch has no live original authority to pin. It must instead accept only the
// immutable earlier advance receipt, then reprove the current retired authority.
[[nodiscard]] auto multiple_advances_continue_after_original_authority_retirement() -> bool {
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::legacy_closure,
                              "fixture=legacy_kernel_closure\n");
    add_advance_record(fixture, 7U);
    fixture.epoch = 8U;
    fixture.old_authority_alive = false;
    const bool first_advance = is_closed(fixture) && fixture.post_retirement_reproofs == 1U;
    add_advance_record(fixture, 8U);
    fixture.epoch = 9U;
    const bool second_advance = is_closed(fixture) && fixture.post_retirement_reproofs == 2U;
    return check(first_advance && second_advance,
                 "a later advance follows the verified retirement receipt instead of repinning "
                 "the original authority");
}

[[nodiscard]] auto reconciliation_dispatch_rejects_missing_or_corrupt_retirement_proof() -> bool {
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::legacy_closure,
                              "fixture=legacy_kernel_closure\n");
    fixture.epoch = 8U;
    fixture.old_authority_alive = false;
    const bool missing = !is_closed(fixture) && fixture.post_retirement_reproofs == 0U;
    add_advance_record(fixture, 7U, false);
    const bool no_death_proof = !is_closed(fixture) && fixture.post_retirement_reproofs == 0U;
    fixture.records.pop_back();
    add_advance_record(fixture, 7U);
    fixture.records.back().receipt_sha256[0U] =
        fixture.records.back().receipt_sha256[0U] == '0' ? '1' : '0';
    const bool wrong_receipt_hash = !is_closed(fixture);
    fixture.records.pop_back();
    add_advance_record(fixture, 7U);
    fixture.records.back().evidence += "changed\n";
    const bool wrong_evidence_hash = !is_closed(fixture);
    return check(missing && no_death_proof && wrong_receipt_hash && wrong_evidence_hash,
                 "missing PID, missing retirement proof and corrupt immutable "
                 "records never prove closure");
}

// old_active is deliberately only permission to obtain fresh native closure. A
// retained old ACK may precede the current closed epoch and need not still
// describe an enabled authority.
[[nodiscard]] auto old_acknowledgement_at_a_lagging_fence_requires_fresh_close() -> bool {
    auto fixture = make_reconciliation_fixture();
    auto transaction = privilege::parse_activation_transaction(encoded_transaction(false));
    if (!transaction.has_value()) {
        return check(false, "old ACK fixture parses");
    }
    transaction->witness.profile_epoch = 6U;
    transaction->witness.authority_instance_generation = 6U;
    transaction->witness.root_policy_generation = 6U;
    fixture.transaction = privilege::encode_activation_transaction(*transaction).value_or("");
    const auto result = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    return check(result.has_value() && *result == privilege::GuardReconciliation::old_active,
                 "lagging old ACK with original documents permits only obtaining "
                 "fresh native closure");
}

[[nodiscard]] auto modern_reconciliation_dispatch_distinguishes_old_and_target_acknowledgements()
    -> bool {
    auto fixture = make_reconciliation_fixture();
    fixture.transaction = encoded_transaction(false);
    fixture.active_witness = encoded_witness(false);
    const auto active = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::modern_settlement,
                              "kind=modern_settlement\nactive_committed_jobs=0\n");
    fixture.active_witness.reset();
    const bool after_close = is_closed(fixture) && fixture.modern_reproofs == 1U;
    add_advance_record(fixture, 7U);
    add_advance_record(fixture, 8U);
    fixture.epoch = 9U;
    add_reconciliation_record(fixture, privilege::GuardOperation::retire, 9U, 9U,
                              privilege::GuardProofKind::historical_retirement,
                              "kind=historical_retirement\nactive_committed_jobs=0\n");
    fixture.live_policy_sha256 = std::string(64U, '1');
    const bool partial = is_closed(fixture);
    fixture.live_public_sha256 = std::string(64U, '2');
    fixture.live_image_sha256 = std::string(64U, '3');
    const bool published = is_closed(fixture);
    fixture.transaction = encoded_transaction(true);
    fixture.active_witness = encoded_witness(true);
    const auto acknowledged = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    fixture.transaction = encoded_transaction(true, false, true);
    const auto substituted = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    return check(active.has_value() && *active == privilege::GuardReconciliation::old_active &&
                     after_close && partial && published && acknowledged.has_value() &&
                     *acknowledged == privilege::GuardReconciliation::acknowledged &&
                     !substituted.has_value(),
                 "modern production dispatch rechecks closure under old ACK and requires "
                 "exact "
                 "target ACK witness");
}

[[nodiscard]] auto
reconciliation_dispatch_requires_owned_masks_outcomes_and_authorized_publication() -> bool {
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::legacy_closure,
                              "fixture=legacy_kernel_closure\n");
    add_advance_record(fixture, 7U);
    add_advance_record(fixture, 8U);
    fixture.epoch = 9U;
    fixture.old_authority_alive = false;
    fixture.live_public_sha256 = std::string(64U, '2');
    const bool no_adoption = !is_closed(fixture);
    add_reconciliation_record(fixture, privilege::GuardOperation::cold, 9U, 9U,
                              privilege::GuardProofKind::legacy_adoption,
                              "kind=legacy_adoption\nactive_committed_jobs=0\n");
    fixture.original_masks_owned = false;
    const bool no_masks = !is_closed(fixture);
    fixture.original_masks_owned = true;
    fixture.original_outcome_lock_held = false;
    const bool no_lock = !is_closed(fixture);
    fixture.original_outcome_lock_held = true;
    fixture.live_image_sha256 = std::string(64U, '5');
    const bool unknown_image = !is_closed(fixture);
    fixture.live_image_sha256 = fixture.plan.old_profile_sha256;
    fixture.target_manifest += "unknown=field\n";
    return check(no_adoption && no_masks && no_lock && unknown_image && !is_closed(fixture),
                 "partial publication needs adoption, plan-bound target bytes, "
                 "exact owned masks "
                 "and original locked outcomes");
}

[[nodiscard]] auto prepared_reconciliation_dispatch_requires_a_fresh_matching_witness() -> bool {
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::modern_settlement,
                              "kind=modern_settlement\nactive_committed_jobs=0\n");
    add_advance_record(fixture, 7U);
    add_advance_record(fixture, 8U);
    add_reconciliation_record(fixture, privilege::GuardOperation::retire, 9U, 9U,
                              privilege::GuardProofKind::historical_retirement,
                              "kind=historical_retirement\nactive_committed_jobs=0\n");
    fixture.epoch = 9U;
    fixture.transaction = encoded_transaction(true, true);
    fixture.published_witness = encoded_witness(true);
    const auto missing = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    fixture.fresh_prepared_witness = encoded_witness(true);
    const auto prepared = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    fixture.prepared_broker_closed = false;
    const auto open = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    fixture.prepared_broker_closed = true;
    auto incomplete = fixture;
    incomplete.records.pop_back();
    const auto missing_receipt = privilege::UpgradeGuardTestAccess::reconcile_dispatch(incomplete);
    fixture.fresh_prepared_witness = encoded_witness(true, true);
    const auto changed = privilege::UpgradeGuardTestAccess::reconcile_dispatch(fixture);
    return check(!missing.has_value() && !open.has_value() && !missing_receipt.has_value() &&
                     prepared.has_value() &&
                     *prepared == privilege::GuardReconciliation::prepared &&
                     !changed.has_value() && fixture.pre_retirement_reproofs == 0U &&
                     fixture.post_retirement_reproofs == 0U,
                 "prepared resume requires fresh complete witness matching and "
                 "never claims old closure");
}

// COLD and RETIRE attest the immutable staged target while the live authority still carries the
// old documents. Its policy generation must be the verified CLOSE generation, which can lag the
// lifecycle epoch after a disabled legacy runtime, while all old document hashes remain exact.
[[nodiscard]] auto historical_transition_producer_binds_the_verified_close_generation() -> bool {
    using Access = privilege::UpgradeGuardTestAccess;
    const auto fixture = make_reconciliation_fixture();
    const auto &plan = fixture.plan;
    return check(
        Access::historical_transition_producer_phase_is_valid(
            plan, plan.boot_sha256, plan.target_generation, plan.old_epoch, plan.old_epoch, true) &&
            Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.target_generation, 1U, 1U, true) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.target_generation, 1U, 2U, true) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.target_generation, 1U, 0U, true) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.target_generation, 1U, plan.old_epoch + 1U, true) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.target_generation, 1U, 1U, false) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, std::string(64U, '0'), plan.target_generation, plan.old_epoch, plan.old_epoch,
                true) &&
            !Access::historical_transition_producer_phase_is_valid(
                plan, plan.boot_sha256, plan.old_epoch, plan.old_epoch, plan.old_epoch, true),
        "historical transition producer requires the verified close generation, exact old "
        "documents, and target epoch");
}

// Cached-pointer repair reuses the production selector. After a completed COLD receipt it permits
// only the exact old or target digest for each live document, including a bounded mixed state.
[[nodiscard]] auto historical_transition_repair_rejects_forged_target_documents() -> bool {
    using Access = privilege::UpgradeGuardTestAccess;
    auto fixture = make_reconciliation_fixture();
    add_reconciliation_record(fixture, privilege::GuardOperation::close, 7U, 7U,
                              privilege::GuardProofKind::legacy_closure,
                              "fixture=legacy_kernel_closure\n");
    add_advance_record(fixture, 7U);
    add_advance_record(fixture, 8U);
    add_reconciliation_record(fixture, privilege::GuardOperation::cold, 9U, 9U,
                              privilege::GuardProofKind::legacy_adoption,
                              "kind=legacy_adoption\nactive_committed_jobs=0\n");
    fixture.epoch = fixture.plan.target_generation;
    fixture.live_policy_sha256 = std::string(64U, '1');
    const bool mixed = Access::historical_transition_repair_publication_is_valid(
        fixture, privilege::GuardProofKind::legacy_closure);
    fixture.live_public_sha256 = std::string(64U, '0');
    const bool forged = Access::historical_transition_repair_publication_is_valid(
        fixture, privilege::GuardProofKind::legacy_closure);
    return check(mixed && !forged,
                 "cached transition repair permits only staged-target or original documents");
}

[[nodiscard]] auto modern_retirement_without_a_cold_pointer_requires_current_strict_proof()
    -> bool {
    using Access = privilege::UpgradeGuardTestAccess;
    return check(
        Access::modern_retire_fence_is_valid(true, true, false, false, false, true, true) &&
            !Access::modern_retire_fence_is_valid(true, true, false, false, false, false, true) &&
            !Access::modern_retire_fence_is_valid(true, true, false, false, false, true, false) &&
            !Access::modern_retire_fence_is_valid(true, true, true, false, false, true, true),
        "a missing released COLD pointer needs current strict proof, while a malformed "
        "present pointer refuses");
}

[[nodiscard]] auto no_owned_authority_still_requires_the_current_stock_authority() -> bool {
    using Access = privilege::UpgradeGuardTestAccess;
    auto fixture = make_reconciliation_fixture();
    auto &plan = fixture.plan;
    plan.old_authority_pid = 0;
    plan.old_authority_start = 0U;
    plan.old_authority_bus_owner = "-";
    plan.old_authority_namespace_device = 0U;
    plan.old_authority_namespace_inode = 0U;
    const bool current_stock =
        Access::no_owned_stock_authority_matches(plan, 481, std::vector<privilege::ProcessId>{481});
    const bool changed_stock =
        Access::no_owned_stock_authority_matches(plan, 481, std::vector<privilege::ProcessId>{482});
    plan.old_authority_pid = 481;
    const bool partial_plan =
        Access::no_owned_stock_authority_matches(plan, 481, std::vector<privilege::ProcessId>{481});
    return check(current_stock && !changed_stock && !partial_plan,
                 "a no-owned-authority plan still binds the verified current stock authority, "
                 "while changed or partial authority state refuses");
}

} // namespace

auto main() -> int {
    return legacy_reconciliation_dispatch_follows_published_retirement_chain() &&
                   multiple_advances_continue_after_original_authority_retirement() &&
                   reconciliation_dispatch_rejects_missing_or_corrupt_retirement_proof() &&
                   old_acknowledgement_at_a_lagging_fence_requires_fresh_close() &&
                   modern_reconciliation_dispatch_distinguishes_old_and_target_acknowledgements() &&
                   reconciliation_dispatch_requires_owned_masks_outcomes_and_authorized_publication() &&
                   prepared_reconciliation_dispatch_requires_a_fresh_matching_witness() &&
                   historical_transition_producer_binds_the_verified_close_generation() &&
                   historical_transition_repair_rejects_forged_target_documents() &&
                   modern_retirement_without_a_cold_pointer_requires_current_strict_proof() &&
                   no_owned_authority_still_requires_the_current_stock_authority() &&
                   image_metadata_allows_aliases_only_with_safe_metadata() &&
                   mutating_transitions_require_complete_cold_proof() &&
                   adoption_and_reconciliation_refuse_ambiguous_authority() &&
                   advance_requires_a_closed_runtime_and_one_epoch_step() &&
                   cold_and_retirement_require_their_distinct_native_proofs() &&
                   check(privilege::UpgradeGuardTestAccess::
                             retained_namespace_matches_current_process_for_test()
                                 .value_or(false),
                         "retained namespace descriptor identifies the current "
                         "namespace") &&
                   check(privilege::UpgradeGuardTestAccess::
                             receipt_factory_accepts_close_and_lagging_advance(),
                         "published receipt factory accepts canonical close and "
                         "lagging advance")
               ? 0
               : 1;
}
