#include "upgrade_records.hpp"

#include <algorithm>
#include <array>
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

[[nodiscard]] auto hex(const char digit) -> std::string {
    std::string value;
    value.assign(64U, digit);
    return value;
}

[[nodiscard]] auto plan() -> privilege::UpgradePlan {
    return {
        .machine = privilege::UpgradeMachine::main,
        .candidate_sha256 = hex('a'),
        .legacy_inventory_sha256 = hex('b'),
        .boot_sha256 = hex('c'),
        .nonce = hex('d'),
        .old_policy_sha256 = hex('e'),
        .old_public_sha256 = hex('f'),
        .old_profile_sha256 = hex('1'),
        .old_epoch = 7U,
        .target_generation = 9U,
        .identity_manifest_sha256 = hex('2'),
        .backup_manifest_sha256 = hex('3'),
        .target_manifest_sha256 = hex('4'),
        .old_broker_pid = 123,
        .old_broker_start = 456U,
        .old_seat_pid = 0,
        .old_seat_start = 0U,
        .old_authority_pid = 321,
        .old_authority_start = 654U,
        .old_authority_bus_owner = ":1.42",
        .old_authority_namespace_device = 10U,
        .old_authority_namespace_inode = 11U,
    };
}

[[nodiscard]] auto receipt() -> privilege::GuardReceipt {
    return {
        .operation = privilege::GuardOperation::reconcile,
        .machine = privilege::UpgradeMachine::main,
        .plan_sha256 = hex('4'),
        .candidate_sha256 = hex('a'),
        .nonce = hex('d'),
        .boot_sha256 = hex('c'),
        .before_epoch = 7U,
        .after_epoch = 7U,
        .policy_generation = 7U,
        .proof_kind = privilege::GuardProofKind::reconciliation,
        .reconciliation = privilege::GuardReconciliation::old_closed,
        .active_committed_jobs = 1U,
        .evidence_sha256 = hex('5'),
    };
}

// This fails if ordered parsing accepts a duplicate, a reordered field, a
// missing final newline, or an authority binding that is only syntactically
// similar to a D-Bus unique name.
[[nodiscard]] auto parses_only_a_complete_canonical_plan() -> bool {
    const auto encoded = privilege::encode_upgrade_plan(plan());
    if (!encoded.has_value()) {
        return false;
    }
    const auto parsed = privilege::parse_upgrade_plan(*encoded);
    const std::array<std::string, 5U> rejected{
        *encoded + "extra=x\n",
        std::string{"version=1\nmachine=main\n"} + "machine=main\n" +
            encoded->substr(std::string_view{"version=1\nmachine=main\n"}.size()),
        std::string{"version=1\nmachine=main\ncandidate_sha256="} + hex('A') + "\n" +
            encoded->substr(encoded->find("legacy_inventory_sha256=")),
        encoded->substr(0U, encoded->size() - 1U),
        std::string{*encoded}.replace(encoded->find("old_authority_bus_owner=:1.42"),
                                      std::string_view{"old_authority_bus_owner=:1.42"}.size(),
                                      "old_authority_bus_owner=:01.42"),
    };
    return check(
        parsed.has_value() && parsed->target_generation == 9U &&
            parsed->old_authority_bus_owner == ":1.42" &&
            std::ranges::all_of(rejected,
                                [](const std::string_view contents) {
                                    return !privilege::parse_upgrade_plan(contents).has_value();
                                }),
        "only the complete canonical plan parses");
}

// This fails if a mutation can create an apparently successful
// close/advance/cold/retire receipt while a committed job remains, or if
// reconciliation accepts an ambiguous classification.
[[nodiscard]] auto validates_receipt_operation_specific_rules() -> bool {
    const auto canonical = privilege::encode_guard_receipt(receipt());
    if (!canonical.has_value()) {
        return false;
    }
    auto mutation = receipt();
    mutation.operation = privilege::GuardOperation::close;
    mutation.proof_kind = privilege::GuardProofKind::modern_settlement;
    mutation.reconciliation = privilege::GuardReconciliation::not_applicable;
    const auto blocked_mutation = privilege::encode_guard_receipt(mutation);
    mutation = receipt();
    mutation.reconciliation = privilege::GuardReconciliation::prepared;
    const auto prepared_reconciliation = privilege::encode_guard_receipt(mutation);
    const auto parsed = privilege::parse_guard_receipt(*canonical);
    return check(parsed.has_value() && parsed->active_committed_jobs == 1U &&
                     !blocked_mutation.has_value() && prepared_reconciliation.has_value(),
                 "only reconciliation can report committed work; mutation "
                 "rechecks prepared state");
}

// This fails if the compatibility path mistakes a captured artifact inventory
// for an approved compatibility profile, or accepts relative/root-substituted
// artifact paths.
[[nodiscard]] auto inventory_capture_remains_non_authorizing() -> bool {
    std::string canonical{"version=1\n"};
    for (const auto &entry : privilege::upgrade_runtime_roles()) {
        canonical += "artifact=" + std::string{entry.role} + "|" + std::string{entry.path} +
                     "|absent|0|0|0000|-\n";
    }
    const auto inventory = privilege::parse_legacy_inventory(canonical);
    const auto first_end = canonical.find('\n', std::string_view{"version=1\n"}.size());
    const std::string missing = "version=1\n" + canonical.substr(first_end + 1U);
    std::string substituted{canonical};
    const auto path_start = substituted.find("/usr/libexec/");
    substituted.replace(path_start, std::string_view{"/usr/libexec/"}.size(), "/tmp/");
    return check(inventory.has_value() &&
                     inventory->artifacts.size() == privilege::upgrade_runtime_roles().size() &&
                     !privilege::parse_legacy_inventory(missing).has_value() &&
                     !privilege::parse_legacy_inventory(substituted).has_value() &&
                     !privilege::parse_legacy_inventory(
                          canonical + "artifact=zz|/tmp/extra|absent|0|0|0000|-\n")
                          .has_value(),
                 "inventory requires every fixed runtime role and exact destination");
}

// This fails if record names no longer bind their exact byte contents. A
// changed implementation would make content-addressed receipt and evidence
// lookup accept a substituted file.
[[nodiscard]] auto hashes_exact_record_bytes() -> bool {
    return check(privilege::sha256_hex("abc") ==
                     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                 "sha256 binds exact record bytes");
}

} // namespace

auto main() -> int {
    return parses_only_a_complete_canonical_plan() &&
                   validates_receipt_operation_specific_rules() &&
                   inventory_capture_remains_non_authorizing() && hashes_exact_record_bytes()
               ? 0
               : 1;
}
