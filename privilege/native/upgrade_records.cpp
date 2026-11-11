#include "upgrade_records.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace omarchy::privilege {
namespace {

// BEGIN fixed runtime catalogue: kept in parity with install-root.py.
constexpr std::array fixed_runtime_catalogue{
    UpgradeRuntimeRole{
        "helper_broker_sign",
        "/usr/libexec/omarchy-privilege/privilege-broker-sign",
    },
    UpgradeRuntimeRole{
        "helper_manifest",
        "/usr/lib/omarchy-privilege/manifest.json",
    },
    UpgradeRuntimeRole{
        "helper_sign",
        "/usr/libexec/omarchy-privilege/privilege-sign",
    },
    UpgradeRuntimeRole{
        "helper_verify",
        "/usr/libexec/omarchy-privilege/privilege-verify",
    },
    UpgradeRuntimeRole{
        "native_activation_begin",
        "/usr/libexec/omarchy-privilege/privilege-activation-transaction-begin",
    },
    UpgradeRuntimeRole{
        "native_admission_handoff",
        "/usr/libexec/omarchy-privilege/privilege-admission-handoff",
    },
    UpgradeRuntimeRole{
        "native_broker",
        "/usr/libexec/omarchy-privilege/privilege-broker",
    },
    UpgradeRuntimeRole{
        "native_invocation_inspector",
        "/usr/libexec/omarchy-privilege/privilege-invocation-inspect",
    },
    UpgradeRuntimeRole{
        "native_maintenance_settle",
        "/usr/libexec/omarchy-privilege/privilege-maintenance-settle",
    },
    UpgradeRuntimeRole{
        "native_policy_checker",
        "/usr/libexec/omarchy-privilege/privilege-policy-check",
    },
    UpgradeRuntimeRole{
        "native_protocol",
        "/usr/share/omarchy-privilege/protocol-v2.json",
    },
    UpgradeRuntimeRole{
        "native_reactivation_quiesce",
        "/usr/libexec/omarchy-privilege/privilege-reactivation-quiesce",
    },
    UpgradeRuntimeRole{
        "native_recovery_client",
        "/usr/bin/privilege-recover",
    },
    UpgradeRuntimeRole{
        "native_recovery_service",
        "/usr/libexec/omarchy-privilege/privilege-recovery-service",
    },
    UpgradeRuntimeRole{
        "native_seat_inbox_controller",
        "/usr/libexec/omarchy-privilege/privilege-seat-inbox-controller",
    },
    UpgradeRuntimeRole{
        "native_seat_inbox_relay",
        "/usr/libexec/omarchy-privilege/privilege-seat-inbox-relay",
    },
    UpgradeRuntimeRole{
        "native_upgrade_guard",
        "/usr/libexec/omarchy-privilege/privilege-upgrade-guard",
    },
    UpgradeRuntimeRole{
        "policy_image_preparer",
        "/usr/libexec/omarchy-privilege/policy-image-preparer",
    },
    UpgradeRuntimeRole{
        "policy_transition",
        "/usr/lib/omarchy-privilege/policy-transition",
    },
    UpgradeRuntimeRole{
        "privilege_popup_reply",
        "/usr/libexec/omarchy-privilege/privilege-popup-reply",
    },
    UpgradeRuntimeRole{
        "privilege_popup_verify",
        "/usr/libexec/omarchy-privilege/privilege-popup-verify",
    },
    UpgradeRuntimeRole{
        "root_boot_guard_unit",
        "/usr/lib/systemd/system/omarchy-privilege-boot-disable.service",
    },
    UpgradeRuntimeRole{
        "root_boot_refresh_unit",
        "/usr/lib/systemd/system/omarchy-privilege-boot-refresh.service",
    },
    UpgradeRuntimeRole{
        "root_broker_control",
        "/usr/libexec/omarchy-privilege/broker-control.py",
    },
    UpgradeRuntimeRole{
        "root_broker_relay",
        "/usr/libexec/omarchy-privilege/privilege-broker-relay",
    },
    UpgradeRuntimeRole{
        "root_broker_unit",
        "/usr/lib/systemd/system/omarchy-privilege-broker.service",
    },
    UpgradeRuntimeRole{
        "root_inbox_approval_helper",
        "/usr/libexec/omarchy-privilege/privilege-inbox-approval",
    },
    UpgradeRuntimeRole{
        "root_lifecycle_executor",
        "/usr/libexec/omarchy-privilege/install-root.py",
    },
    UpgradeRuntimeRole{
        "root_recovery_policy",
        "/usr/share/polkit-1/actions/org.omarchy.privilege.recovery.policy",
    },
    UpgradeRuntimeRole{
        "root_recovery_socket",
        "/usr/lib/systemd/system/omarchy-privilege-recovery.socket",
    },
    UpgradeRuntimeRole{
        "root_recovery_unit",
        "/usr/lib/systemd/system/omarchy-privilege-recovery.service",
    },
    UpgradeRuntimeRole{
        "root_refresh_socket",
        "/usr/lib/systemd/system/omarchy-privilege-refresh.socket",
    },
    UpgradeRuntimeRole{
        "root_refresh_unit",
        "/usr/lib/systemd/system/omarchy-privilege-refresh@.service",
    },
    UpgradeRuntimeRole{
        "root_runtime_lifecycle",
        "/usr/libexec/omarchy-privilege/lifecycle.py",
    },
    UpgradeRuntimeRole{
        "root_scoped_relay",
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay",
    },
    UpgradeRuntimeRole{
        "root_scoped_relay_launch",
        "/usr/libexec/omarchy-privilege/privilege-scoped-relay-launch",
    },
    UpgradeRuntimeRole{
        "root_seat_popup_service",
        "/usr/libexec/omarchy-privilege/privilege-seat-popup-service",
    },
    UpgradeRuntimeRole{
        "root_seat_unit",
        "/usr/lib/systemd/system/omarchy-privilege-seat.service",
    },
    UpgradeRuntimeRole{
        "root_upgrade_coordinator",
        "/usr/libexec/omarchy-privilege/upgrade.py",
    },
};
// END fixed runtime catalogue.

constexpr std::string_view hex_digits{"0123456789abcdef"};
constexpr std::size_t sha256_size{64U};

[[nodiscard]] auto is_lower_hex(const std::string_view value) -> bool {
    return value.size() == sha256_size && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto parse_u64(const std::string_view value, const bool positive)
    -> Result<std::uint64_t> {
    if (value.empty() || (value.size() > 1U && value.front() == '0')) {
        return std::unexpected{Error::invalid_input};
    }
    std::uint64_t result{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), result);
    if (error != std::errc{} || end != value.data() + value.size() || (positive && result == 0U)) {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

[[nodiscard]] auto parse_pid(const std::string_view value, const bool positive)
    -> Result<ProcessId> {
    const auto parsed = parse_u64(value, positive);
    if (!parsed.has_value() || *parsed > 2'147'483'647U) {
        return std::unexpected{Error::invalid_input};
    }
    return static_cast<ProcessId>(*parsed);
}

[[nodiscard]] auto next_value(const std::string_view contents, std::size_t &offset,
                              const std::string_view key) -> Result<std::string_view> {
    if (offset > contents.size() || contents.size() - offset <= key.size() ||
        contents.substr(offset, key.size()) != key || contents[offset + key.size()] != '=') {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t start = offset + key.size() + 1U;
    const std::size_t end = contents.find('\n', start);
    if (end == std::string_view::npos || end == start) {
        return std::unexpected{Error::invalid_input};
    }
    offset = end + 1U;
    return contents.substr(start, end - start);
}

[[nodiscard]] auto machine_name(const UpgradeMachine machine) -> std::string_view {
    return machine == UpgradeMachine::main ? "main" : "laptop";
}

[[nodiscard]] auto parse_machine(const std::string_view value) -> Result<UpgradeMachine> {
    if (value == "main") {
        return UpgradeMachine::main;
    }
    if (value == "laptop") {
        return UpgradeMachine::laptop;
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto operation_name(const GuardOperation operation) -> std::string_view {
    switch (operation) {
    case GuardOperation::inspect:
        return "inspect";
    case GuardOperation::close:
        return "close";
    case GuardOperation::advance:
        return "advance";
    case GuardOperation::cold:
        return "cold";
    case GuardOperation::retire:
        return "retire";
    case GuardOperation::reconcile:
        return "reconcile";
    }
    return {};
}

[[nodiscard]] auto parse_operation(const std::string_view value) -> Result<GuardOperation> {
    constexpr std::array<GuardOperation, 6U> operations{
        GuardOperation::inspect, GuardOperation::close,  GuardOperation::advance,
        GuardOperation::cold,    GuardOperation::retire, GuardOperation::reconcile,
    };
    for (const GuardOperation operation : operations) {
        if (value == operation_name(operation)) {
            return operation;
        }
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto proof_name(const GuardProofKind proof) -> std::string_view {
    switch (proof) {
    case GuardProofKind::inventory:
        return "inventory";
    case GuardProofKind::modern_settlement:
        return "modern_settlement";
    case GuardProofKind::legacy_closure:
        return "legacy_closure";
    case GuardProofKind::epoch_transition:
        return "epoch_transition";
    case GuardProofKind::legacy_adoption:
        return "legacy_adoption";
    case GuardProofKind::historical_retirement:
        return "historical_retirement";
    case GuardProofKind::reconciliation:
        return "reconciliation";
    }
    return {};
}

[[nodiscard]] auto parse_proof(const std::string_view value) -> Result<GuardProofKind> {
    constexpr std::array<GuardProofKind, 7U> proofs{
        GuardProofKind::inventory,       GuardProofKind::modern_settlement,
        GuardProofKind::legacy_closure,  GuardProofKind::epoch_transition,
        GuardProofKind::legacy_adoption, GuardProofKind::historical_retirement,
        GuardProofKind::reconciliation,
    };
    for (const GuardProofKind proof : proofs) {
        if (value == proof_name(proof)) {
            return proof;
        }
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto reconciliation_name(const GuardReconciliation state) -> std::string_view {
    switch (state) {
    case GuardReconciliation::not_applicable:
        return "not_applicable";
    case GuardReconciliation::old_closed:
        return "old_closed";
    case GuardReconciliation::old_active:
        return "old_active";
    case GuardReconciliation::prepared:
        return "prepared";
    case GuardReconciliation::acknowledged:
        return "acknowledged";
    }
    return {};
}

[[nodiscard]] auto parse_reconciliation(const std::string_view value)
    -> Result<GuardReconciliation> {
    constexpr std::array<GuardReconciliation, 5U> states{
        GuardReconciliation::not_applicable, GuardReconciliation::old_closed,
        GuardReconciliation::old_active,     GuardReconciliation::prepared,
        GuardReconciliation::acknowledged,
    };
    for (const GuardReconciliation state : states) {
        if (value == reconciliation_name(state)) {
            return state;
        }
    }
    return std::unexpected{Error::invalid_input};
}

[[nodiscard]] auto valid_bus_owner(const std::string_view value) -> bool {
    if (value == "-") {
        return true;
    }
    if (value.size() > 128U || value.size() < 5U || !value.starts_with(':') ||
        !value.contains('.')) {
        return false;
    }
    const std::size_t dot = value.find('.');
    const std::string_view first = value.substr(1U, dot - 1U);
    const std::string_view second = value.substr(dot + 1U);
    const auto canonical_positive = [](const std::string_view number) {
        return !number.empty() && number.front() >= '1' && number.front() <= '9' &&
               std::ranges::all_of(number, [](const char character) {
                   return character >= '0' && character <= '9';
               });
    };
    const auto canonical_nonnegative = [](const std::string_view number) {
        return number == "0" ||
               (!number.empty() && number.front() >= '1' && number.front() <= '9' &&
                std::ranges::all_of(number, [](const char character) {
                    return character >= '0' && character <= '9';
                }));
    };
    return canonical_positive(first) && canonical_nonnegative(second) &&
           value.find('.', dot + 1U) == std::string_view::npos;
}

[[nodiscard]] auto valid_plan(const UpgradePlan &plan) -> bool {
    const bool absent_authority = plan.old_authority_pid == 0 && plan.old_authority_start == 0U &&
                                  plan.old_authority_bus_owner == "-" &&
                                  plan.old_authority_namespace_device == 0U &&
                                  plan.old_authority_namespace_inode == 0U;
    const bool present_authority =
        plan.old_authority_pid > 0 && plan.old_authority_start != 0U &&
        plan.old_authority_namespace_device != 0U && plan.old_authority_namespace_inode != 0U &&
        plan.old_authority_bus_owner != "-" && valid_bus_owner(plan.old_authority_bus_owner);
    const bool absent_seat = plan.old_seat_pid == 0 && plan.old_seat_start == 0U;
    const bool present_seat = plan.old_seat_pid > 0 && plan.old_seat_start != 0U;
    return is_lower_hex(plan.candidate_sha256) && is_lower_hex(plan.legacy_inventory_sha256) &&
           is_lower_hex(plan.boot_sha256) && is_lower_hex(plan.nonce) &&
           is_lower_hex(plan.old_policy_sha256) && is_lower_hex(plan.old_public_sha256) &&
           is_lower_hex(plan.old_profile_sha256) && is_lower_hex(plan.identity_manifest_sha256) &&
           is_lower_hex(plan.backup_manifest_sha256) && is_lower_hex(plan.target_manifest_sha256) &&
           plan.old_epoch != 0U && plan.old_epoch <= maximum_upgrade_epoch &&
           plan.target_generation > plan.old_epoch &&
           plan.target_generation <= maximum_upgrade_epoch &&
           plan.target_generation - plan.old_epoch <= 16U && plan.old_broker_pid > 0 &&
           plan.old_broker_start != 0U && (absent_seat || present_seat) &&
           (absent_authority || present_authority);
}

[[nodiscard]] auto expected_proof(const GuardOperation operation) -> GuardProofKind {
    switch (operation) {
    case GuardOperation::inspect:
        return GuardProofKind::inventory;
    case GuardOperation::close:
        return GuardProofKind::modern_settlement;
    case GuardOperation::advance:
        return GuardProofKind::epoch_transition;
    case GuardOperation::cold:
        return GuardProofKind::legacy_adoption;
    case GuardOperation::retire:
        return GuardProofKind::historical_retirement;
    case GuardOperation::reconcile:
        return GuardProofKind::reconciliation;
    }
    return GuardProofKind::inventory;
}

[[nodiscard]] auto valid_receipt(const GuardReceipt &receipt) -> bool {
    if (!is_lower_hex(receipt.plan_sha256) || !is_lower_hex(receipt.candidate_sha256) ||
        !is_lower_hex(receipt.nonce) || !is_lower_hex(receipt.boot_sha256) ||
        !is_lower_hex(receipt.evidence_sha256) || receipt.before_epoch == 0U ||
        receipt.after_epoch == 0U || receipt.before_epoch > maximum_upgrade_epoch ||
        receipt.after_epoch > maximum_upgrade_epoch || receipt.policy_generation == 0U ||
        receipt.policy_generation > maximum_upgrade_epoch) {
        return false;
    }
    if (receipt.operation == GuardOperation::reconcile) {
        return receipt.proof_kind == GuardProofKind::reconciliation;
    }
    const bool valid_close_proof = receipt.operation == GuardOperation::close &&
                                   (receipt.proof_kind == GuardProofKind::modern_settlement ||
                                    receipt.proof_kind == GuardProofKind::legacy_closure);
    return (valid_close_proof || receipt.proof_kind == expected_proof(receipt.operation)) &&
           receipt.reconciliation == GuardReconciliation::not_applicable &&
           receipt.active_committed_jobs == 0U;
}

auto append_value(std::string &output, const std::string_view key, const std::string_view value)
    -> void {
    output += key;
    output += '=';
    output += value;
    output += '\n';
}

[[nodiscard]] auto words(std::string_view input) -> std::array<std::uint32_t, 64U> {
    std::array<std::uint32_t, 64U> schedule{};
    for (std::size_t index{}; index < 16U; ++index) {
        const std::size_t offset = index * 4U;
        schedule[index] =
            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset])) << 24U) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 1U])) << 16U) |
            (static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 2U])) << 8U) |
            static_cast<std::uint32_t>(static_cast<unsigned char>(input[offset + 3U]));
    }
    for (std::size_t index{16U}; index < schedule.size(); ++index) {
        const std::uint32_t left = schedule[index - 15U];
        const std::uint32_t right = schedule[index - 2U];
        schedule[index] = std::rotr(left, 7U) ^ std::rotr(left, 18U) ^ (left >> 3U);
        schedule[index] += std::rotr(right, 17U) ^ std::rotr(right, 19U) ^ (right >> 10U);
        schedule[index] += schedule[index - 7U] + schedule[index - 16U];
    }
    return schedule;
}

auto sha256_block(std::array<std::uint32_t, 8U> &state, const std::string_view block) -> void {
    constexpr std::array<std::uint32_t, 64U> constants{
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
        0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
        0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
        0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
        0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
        0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
        0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
        0xc67178f2U,
    };
    const auto schedule = words(block);
    std::uint32_t a = state[0U];
    std::uint32_t b = state[1U];
    std::uint32_t c = state[2U];
    std::uint32_t d = state[3U];
    std::uint32_t e = state[4U];
    std::uint32_t f = state[5U];
    std::uint32_t g = state[6U];
    std::uint32_t h = state[7U];
    for (std::size_t index{}; index < schedule.size(); ++index) {
        const std::uint32_t upper_e = std::rotr(e, 6U) ^ std::rotr(e, 11U) ^ std::rotr(e, 25U);
        const std::uint32_t choice = (e & f) ^ (~e & g);
        const std::uint32_t first = h + upper_e + choice + constants[index] + schedule[index];
        const std::uint32_t upper_a = std::rotr(a, 2U) ^ std::rotr(a, 13U) ^ std::rotr(a, 22U);
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        h = g;
        g = f;
        f = e;
        e = d + first;
        d = c;
        c = b;
        b = a;
        a = first + upper_a + majority;
    }
    state[0U] += a;
    state[1U] += b;
    state[2U] += c;
    state[3U] += d;
    state[4U] += e;
    state[5U] += f;
    state[6U] += g;
    state[7U] += h;
}

} // namespace

auto encode_upgrade_plan(const UpgradePlan &plan) -> Result<std::string> {
    if (!valid_plan(plan)) {
        return std::unexpected{Error::invalid_input};
    }
    std::string output;
    output.reserve(1'900U);
    append_value(output, "version", "1");
    append_value(output, "machine", machine_name(plan.machine));
    append_value(output, "candidate_sha256", plan.candidate_sha256);
    append_value(output, "legacy_inventory_sha256", plan.legacy_inventory_sha256);
    append_value(output, "boot_sha256", plan.boot_sha256);
    append_value(output, "nonce", plan.nonce);
    append_value(output, "old_policy_sha256", plan.old_policy_sha256);
    append_value(output, "old_public_sha256", plan.old_public_sha256);
    append_value(output, "old_profile_sha256", plan.old_profile_sha256);
    append_value(output, "old_epoch", std::to_string(plan.old_epoch));
    append_value(output, "target_generation", std::to_string(plan.target_generation));
    append_value(output, "identity_manifest_sha256", plan.identity_manifest_sha256);
    append_value(output, "backup_manifest_sha256", plan.backup_manifest_sha256);
    append_value(output, "target_manifest_sha256", plan.target_manifest_sha256);
    append_value(output, "old_broker_pid", std::to_string(plan.old_broker_pid));
    append_value(output, "old_broker_start", std::to_string(plan.old_broker_start));
    append_value(output, "old_seat_pid", std::to_string(plan.old_seat_pid));
    append_value(output, "old_seat_start", std::to_string(plan.old_seat_start));
    append_value(output, "old_authority_pid", std::to_string(plan.old_authority_pid));
    append_value(output, "old_authority_start", std::to_string(plan.old_authority_start));
    append_value(output, "old_authority_bus_owner", plan.old_authority_bus_owner);
    append_value(output, "old_authority_namespace_device",
                 std::to_string(plan.old_authority_namespace_device));
    append_value(output, "old_authority_namespace_inode",
                 std::to_string(plan.old_authority_namespace_inode));
    return output;
}

auto parse_upgrade_plan(const std::string_view contents) -> Result<UpgradePlan> {
    if (contents.empty() || contents.size() > maximum_upgrade_record_bytes ||
        !contents.ends_with('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t offset{};
    const auto version = next_value(contents, offset, "version");
    const auto machine = next_value(contents, offset, "machine");
    const auto candidate = next_value(contents, offset, "candidate_sha256");
    const auto inventory = next_value(contents, offset, "legacy_inventory_sha256");
    const auto boot = next_value(contents, offset, "boot_sha256");
    const auto nonce = next_value(contents, offset, "nonce");
    const auto policy = next_value(contents, offset, "old_policy_sha256");
    const auto public_record = next_value(contents, offset, "old_public_sha256");
    const auto profile = next_value(contents, offset, "old_profile_sha256");
    const auto epoch = next_value(contents, offset, "old_epoch");
    const auto target = next_value(contents, offset, "target_generation");
    const auto identities = next_value(contents, offset, "identity_manifest_sha256");
    const auto backup = next_value(contents, offset, "backup_manifest_sha256");
    const auto target_manifest = next_value(contents, offset, "target_manifest_sha256");
    const auto broker_pid = next_value(contents, offset, "old_broker_pid");
    const auto broker_start = next_value(contents, offset, "old_broker_start");
    const auto seat_pid = next_value(contents, offset, "old_seat_pid");
    const auto seat_start = next_value(contents, offset, "old_seat_start");
    const auto authority_pid = next_value(contents, offset, "old_authority_pid");
    const auto authority_start = next_value(contents, offset, "old_authority_start");
    const auto owner = next_value(contents, offset, "old_authority_bus_owner");
    const auto namespace_device = next_value(contents, offset, "old_authority_namespace_device");
    const auto namespace_inode = next_value(contents, offset, "old_authority_namespace_inode");
    if (!version.has_value() || *version != "1" || !machine.has_value() || !candidate.has_value() ||
        !inventory.has_value() || !boot.has_value() || !nonce.has_value() || !policy.has_value() ||
        !public_record.has_value() || !profile.has_value() || !epoch.has_value() ||
        !target.has_value() || !identities.has_value() || !backup.has_value() ||
        !target_manifest.has_value() || !broker_pid.has_value() || !broker_start.has_value() ||
        !seat_pid.has_value() || !seat_start.has_value() || !authority_pid.has_value() ||
        !authority_start.has_value() || !owner.has_value() || !namespace_device.has_value() ||
        !namespace_inode.has_value() || offset != contents.size()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto parsed_machine = parse_machine(*machine);
    const auto parsed_epoch = parse_u64(*epoch, true);
    const auto parsed_target = parse_u64(*target, true);
    const auto parsed_broker_pid = parse_pid(*broker_pid, true);
    const auto parsed_broker_start = parse_u64(*broker_start, true);
    const auto parsed_seat_pid = parse_pid(*seat_pid, false);
    const auto parsed_seat_start = parse_u64(*seat_start, false);
    const auto parsed_authority_pid = parse_pid(*authority_pid, false);
    const auto parsed_authority_start = parse_u64(*authority_start, false);
    const auto parsed_namespace_device = parse_u64(*namespace_device, false);
    const auto parsed_namespace_inode = parse_u64(*namespace_inode, false);
    if (!parsed_machine.has_value() || !parsed_epoch.has_value() || !parsed_target.has_value() ||
        !parsed_broker_pid.has_value() || !parsed_broker_start.has_value() ||
        !parsed_seat_pid.has_value() || !parsed_seat_start.has_value() ||
        !parsed_authority_pid.has_value() || !parsed_authority_start.has_value() ||
        !parsed_namespace_device.has_value() || !parsed_namespace_inode.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    UpgradePlan plan{
        .machine = *parsed_machine,
        .candidate_sha256 = std::string{*candidate},
        .legacy_inventory_sha256 = std::string{*inventory},
        .boot_sha256 = std::string{*boot},
        .nonce = std::string{*nonce},
        .old_policy_sha256 = std::string{*policy},
        .old_public_sha256 = std::string{*public_record},
        .old_profile_sha256 = std::string{*profile},
        .old_epoch = *parsed_epoch,
        .target_generation = *parsed_target,
        .identity_manifest_sha256 = std::string{*identities},
        .backup_manifest_sha256 = std::string{*backup},
        .target_manifest_sha256 = std::string{*target_manifest},
        .old_broker_pid = *parsed_broker_pid,
        .old_broker_start = *parsed_broker_start,
        .old_seat_pid = *parsed_seat_pid,
        .old_seat_start = *parsed_seat_start,
        .old_authority_pid = *parsed_authority_pid,
        .old_authority_start = *parsed_authority_start,
        .old_authority_bus_owner = std::string{*owner},
        .old_authority_namespace_device = *parsed_namespace_device,
        .old_authority_namespace_inode = *parsed_namespace_inode,
    };
    return valid_plan(plan) ? Result<UpgradePlan>{std::move(plan)}
                            : Result<UpgradePlan>{std::unexpected{Error::invalid_input}};
}

auto encode_guard_receipt(const GuardReceipt &receipt) -> Result<std::string> {
    if (!valid_receipt(receipt)) {
        return std::unexpected{Error::invalid_input};
    }
    std::string output;
    output.reserve(1'200U);
    append_value(output, "version", "1");
    append_value(output, "operation", operation_name(receipt.operation));
    append_value(output, "machine", machine_name(receipt.machine));
    append_value(output, "plan_sha256", receipt.plan_sha256);
    append_value(output, "candidate_sha256", receipt.candidate_sha256);
    append_value(output, "nonce", receipt.nonce);
    append_value(output, "boot_sha256", receipt.boot_sha256);
    append_value(output, "before_epoch", std::to_string(receipt.before_epoch));
    append_value(output, "after_epoch", std::to_string(receipt.after_epoch));
    append_value(output, "policy_generation", std::to_string(receipt.policy_generation));
    append_value(output, "proof_kind", proof_name(receipt.proof_kind));
    append_value(output, "reconciliation", reconciliation_name(receipt.reconciliation));
    append_value(output, "active_committed_jobs", std::to_string(receipt.active_committed_jobs));
    append_value(output, "evidence_sha256", receipt.evidence_sha256);
    return output;
}

auto parse_guard_receipt(const std::string_view contents) -> Result<GuardReceipt> {
    if (contents.empty() || contents.size() > maximum_upgrade_record_bytes ||
        !contents.ends_with('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t offset{};
    const auto version = next_value(contents, offset, "version");
    const auto operation = next_value(contents, offset, "operation");
    const auto machine = next_value(contents, offset, "machine");
    const auto plan = next_value(contents, offset, "plan_sha256");
    const auto candidate = next_value(contents, offset, "candidate_sha256");
    const auto nonce = next_value(contents, offset, "nonce");
    const auto boot = next_value(contents, offset, "boot_sha256");
    const auto before = next_value(contents, offset, "before_epoch");
    const auto after = next_value(contents, offset, "after_epoch");
    const auto policy = next_value(contents, offset, "policy_generation");
    const auto proof = next_value(contents, offset, "proof_kind");
    const auto reconciliation = next_value(contents, offset, "reconciliation");
    const auto active = next_value(contents, offset, "active_committed_jobs");
    const auto evidence = next_value(contents, offset, "evidence_sha256");
    if (!version.has_value() || *version != "1" || !operation.has_value() || !machine.has_value() ||
        !plan.has_value() || !candidate.has_value() || !nonce.has_value() || !boot.has_value() ||
        !before.has_value() || !after.has_value() || !policy.has_value() || !proof.has_value() ||
        !reconciliation.has_value() || !active.has_value() || !evidence.has_value() ||
        offset != contents.size()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto parsed_operation = parse_operation(*operation);
    const auto parsed_machine = parse_machine(*machine);
    const auto parsed_before = parse_u64(*before, true);
    const auto parsed_after = parse_u64(*after, true);
    const auto parsed_policy = parse_u64(*policy, true);
    const auto parsed_proof = parse_proof(*proof);
    const auto parsed_reconciliation = parse_reconciliation(*reconciliation);
    const auto parsed_active = parse_u64(*active, false);
    if (!parsed_operation.has_value() || !parsed_machine.has_value() ||
        !parsed_before.has_value() || !parsed_after.has_value() || !parsed_policy.has_value() ||
        !parsed_proof.has_value() || !parsed_reconciliation.has_value() ||
        !parsed_active.has_value() || *parsed_active > std::numeric_limits<std::size_t>::max()) {
        return std::unexpected{Error::invalid_input};
    }
    GuardReceipt receipt{
        .operation = *parsed_operation,
        .machine = *parsed_machine,
        .plan_sha256 = std::string{*plan},
        .candidate_sha256 = std::string{*candidate},
        .nonce = std::string{*nonce},
        .boot_sha256 = std::string{*boot},
        .before_epoch = *parsed_before,
        .after_epoch = *parsed_after,
        .policy_generation = *parsed_policy,
        .proof_kind = *parsed_proof,
        .reconciliation = *parsed_reconciliation,
        .active_committed_jobs = static_cast<std::size_t>(*parsed_active),
        .evidence_sha256 = std::string{*evidence},
    };
    return valid_receipt(receipt) ? Result<GuardReceipt>{std::move(receipt)}
                                  : Result<GuardReceipt>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] static auto split_inventory_fields(const std::string_view line)
    -> Result<std::array<std::string_view, 7U>> {
    std::array<std::string_view, 7U> fields{};
    std::size_t field{};
    std::size_t start{};
    while (field < fields.size()) {
        const std::size_t separator = line.find('|', start);
        fields[field] = line.substr(start, separator == std::string_view::npos ? line.size() - start
                                                                               : separator - start);
        ++field;
        if (separator == std::string_view::npos) {
            break;
        }
        start = separator + 1U;
    }
    return field == fields.size() && line.find('|', start) == std::string_view::npos
               ? Result<std::array<std::string_view, 7U>>{fields}
               : Result<std::array<std::string_view, 7U>>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] static auto parse_inventory_artifact(const std::string_view line,
                                                   const std::string_view previous_role)
    -> Result<LegacyArtifact> {
    const auto fields = split_inventory_fields(line);
    if (!fields.has_value() || (*fields)[0U].empty() || (*fields)[0U] <= previous_role ||
        (*fields)[1U].empty() || !(*fields)[1U].starts_with('/') || (*fields)[1U].contains("//") ||
        (*fields)[1U].contains("/../") || (*fields)[1U].ends_with("/..")) {
        return std::unexpected{Error::invalid_input};
    }
    const auto uid = parse_u64((*fields)[3U], false);
    const auto gid = parse_u64((*fields)[4U], false);
    const bool present = (*fields)[2U] == "present";
    const bool absent = (*fields)[2U] == "absent";
    const bool mode_is_octal = (*fields)[5U].size() == 4U && (*fields)[5U].front() == '0' &&
                               std::ranges::all_of((*fields)[5U], [](const char character) {
                                   return character >= '0' && character <= '7';
                               });
    if (!uid.has_value() || !gid.has_value() || *uid > std::numeric_limits<UserId>::max() ||
        *gid > std::numeric_limits<UserId>::max() || !mode_is_octal || (!present && !absent) ||
        (present && (!is_lower_hex((*fields)[6U]) || *uid != 0U || *gid != 0U)) ||
        (absent && (*uid != 0U || *gid != 0U || (*fields)[5U] != "0000" || (*fields)[6U] != "-"))) {
        return std::unexpected{Error::invalid_input};
    }
    return LegacyArtifact{
        .role = std::string{(*fields)[0U]},
        .path = std::string{(*fields)[1U]},
        .present = present,
        .uid = static_cast<UserId>(*uid),
        .gid = static_cast<UserId>(*gid),
        .mode = std::string{(*fields)[5U]},
        .sha256 = std::string{(*fields)[6U]},
    };
}

auto upgrade_runtime_roles() -> std::span<const UpgradeRuntimeRole> {
    return fixed_runtime_catalogue;
}

auto parse_legacy_inventory(const std::string_view contents) -> Result<LegacyInventory> {
    if (!contents.starts_with("version=1\n") || contents.size() > maximum_legacy_inventory_bytes ||
        !contents.ends_with('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    LegacyInventory inventory;
    std::size_t offset{std::string_view{"version=1\n"}.size()};
    std::string previous_role;
    while (offset < contents.size()) {
        constexpr std::string_view prefix{"artifact="};
        const std::size_t end = contents.find('\n', offset);
        if (!contents.substr(offset).starts_with(prefix) || end == std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const std::string_view line =
            contents.substr(offset + prefix.size(), end - offset - prefix.size());
        const auto artifact = parse_inventory_artifact(line, previous_role);
        if (!artifact.has_value()) {
            return std::unexpected{artifact.error()};
        }
        previous_role = artifact->role;
        inventory.artifacts.push_back(*artifact);
        offset = end + 1U;
    }
    if (inventory.artifacts.size() != fixed_runtime_catalogue.size()) {
        return std::unexpected{Error::invalid_input};
    }
    for (std::size_t index{}; index < fixed_runtime_catalogue.size(); ++index) {
        if (inventory.artifacts[index].role != fixed_runtime_catalogue[index].role ||
            inventory.artifacts[index].path != fixed_runtime_catalogue[index].path) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return inventory;
}

auto sha256_hex(const std::string_view contents) -> std::string {
    std::array<std::uint32_t, 8U> state{
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
    };
    std::string padded{contents};
    padded.push_back(static_cast<char>(0x80));
    while ((padded.size() % 64U) != 56U) {
        padded.push_back('\0');
    }
    const std::uint64_t bits = static_cast<std::uint64_t>(contents.size()) * 8U;
    for (unsigned int shift{56U};; shift -= 8U) {
        padded.push_back(static_cast<char>((bits >> shift) & 0xffU));
        if (shift == 0U) {
            break;
        }
    }
    for (std::size_t offset{}; offset < padded.size(); offset += 64U) {
        sha256_block(state, std::string_view{padded}.substr(offset, 64U));
    }
    std::string result;
    result.reserve(sha256_size);
    for (const std::uint32_t word : state) {
        for (unsigned int shift{28U};; shift -= 4U) {
            result.push_back(hex_digits[(word >> shift) & 0x0fU]);
            if (shift == 0U) {
                break;
            }
        }
    }
    return result;
}

} // namespace omarchy::privilege
