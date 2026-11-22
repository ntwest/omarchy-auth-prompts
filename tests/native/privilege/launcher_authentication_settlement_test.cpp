#include "authentication_settlement.hpp"
#include "launcher.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

[[nodiscard]] auto evidence() -> privilege::AuthenticationSettlementEvidence {
    privilege::AuthenticationSettlementEvidence result{};
    result.request_id.value.fill(std::byte{1});
    result.route_id.value.fill(std::byte{2});
    result.scope_id.value.fill(std::byte{3});
    result.caller_uid = 1000U;
    result.caller_pid = 41;
    result.caller_start_identity = 42U;
    result.caller_cgroup = 43U;
    result.broker_pid = 44;
    result.broker_start_identity = 45U;
    result.boot.value.assign(32U, std::byte{4});
    result.profile_epoch = 46U;
    result.policy_generation = 47U;
    return result;
}

[[nodiscard]] auto unique_directory(const std::string_view suffix) -> std::filesystem::path {
    return std::filesystem::temp_directory_path() /
           ("omarchy-launcher-authentication-settlement-" + std::to_string(::getpid()) + "-" +
            std::string{suffix});
}

[[nodiscard]] auto create_fixture_directory(const std::filesystem::path &directory) -> bool {
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directory(directory, error);
    return !error && ::chmod(directory.c_str(), 0700U) == 0;
}

[[nodiscard]] auto prepared_write_precedes_exposure() -> bool {
    const auto directory = unique_directory("prepared");
    const bool created = create_fixture_directory(directory);
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto record = evidence();
    const auto exposed =
        privilege::LauncherAuthenticationSettlementTestAccess::write_prepared_before_exposure(
            paths.directory, record);
    const auto premature_settlement = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::settled);
    const auto authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::authenticating);
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    return check(created, "create prepared-ledger fixture") &&
           check(exposed.has_value() && *exposed,
                 "challenge exposure follows a durable prepared transition") &&
           check(!premature_settlement.has_value() && authenticating.has_value(),
                 "prepared exposure does not manufacture authentication settlement") &&
           check(!error, "remove prepared-ledger fixture");
}

[[nodiscard]] auto failed_prepare_never_exposes_or_settles_an_existing_record() -> bool {
    const auto directory = unique_directory("duplicate");
    const bool created = create_fixture_directory(directory);
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto original = evidence();
    auto duplicate = original;
    duplicate.caller_pid = 99;
    const auto written =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, original);
    const auto exposed =
        privilege::LauncherAuthenticationSettlementTestAccess::write_prepared_before_exposure(
            paths.directory, duplicate);
    const auto retained =
        privilege::AuthenticationSettlementTestAccess::read_evidence(paths, original.request_id);
    const auto authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        paths, original.request_id, privilege::AuthenticationSettlementState::authenticating);
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    return check(created, "create duplicate-ledger fixture") &&
           check(written.has_value(), "original prepared record persists") &&
           check(!exposed.has_value(), "duplicate prepared record exposes no challenge") &&
           check(retained.has_value() && retained->caller_pid == original.caller_pid,
                 "duplicate prepared record never overwrites evidence") &&
           check(authenticating.has_value(),
                 "failed duplicate write never settles or advances another "
                 "request record") &&
           check(!error, "remove duplicate-ledger fixture");
}

[[nodiscard]] auto authenticating_write_precedes_registration() -> bool {
    const auto directory = unique_directory("authenticating");
    const bool created = create_fixture_directory(directory);
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto record = evidence();
    const auto prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record);
    const auto registered = privilege::LauncherAuthenticationSettlementTestAccess::
        write_authenticating_before_registration(paths.directory, record.request_id);
    const auto settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::settled);
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    return check(created, "create authenticating-ledger fixture") &&
           check(prepared.has_value(), "prepared record exists before registration") &&
           check(registered.has_value() && *registered,
                 "registration follows a durable authenticating transition") &&
           check(settled.has_value(), "registration completion does not settle by itself") &&
           check(!error, "remove authenticating-ledger fixture");
}

[[nodiscard]] auto failed_authenticating_write_never_registers() -> bool {
    const auto directory = unique_directory("missing");
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto registered = privilege::LauncherAuthenticationSettlementTestAccess::
        write_authenticating_before_registration(paths.directory, evidence().request_id);
    return check(!registered.has_value(), "failed authenticating write reaches no registration");
}

[[nodiscard]] auto proven_receipts_and_identity_refusals_settle_once() -> bool {
    const auto receipt_directory = unique_directory("receipt");
    const auto refusal_directory = unique_directory("refusal");
    const bool receipt_created = create_fixture_directory(receipt_directory);
    const bool refusal_created = create_fixture_directory(refusal_directory);
    const auto receipt = evidence();
    auto refusal = evidence();
    refusal.request_id.value.fill(std::byte{8});
    const privilege::AuthenticationSettlementTestPaths receipt_paths{
        .directory = receipt_directory,
    };
    const privilege::AuthenticationSettlementTestPaths refusal_paths{
        .directory = refusal_directory,
    };
    const auto receipt_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(receipt_paths, receipt);
    const auto receipt_authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        receipt_paths, receipt.request_id,
        privilege::AuthenticationSettlementState::authenticating);
    const auto refusal_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(refusal_paths, refusal);
    const auto refusal_authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        refusal_paths, refusal.request_id,
        privilege::AuthenticationSettlementState::authenticating);
    const auto receipt_settled =
        privilege::LauncherAuthenticationSettlementTestAccess::settle_after_receipt(
            receipt_directory, receipt.request_id);
    const auto refusal_settled =
        privilege::LauncherAuthenticationSettlementTestAccess::settle_after_identity_refusal(
            refusal_directory, refusal.request_id);
    const auto receipt_duplicate = privilege::AuthenticationSettlementTestAccess::transition(
        receipt_paths, receipt.request_id, privilege::AuthenticationSettlementState::settled);
    const auto refusal_duplicate = privilege::AuthenticationSettlementTestAccess::transition(
        refusal_paths, refusal.request_id, privilege::AuthenticationSettlementState::settled);
    std::error_code error;
    std::filesystem::remove_all(receipt_directory, error);
    const bool receipt_removed = !error;
    error.clear();
    std::filesystem::remove_all(refusal_directory, error);
    return check(receipt_created && refusal_created, "create receipt and refusal fixtures") &&
           check(receipt_prepared.has_value() && receipt_authenticating.has_value() &&
                     refusal_prepared.has_value() && refusal_authenticating.has_value(),
                 "receipt and refusal start as authenticating") &&
           check(receipt_settled.has_value() && *receipt_settled,
                 "confirmed authentication receipt settles") &&
           check(refusal_settled.has_value() && *refusal_settled,
                 "verified identity refusal settles") &&
           check(!receipt_duplicate.has_value() && !refusal_duplicate.has_value(),
                 "proven terminal authentication settles exactly once") &&
           check(receipt_removed && !error, "remove receipt and refusal fixtures");
}

[[nodiscard]] auto ambiguous_unavailable_and_idle_polls_remain_unresolved() -> bool {
    const std::array<std::string_view, 4U> kinds{
        "ambiguous",
        "unavailable",
        "idle",
        "unconfirmed-success",
    };
    bool valid = true;
    for (std::size_t index{}; index < kinds.size(); ++index) {
        const auto directory = unique_directory(kinds[index]);
        valid = create_fixture_directory(directory) && valid;
        auto record = evidence();
        record.request_id.value.fill(static_cast<std::byte>(index + 16U));
        const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
        const auto prepared =
            privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record);
        const auto authenticating = privilege::AuthenticationSettlementTestAccess::transition(
            paths, record.request_id, privilege::AuthenticationSettlementState::authenticating);
        const auto observed =
            index == 0U ? privilege::LauncherAuthenticationSettlementTestAccess::
                              retain_unresolved_after_ambiguous_poll(directory, record.request_id)
            : index == 1U
                ? privilege::LauncherAuthenticationSettlementTestAccess::
                      retain_unresolved_after_unavailable_poll(directory, record.request_id)
            : index == 2U
                ? privilege::LauncherAuthenticationSettlementTestAccess::
                      retain_unresolved_after_idle_poll(directory, record.request_id)
                : privilege::LauncherAuthenticationSettlementTestAccess::
                      retain_unresolved_after_unconfirmed_success(directory, record.request_id);
        const auto settled = privilege::AuthenticationSettlementTestAccess::transition(
            paths, record.request_id, privilege::AuthenticationSettlementState::settled);
        std::error_code error;
        std::filesystem::remove_all(directory, error);
        valid = check(prepared.has_value() && authenticating.has_value(),
                      "poll fixture starts authenticating") &&
                valid;
        valid = check(observed.has_value() && !*observed,
                      "ambiguous, unavailable, idle, and unconfirmed polls remain "
                      "unresolved") &&
                valid;
        valid = check(settled.has_value(), "unresolved poll does not write settlement") && valid;
        valid = check(!error, "remove unresolved poll fixture") && valid;
    }
    return valid;
}

[[nodiscard]] auto terminal_child_poll_retries_proven_receipt_without_settling_ambiguity() -> bool {
    const auto receipt_directory = unique_directory("terminal-receipt");
    const auto refusal_directory = unique_directory("terminal-refusal");
    const auto ambiguous_directory = unique_directory("terminal-ambiguous");
    const bool created = create_fixture_directory(receipt_directory) &&
                         create_fixture_directory(refusal_directory) &&
                         create_fixture_directory(ambiguous_directory);
    const auto receipt = evidence();
    auto refusal = evidence();
    auto ambiguous = evidence();
    refusal.request_id.value.fill(std::byte{21});
    ambiguous.request_id.value.fill(std::byte{22});
    const privilege::AuthenticationSettlementTestPaths receipt_paths{
        .directory = receipt_directory,
    };
    const privilege::AuthenticationSettlementTestPaths refusal_paths{
        .directory = refusal_directory,
    };
    const privilege::AuthenticationSettlementTestPaths ambiguous_paths{
        .directory = ambiguous_directory,
    };
    const auto receipt_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(receipt_paths, receipt);
    const auto refusal_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(refusal_paths, refusal);
    const auto ambiguous_prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(ambiguous_paths, ambiguous);
    const auto receipt_authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        receipt_paths, receipt.request_id,
        privilege::AuthenticationSettlementState::authenticating);
    const auto refusal_authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        refusal_paths, refusal.request_id,
        privilege::AuthenticationSettlementState::authenticating);
    const auto ambiguous_authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        ambiguous_paths, ambiguous.request_id,
        privilege::AuthenticationSettlementState::authenticating);
    const bool made_unwritable = ::chmod(receipt_directory.c_str(), 0000U) == 0;
    const auto transient_failure =
        privilege::LauncherAuthenticationSettlementTestAccess::dispatch_terminal_receipt(
            receipt_directory, receipt.request_id);
    const bool restored = ::chmod(receipt_directory.c_str(), 0700U) == 0;
    const auto receipt_settled =
        privilege::LauncherAuthenticationSettlementTestAccess::dispatch_terminal_receipt(
            receipt_directory, receipt.request_id);
    const auto refusal_settled =
        privilege::LauncherAuthenticationSettlementTestAccess::dispatch_terminal_identity_refusal(
            refusal_directory, refusal.request_id);
    const auto ambiguous_observed =
        privilege::LauncherAuthenticationSettlementTestAccess::dispatch_terminal_ambiguous_poll(
            ambiguous_directory, ambiguous.request_id);
    const auto receipt_duplicate = privilege::AuthenticationSettlementTestAccess::transition(
        receipt_paths, receipt.request_id, privilege::AuthenticationSettlementState::settled);
    const auto refusal_duplicate = privilege::AuthenticationSettlementTestAccess::transition(
        refusal_paths, refusal.request_id, privilege::AuthenticationSettlementState::settled);
    const auto refused_settlement = privilege::AuthenticationSettlementTestAccess::scan(
        ambiguous_paths, ambiguous.boot, ambiguous.profile_epoch, ambiguous.policy_generation);
    const auto ambiguous_settled = privilege::AuthenticationSettlementTestAccess::transition(
        ambiguous_paths, ambiguous.request_id, privilege::AuthenticationSettlementState::settled);
    std::error_code error;
    std::filesystem::remove_all(receipt_directory, error);
    error.clear();
    std::filesystem::remove_all(refusal_directory, error);
    error.clear();
    std::filesystem::remove_all(ambiguous_directory, error);
    return check(created, "create terminal-poll fixtures") &&
           check(receipt_prepared.has_value() && refusal_prepared.has_value() &&
                     ambiguous_prepared.has_value() && receipt_authenticating.has_value() &&
                     refusal_authenticating.has_value() && ambiguous_authenticating.has_value(),
                 "terminal-poll fixtures begin authenticating") &&
           check(made_unwritable && !transient_failure.has_value() && restored,
                 "failed terminal settlement retains the record for retry") &&
           check(receipt_settled.has_value() && *receipt_settled && refusal_settled.has_value() &&
                     *refusal_settled,
                 "terminal receipt and verified refusal settle after retry") &&
           check(ambiguous_observed.has_value() && !*ambiguous_observed &&
                     !receipt_duplicate.has_value() && !refusal_duplicate.has_value() &&
                     ambiguous_settled.has_value(),
                 "terminal ambiguity remains unresolved without inferring a receipt") &&
           check(
               !refused_settlement.has_value() &&
                   refused_settlement.error() == privilege::Error::denied,
               "lifecycle settlement refuses a ledger left authenticating after a terminal poll") &&
           check(!error, "remove terminal-poll fixtures");
}

} // namespace

auto main() -> int {
    return check(privilege::LauncherAuthenticationSettlementTestAccess::held_child_pid_timeout(),
                 "a held launcher that never publishes a child PID times out and is reaped") &&
                   prepared_write_precedes_exposure() &&
                   failed_prepare_never_exposes_or_settles_an_existing_record() &&
                   authenticating_write_precedes_registration() &&
                   failed_authenticating_write_never_registers() &&
                   proven_receipts_and_identity_refusals_settle_once() &&
                   ambiguous_unavailable_and_idle_polls_remain_unresolved() &&
                   terminal_child_poll_retries_proven_receipt_without_settling_ambiguity()
               ? 0
               : 1;
}
