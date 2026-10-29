#include "authentication_settlement.hpp"

#include <filesystem>
#include <iostream>
#include <string_view>
#include <sys/stat.h>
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
    result.boot.value = privilege::Bytes(32U, std::byte{4});
    result.profile_epoch = 46U;
    result.policy_generation = 47U;
    return result;
}

[[nodiscard]] auto unique_directory() -> std::filesystem::path {
    return std::filesystem::temp_directory_path() /
           ("omarchy-authentication-settlement-" + std::to_string(::getpid()));
}

[[nodiscard]] auto transitions_are_durable_and_generation_fenced() -> bool {
    const auto directory = unique_directory();
    std::error_code error;
    std::filesystem::remove_all(directory, error);
    std::filesystem::create_directory(directory, error);
    if (error || ::chmod(directory.c_str(), 0700U) != 0) {
        return check(false, "create fixture directory");
    }
    const privilege::AuthenticationSettlementTestPaths paths{.directory = directory};
    const auto record = evidence();
    const auto prepared =
        privilege::AuthenticationSettlementTestAccess::write_prepared(paths, record);
    const auto authenticating = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::authenticating);
    const auto settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, record.request_id, privilege::AuthenticationSettlementState::settled);
    const auto scanned = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto pending = privilege::AuthenticationSettlementTestAccess::write_prepared(
        paths, {
                   .request_id = {.value = {std::byte{5}}},
                   .route_id = record.route_id,
                   .scope_id = record.scope_id,
                   .caller_uid = record.caller_uid,
                   .caller_pid = record.caller_pid,
                   .caller_start_identity = record.caller_start_identity,
                   .caller_cgroup = record.caller_cgroup,
                   .broker_pid = record.broker_pid,
                   .broker_start_identity = record.broker_start_identity,
                   .boot = record.boot,
                   .profile_epoch = record.profile_epoch,
                   .policy_generation = record.policy_generation,
               });
    const auto unresolved = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const auto second_settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, privilege::RequestId{.value = {std::byte{5}}},
        privilege::AuthenticationSettlementState::authenticating);
    const auto final_settled = privilege::AuthenticationSettlementTestAccess::transition(
        paths, privilege::RequestId{.value = {std::byte{5}}},
        privilege::AuthenticationSettlementState::settled);
    const auto mismatched = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch + 1U, record.policy_generation);
    const bool made_unsafe = ::chmod(directory.c_str(), 0755U) == 0;
    const auto unsafe = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    const bool restored_mode = ::chmod(directory.c_str(), 0700U) == 0;
    std::filesystem::remove_all(directory, error);
    const auto missing = privilege::AuthenticationSettlementTestAccess::scan(
        paths, record.boot, record.profile_epoch, record.policy_generation);
    return check(prepared.has_value(), "prepared record is durable") &&
           check(authenticating.has_value(), "authenticating record replaces prepared") &&
           check(settled.has_value(), "settled record replaces authenticating") &&
           check(scanned.has_value() && *scanned == 1U, "settled matching record scans") &&
           check(pending.has_value(), "second record writes") &&
           check(!unresolved.has_value(), "unsettled record refuses handoff") &&
           check(second_settled.has_value() && final_settled.has_value(),
                 "second record reaches terminal authentication state") &&
           check(!mismatched.has_value(), "generation drift refuses handoff") &&
           check(made_unsafe && !unsafe.has_value() && restored_mode,
                 "unsafe ledger directory refuses handoff") &&
           check(!missing.has_value(), "missing initialized ledger refuses handoff");
}

} // namespace

auto main() -> int { return transitions_are_durable_and_generation_fenced() ? 0 : 1; }
