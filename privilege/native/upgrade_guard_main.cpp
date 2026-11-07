#include "types.hpp"
#include "upgrade_guard.hpp"
#include "upgrade_records.hpp"

#include <expected>
#include <iostream>
#include <string_view>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto parse_operation(const std::string_view value)
    -> privilege::Result<privilege::GuardOperation> {
    if (value == "inspect") {
        return privilege::GuardOperation::inspect;
    }
    if (value == "close") {
        return privilege::GuardOperation::close;
    }
    if (value == "advance") {
        return privilege::GuardOperation::advance;
    }
    if (value == "cold") {
        return privilege::GuardOperation::cold;
    }
    if (value == "retire") {
        return privilege::GuardOperation::retire;
    }
    if (value == "reconcile") {
        return privilege::GuardOperation::reconcile;
    }
    return std::unexpected{privilege::Error::invalid_input};
}

[[nodiscard]] auto parse_machine(const std::string_view value)
    -> privilege::Result<privilege::UpgradeMachine> {
    if (value == "main") {
        return privilege::UpgradeMachine::main;
    }
    if (value == "laptop") {
        return privilege::UpgradeMachine::laptop;
    }
    return std::unexpected{privilege::Error::invalid_input};
}

} // namespace

auto main(const int argc, char *const argv[]) -> int {
    if (argc != 5) {
        return 2;
    }
    const auto operation = parse_operation(argv[1]);
    const auto machine = parse_machine(argv[4]);
    if (!operation.has_value() || !machine.has_value()) {
        return 2;
    }
    const privilege::UpgradeGuardRequest request{
        .operation = *operation,
        .machine = *machine,
        .candidate_sha256 = argv[2],
        .plan_sha256 = argv[3],
    };
    const auto receipt = privilege::execute_upgrade_guard(request);
    if (!receipt.has_value()) {
        return 1;
    }
    std::cout << "receipt_sha256="
              << privilege::sha256_hex(*privilege::encode_guard_receipt(*receipt)) << '\n';
    return 0;
}
