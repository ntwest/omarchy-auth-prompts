#include "broker.hpp"
#include "seat_inbox_master_verifier.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace privilege = omarchy::privilege;

namespace {

[[nodiscard]] auto check(const bool condition, const std::string_view name) -> bool {
    if (!condition) {
        std::cerr << "failed: " << name << '\n';
    }
    return condition;
}

template <std::size_t Size>
[[nodiscard]] auto filled(const std::uint8_t start) -> std::array<std::byte, Size> {
    std::array<std::byte, Size> result{};
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(start + index);
    }
    return result;
}

[[nodiscard]] auto key() -> privilege::HardwareKeyFingerprint {
    return {.value = {std::byte{'k'}, std::byte{'e'}, std::byte{'y'}}};
}

[[nodiscard]] auto route() -> privilege::RouteEnrollment {
    privilege::RouteEnrollment value{};
    value.route.id = {.value = filled<16U>(1U)};
    value.route.selected_key = key();
    value.route.policy_generation = 9U;
    value.requester_broker = {.pinned_key = {std::byte{'r'}}};
    value.target_broker = {.pinned_key = {std::byte{'t'}}};
    value.seat_broker = {.pinned_key = {std::byte{'s'}}};
    value.allowed_keys = {key()};
    value.caller_uids = {1'000U};
    return value;
}

[[nodiscard]] auto mapping() -> privilege::SeatInboxMappedRoute {
    return {
        .route_id = {.value = filled<16U>(1U)},
        .selected_key = key(),
        .generation = 9U,
        .requester_broker = {.pinned_key = {std::byte{'r'}}},
        .target_broker = {.pinned_key = {std::byte{'t'}}},
        .seat_broker = {.pinned_key = {std::byte{'s'}}},
        .host =
            {
                .id = "target-host",
                .address = "10.0.0.8",
                .port = 22U,
                .public_key = "host",
                .identity_file = "/home/ntw/.ssh/id",
                .security_key_public = "key",
            },
        .record_key = filled<32U>(2U),
    };
}

class Records final : public privilege::SeatInboxRuntimeRecordSource {
  public:
    [[nodiscard]] auto load(const privilege::SeatInboxMappedRoute &value)
        -> privilege::Result<privilege::SeatInboxRuntimeRecord> override {
        ++loads;
        if (!allow || value.route_id.value != mapping().route_id.value) {
            return std::unexpected{privilege::Error::unavailable};
        }
        return privilege::SeatInboxRuntimeRecord{
            .master = {.uid = 1'000U, .pid = 42, .start_identity = 99U},
            .root = "/run/user/1000/omarchy-auth-prompts/privilege-connection/m/record/template",
            .control = "/run/user/1000/omarchy-auth-prompts/privilege-connection/m/record/template/"
                       "control",
            .control_device = 2U,
            .control_inode = 3U,
        };
    }

    bool allow{true};
    unsigned int loads{};
};

class Processes final : public privilege::SeatInboxMasterProcessInspector {
  public:
    [[nodiscard]] auto retain_and_validate(const privilege::SeatInboxMappedRoute &,
                                           const privilege::SeatInboxRuntimeRecord &record)
        -> privilege::Result<void> override {
        ++retains;
        return allow && record.master.pid == 42
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    }
    [[nodiscard]] auto current(const privilege::ProcessIdentity &master)
        -> privilege::Result<void> override {
        ++currents;
        return allow && master.pid == 42
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    }

    bool allow{true};
    unsigned int retains{};
    unsigned int currents{};
};

class Control final : public privilege::SeatInboxControlChecker {
  public:
    [[nodiscard]] auto check(const privilege::SeatInboxMappedRoute &,
                             const privilege::SeatInboxRuntimeRecord &record)
        -> privilege::Result<void> override {
        ++checks;
        return allow && record.control_inode == 3U
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    }

    bool allow{true};
    unsigned int checks{};
};

[[nodiscard]] auto real_record_and_control_check_are_required() -> bool {
    auto records = std::make_unique<Records>();
    auto processes = std::make_unique<Processes>();
    auto control = std::make_unique<Control>();
    Records const *const records_raw = records.get();
    Processes const *const processes_raw = processes.get();
    Control *const control_raw = control.get();
    auto verifier = privilege::RootSeatInboxMasterVerifier::create_for_testing(
        std::vector<privilege::SeatInboxMappedRoute>{mapping()},
        {
            .records = std::move(records),
            .processes = std::move(processes),
            .control = std::move(control),
        });
    if (!check(verifier.has_value(), "master verifier builds")) {
        return false;
    }
    const auto opened = (*verifier)->open_existing(route(), key());
    const bool opened_with_all_checks =
        records_raw->loads == 1U && processes_raw->retains == 1U && control_raw->checks == 1U;
    control_raw->allow = false;
    const auto current =
        opened.has_value()
            ? (*verifier)->current(*opened)
            : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    return check(opened.has_value(), "root-selected record opens") &&
           check(opened_with_all_checks, "open retains process and checks control") &&
           check(!current.has_value(), "current control check cannot be skipped") &&
           check(processes_raw->currents == 1U && control_raw->checks == 2U,
                 "every liveness check repeats process and control validation");
}

} // namespace

auto main() -> int { return real_record_and_control_check_are_required() ? 0 : 1; }
