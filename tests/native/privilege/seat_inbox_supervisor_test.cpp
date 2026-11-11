#include "broker.hpp"
#include "seat_inbox_management_wire.hpp"
#include "seat_inbox_supervisor.hpp"
#include "types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iostream>
#include <memory>
#include <string_view>
#include <utility>
#include <variant>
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

[[nodiscard]] auto route_id() -> privilege::RouteId { return {.value = filled<16U>(1U)}; }

[[nodiscard]] auto selected_key() -> privilege::HardwareKeyFingerprint {
    return {.value = {std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'7'}}};
}

[[nodiscard]] auto management_request(const privilege::SeatInboxManagementOperation operation)
    -> privilege::SeatInboxManagementRequest {
    return {.operation = operation, .route_id = route_id(), .selected_key = selected_key()};
}

[[nodiscard]] auto enrollment() -> privilege::RouteEnrollment {
    privilege::RouteEnrollment result{};
    result.route.id = route_id();
    result.route.selected_key = selected_key();
    result.route.policy_generation = 9U;
    result.requester_broker.pinned_key = {std::byte{'m'}};
    result.seat_broker.pinned_key = {std::byte{'l'}};
    result.caller_uids = {1'000U};
    result.allowed_keys = {selected_key()};
    return result;
}

class MasterVerifier final : public privilege::SeatInboxMasterVerifier {
  public:
    [[nodiscard]] auto open_existing(const privilege::RouteEnrollment &requested,
                                     const privilege::HardwareKeyFingerprint &key)
        -> privilege::Result<privilege::SeatInboxMasterLease> override {
        ++open_calls;
        if (!allow_open || requested.route.id.value != route_id().value ||
            key.value != selected_key().value) {
            return std::unexpected{privilege::Error::unavailable};
        }
        return privilege::SeatInboxMasterLease{
            .route_id = route_id(),
            .selected_key = selected_key(),
            .common_generation = 9U,
            .requester_broker = {.pinned_key = {std::byte{'m'}}},
            .seat_broker = {.pinned_key = {std::byte{'l'}}},
            .master = {.uid = 1'000U, .pid = 41, .start_identity = 51U},
        };
    }

    [[nodiscard]] auto current(const privilege::SeatInboxMasterLease &lease)
        -> privilege::Result<void> override {
        ++current_calls;
        return allow_current && lease.master.pid == 41
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    }

    bool allow_open{true};
    bool allow_current{true};
    unsigned int open_calls{};
    unsigned int current_calls{};
};

class ProcessSupervisor final : public privilege::SeatInboxProcessSupervisor {
  public:
    [[nodiscard]] auto launch(const privilege::SeatInboxMasterLease &master)
        -> privilege::Result<privilege::SeatInboxControllerLease> override {
        ++launch_calls;
        if (!allow_launch || master.master.pid != 41) {
            return std::unexpected{privilege::Error::unavailable};
        }
        return privilege::SeatInboxControllerLease{
            .controller = {.uid = 1'000U, .pid = 61, .start_identity = 71U},
            .controller_executable_sha256 = filled<32U>(0x80U),
        };
    }

    [[nodiscard]] auto current(const privilege::SeatInboxControllerLease &controller)
        -> privilege::Result<void> override {
        ++current_calls;
        return allow_current && controller.controller.pid == 61
                   ? privilege::Result<void>{}
                   : privilege::Result<void>{std::unexpected{privilege::Error::unavailable}};
    }

    auto close(const privilege::SeatInboxControllerLease &controller) -> void override {
        ++close_calls;
        closed_pid = controller.controller.pid;
    }

    bool allow_launch{true};
    bool allow_current{true};
    unsigned int launch_calls{};
    unsigned int current_calls{};
    unsigned int close_calls{};
    privilege::ProcessId closed_pid{};
};

[[nodiscard]] auto make_supervisor(MasterVerifier *const verifier,
                                   ProcessSupervisor *const processes)
    -> privilege::Result<std::unique_ptr<privilege::SeatInboxSupervisor>> {
    return privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{enrollment()},
        std::unique_ptr<privilege::SeatInboxMasterVerifier>{verifier},
        std::unique_ptr<privilege::SeatInboxProcessSupervisor>{processes});
}

[[nodiscard]] auto only_enrolled_route_and_key_can_open() -> bool {
    auto verifier = std::make_unique<MasterVerifier>();
    auto processes = std::make_unique<ProcessSupervisor>();
    MasterVerifier const *const verifier_raw = verifier.get();
    ProcessSupervisor const *const processes_raw = processes.get();
    auto supervisor = make_supervisor(verifier.release(), processes.release());
    if (!check(supervisor.has_value(), "supervisor opens")) {
        return false;
    }
    auto unknown = management_request(privilege::SeatInboxManagementOperation::open);
    unknown.selected_key.value = {std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'6'}};
    const auto refused = (*supervisor)->handle(unknown);
    const auto *const refusal = std::get_if<privilege::SeatInboxManagementRefusal>(&refused);
    const auto opened =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::open));
    const auto *const ready = std::get_if<privilege::SeatInboxManagementSuccess>(&opened);
    return check(refusal != nullptr && refusal->error == privilege::Error::denied,
                 "unknown enrolled selector refuses") &&
           check(verifier_raw->open_calls == 1U, "unknown selector never checks master") &&
           check(ready != nullptr && ready->state == privilege::SeatInboxManagementState::ready,
                 "enrolled selector reaches ready") &&
           check(processes_raw->launch_calls == 1U, "root launches one fixed controller");
}

[[nodiscard]] auto loss_revokes_readiness_and_closes_retained_controller() -> bool {
    auto verifier = std::make_unique<MasterVerifier>();
    auto processes = std::make_unique<ProcessSupervisor>();
    MasterVerifier *const verifier_raw = verifier.get();
    ProcessSupervisor const *const processes_raw = processes.get();
    auto supervisor = make_supervisor(verifier.release(), processes.release());
    if (!check(supervisor.has_value(), "supervisor opens for loss")) {
        return false;
    }
    const auto opened =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::open));
    verifier_raw->allow_current = false;
    const auto status =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::status));
    const auto *const initially_ready = std::get_if<privilege::SeatInboxManagementSuccess>(&opened);
    const auto *const unavailable = std::get_if<privilege::SeatInboxManagementRefusal>(&status);
    const auto closed =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::status));
    const auto *const after_loss = std::get_if<privilege::SeatInboxManagementSuccess>(&closed);
    return check(initially_ready != nullptr &&
                     initially_ready->state == privilege::SeatInboxManagementState::ready,
                 "open was genuinely ready") &&
           check(unavailable != nullptr && unavailable->error == privilege::Error::unavailable,
                 "master loss refuses status") &&
           check(processes_raw->close_calls == 1U && processes_raw->closed_pid == 61,
                 "loss closes retained controller") &&
           check(after_loss != nullptr &&
                     after_loss->state == privilege::SeatInboxManagementState::closed,
                 "loss leaves no controller to adopt");
}

[[nodiscard]] auto duplicate_route_identifiers_refuse_even_when_separated() -> bool {
    auto first = enrollment();
    first.route.id.value = filled<16U>(2U);
    auto second = enrollment();
    auto third = enrollment();
    third.route.id.value = first.route.id.value;
    const auto supervisor = privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{
            std::move(first),
            std::move(second),
            std::move(third),
        },
        std::make_unique<MasterVerifier>(), std::make_unique<ProcessSupervisor>());
    return check(!supervisor.has_value() && supervisor.error() == privilege::Error::invalid_input,
                 "separated duplicate route identifier refuses");
}

} // namespace

auto main() -> int {
    return only_enrolled_route_and_key_can_open() &&
                   loss_revokes_readiness_and_closes_retained_controller() &&
                   duplicate_route_identifiers_refuse_even_when_separated()
               ? 0
               : 1;
}
