#include "broker.hpp"
#include "interactive_command_wire.hpp"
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

[[nodiscard]] auto other_key() -> privilege::HardwareKeyFingerprint {
    return {.value = {std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'6'}}};
}

// Every key listed is mapped; each opens its own lease carrying that key.
class MultiKeyMasterVerifier final : public privilege::SeatInboxMasterVerifier {
  public:
    [[nodiscard]] auto open_existing(const privilege::RouteEnrollment &,
                                     const privilege::HardwareKeyFingerprint &key)
        -> privilege::Result<privilege::SeatInboxMasterLease> override {
        opened_keys.push_back(key);
        return privilege::SeatInboxMasterLease{
            .route_id = route_id(),
            .selected_key = key,
            .common_generation = 9U,
            .requester_broker = {.pinned_key = {std::byte{'m'}}},
            .seat_broker = {.pinned_key = {std::byte{'l'}}},
            .master = {.uid = 1'000U, .pid = 41, .start_identity = 51U},
        };
    }
    [[nodiscard]] auto current(const privilege::SeatInboxMasterLease &)
        -> privilege::Result<void> override {
        return {};
    }
    std::vector<privilege::HardwareKeyFingerprint> opened_keys;
};

[[nodiscard]] auto two_key_enrollment() -> privilege::RouteEnrollment {
    auto result = enrollment();
    result.allowed_keys = {other_key(), selected_key()};
    return result;
}

[[nodiscard]] auto non_default_allowed_key_is_admitted_with_its_own_lease() -> bool {
    auto verifier = std::make_unique<MultiKeyMasterVerifier>();
    auto processes = std::make_unique<ProcessSupervisor>();
    MultiKeyMasterVerifier const *const verifier_raw = verifier.get();
    ProcessSupervisor const *const processes_raw = processes.get();
    auto supervisor = privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{two_key_enrollment()}, std::move(verifier),
        std::move(processes));
    if (!check(supervisor.has_value(), "two key supervisor opens")) {
        return false;
    }
    auto non_default = management_request(privilege::SeatInboxManagementOperation::open);
    non_default.selected_key = other_key();
    const auto opened = (*supervisor)->handle(non_default);
    const auto *const ready = std::get_if<privilege::SeatInboxManagementSuccess>(&opened);
    non_default.operation = privilege::SeatInboxManagementOperation::status;
    const auto status = (*supervisor)->handle(non_default);
    const auto *const status_ready = std::get_if<privilege::SeatInboxManagementSuccess>(&status);
    const auto default_status =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::status));
    const auto *const default_closed =
        std::get_if<privilege::SeatInboxManagementSuccess>(&default_status);
    privilege::InboxRelayDiscovery discovery;
    discovery.route_id = route_id();
    discovery.selected_key = other_key();
    discovery.common_generation = 9U;
    discovery.requester_broker.pinned_key = {std::byte{'m'}};
    discovery.seat_broker.pinned_key = {std::byte{'l'}};
    auto default_discovery = discovery;
    default_discovery.selected_key = selected_key();
    const auto signing = (*supervisor)->active_for_signing(discovery);
    const auto wrong_key_signing = (*supervisor)->active_for_signing(default_discovery);
    return check(ready != nullptr && ready->state == privilege::SeatInboxManagementState::ready,
                 "non-default allowed key reaches ready") &&
           check(verifier_raw->opened_keys.size() == 1U &&
                     verifier_raw->opened_keys.front().value == other_key().value,
                 "master is opened for the requested key") &&
           check(processes_raw->launch_calls == 1U, "one controller launches") &&
           check(status_ready != nullptr &&
                     status_ready->state == privilege::SeatInboxManagementState::ready,
                 "status for the admitted key is ready") &&
           check(default_closed != nullptr &&
                     default_closed->state == privilege::SeatInboxManagementState::closed,
                 "the other key does not see the controller as ready") &&
           check(signing.has_value() && signing->first.selected_key.value == other_key().value,
                 "signing resolves the lease of the discovery key") &&
           check(!wrong_key_signing.has_value(), "signing refuses a key the controller is not for");
}

[[nodiscard]] auto reopening_with_another_key_replaces_the_controller() -> bool {
    auto verifier = std::make_unique<MultiKeyMasterVerifier>();
    auto processes = std::make_unique<ProcessSupervisor>();
    ProcessSupervisor const *const processes_raw = processes.get();
    auto supervisor = privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{two_key_enrollment()}, std::move(verifier),
        std::move(processes));
    if (!check(supervisor.has_value(), "supervisor opens for key switch")) {
        return false;
    }
    (void)(*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::open));
    auto other = management_request(privilege::SeatInboxManagementOperation::open);
    other.selected_key = other_key();
    const auto reopened = (*supervisor)->handle(other);
    const auto *const ready = std::get_if<privilege::SeatInboxManagementSuccess>(&reopened);
    return check(ready != nullptr && ready->state == privilege::SeatInboxManagementState::ready,
                 "reopen with the other key reaches ready") &&
           check(processes_raw->close_calls == 1U && processes_raw->launch_calls == 2U,
                 "the controller of the earlier key is closed and a new one launches");
}

class SelectiveMasterVerifier final : public privilege::SeatInboxMasterVerifier {
  public:
    [[nodiscard]] auto open_existing(const privilege::RouteEnrollment &,
                                     const privilege::HardwareKeyFingerprint &key)
        -> privilege::Result<privilege::SeatInboxMasterLease> override {
        if (key.value == other_key().value && !allow_other) {
            return std::unexpected{privilege::Error::unavailable};
        }
        return privilege::SeatInboxMasterLease{
            .route_id = route_id(),
            .selected_key = key,
            .common_generation = 9U,
            .requester_broker = {.pinned_key = {std::byte{'m'}}},
            .seat_broker = {.pinned_key = {std::byte{'l'}}},
            .master = {.uid = 1'000U, .pid = 41, .start_identity = 51U},
        };
    }
    [[nodiscard]] auto current(const privilege::SeatInboxMasterLease &)
        -> privilege::Result<void> override {
        return {};
    }
    bool allow_other{false};
};

[[nodiscard]] auto failed_reopen_with_another_key_keeps_the_healthy_controller() -> bool {
    auto verifier = std::make_unique<SelectiveMasterVerifier>();
    auto processes = std::make_unique<ProcessSupervisor>();
    ProcessSupervisor *const processes_raw = processes.get();
    auto supervisor = privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{two_key_enrollment()}, std::move(verifier),
        std::move(processes));
    if (!check(supervisor.has_value(), "supervisor opens for failed reopen")) {
        return false;
    }
    const auto first =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::open));
    auto other = management_request(privilege::SeatInboxManagementOperation::open);
    other.selected_key = other_key();
    const auto verify_failed = (*supervisor)->handle(other);
    const auto *const refusal = std::get_if<privilege::SeatInboxManagementRefusal>(&verify_failed);
    const unsigned int launches_after_verify = processes_raw->launch_calls;
    const auto still_ready =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::status));
    const auto *const ready = std::get_if<privilege::SeatInboxManagementSuccess>(&still_ready);
    processes_raw->allow_launch = false;
    const auto launch_failed = (*supervisor)->handle(other);
    const auto *const launch_refusal =
        std::get_if<privilege::SeatInboxManagementRefusal>(&launch_failed);
    const auto after_launch_failure =
        (*supervisor)->handle(management_request(privilege::SeatInboxManagementOperation::status));
    const auto *const still_there =
        std::get_if<privilege::SeatInboxManagementSuccess>(&after_launch_failure);
    return check(std::holds_alternative<privilege::SeatInboxManagementSuccess>(first),
                 "first key opens") &&
           check(refusal != nullptr && refusal->error == privilege::Error::unavailable,
                 "new master that fails to verify refuses the open") &&
           check(launches_after_verify == 1U, "no controller launches for the unverified master") &&
           check(processes_raw->close_calls == 0U, "the healthy controller was not closed") &&
           check(ready != nullptr && ready->state == privilege::SeatInboxManagementState::ready,
                 "the earlier key stays ready after a failed reopen") &&
           check(launch_refusal != nullptr, "a failed launch refuses the open") &&
           check(still_there != nullptr &&
                     still_there->state == privilege::SeatInboxManagementState::ready &&
                     processes_raw->close_calls == 0U,
                 "a failed launch also leaves the earlier controller up");
}

[[nodiscard]] auto key_outside_allowed_keys_is_refused_for_every_operation() -> bool {
    auto verifier = std::make_unique<MultiKeyMasterVerifier>();
    MultiKeyMasterVerifier const *const verifier_raw = verifier.get();
    auto supervisor = privilege::SeatInboxSupervisor::create_for_testing(
        std::vector<privilege::RouteEnrollment>{two_key_enrollment()}, std::move(verifier),
        std::make_unique<ProcessSupervisor>());
    if (!check(supervisor.has_value(), "supervisor opens for unallowed key")) {
        return false;
    }
    bool refused = true;
    constexpr std::array operations{
        privilege::SeatInboxManagementOperation::open,
        privilege::SeatInboxManagementOperation::status,
        privilege::SeatInboxManagementOperation::close,
    };
    for (const auto operation : operations) {
        auto request = management_request(operation);
        request.selected_key.value = {std::byte{'9'}};
        const auto response = (*supervisor)->handle(request);
        const auto *const refusal = std::get_if<privilege::SeatInboxManagementRefusal>(&response);
        refused = refused && refusal != nullptr && refusal->error == privilege::Error::denied;
    }
    return check(refused, "unallowed key is denied for open, status and close") &&
           check(verifier_raw->opened_keys.empty(), "unallowed key never reaches the master");
}

} // namespace

auto main() -> int {
    return only_enrolled_route_and_key_can_open() &&
                   loss_revokes_readiness_and_closes_retained_controller() &&
                   duplicate_route_identifiers_refuse_even_when_separated() &&
                   non_default_allowed_key_is_admitted_with_its_own_lease() &&
                   reopening_with_another_key_replaces_the_controller() &&
                   failed_reopen_with_another_key_keeps_the_healthy_controller() &&
                   key_outside_allowed_keys_is_refused_for_every_operation()
               ? 0
               : 1;
}
