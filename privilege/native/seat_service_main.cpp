// Inactive root seat service. Installation and activation are deliberately separate.
#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_admission_socket.hpp"
#include "seat_context_socket.hpp"
#include "seat_inbox_fixed_signer.hpp"
#include "seat_inbox_issuer.hpp"
#include "seat_inbox_management_socket.hpp"
#include "seat_inbox_process_supervisor.hpp"
#include "seat_inbox_signing_socket.hpp"
#include "seat_key_binding.hpp"
#include "seat_service_configuration.hpp"
#include "seat_signing_socket.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <pwd.h>
#include <sys/poll.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

namespace privilege = omarchy::privilege;

constexpr privilege::UserId root_uid{0U};
constexpr privilege::UserId managed_uid{1000U};
constexpr char managed_account[]{"ntw"};
constexpr char root_policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char expiry_configuration_path[]{"/etc/omarchy-privilege/seat-service-v1.conf"};
constexpr char seat_private_key_path[]{"/var/lib/omarchy-privilege/identity/seat-broker-ed25519"};
constexpr int loop_wait_milliseconds{25};
constexpr char inbox_configuration_path[]{"/etc/omarchy-privilege/seat-inbox-v1.json"};

[[nodiscard]] auto stop_requested() noexcept -> volatile std::sig_atomic_t & {
    static volatile std::sig_atomic_t requested{};
    return requested;
}

extern "C" auto request_stop(const int) -> void { stop_requested() = 1; }

[[nodiscard]] auto expected_popup_uid() -> std::optional<privilege::UserId> {
    const passwd *const account = ::getpwnam(managed_account);
    if (account == nullptr || account->pw_uid != managed_uid) {
        return std::nullopt;
    }
    return managed_uid;
}

[[nodiscard]] auto install_signal_handlers() -> bool {
    return std::signal(SIGTERM, request_stop) != SIG_ERR &&
           std::signal(SIGINT, request_stop) != SIG_ERR;
}

[[nodiscard]] auto verified_local_seat_routes(const std::vector<privilege::RouteEnrollment> &routes)
    -> privilege::Result<std::vector<privilege::RouteEnrollment>> {
    std::vector<privilege::MachineIdentity> candidates;
    for (const privilege::RouteEnrollment &route : routes) {
        if (route.seat_broker.pinned_key.empty()) {
            continue;
        }
        bool already_seen{};
        for (const privilege::MachineIdentity &candidate : candidates) {
            if (candidate.pinned_key == route.seat_broker.pinned_key) {
                already_seen = true;
                break;
            }
        }
        if (!already_seen) {
            candidates.push_back(route.seat_broker);
        }
    }
    std::optional<privilege::MachineIdentity> local_seat;
    for (const privilege::MachineIdentity &candidate : candidates) {
        if (!privilege::verify_root_owned_seat_key_binding(seat_private_key_path, candidate)
                 .has_value()) {
            continue;
        }
        if (local_seat.has_value()) {
            return std::unexpected{privilege::Error::denied};
        }
        local_seat = candidate;
    }
    if (!local_seat.has_value()) {
        return std::unexpected{privilege::Error::denied};
    }
    return privilege::filter_routes_for_local_seat(routes, *local_seat);
}

struct LocalSeatStartupConfiguration final {
    std::vector<privilege::RouteEnrollment> routes;
    privilege::RootSeatAdmissionControllerConfiguration admission;
};

[[nodiscard]] auto
local_seat_startup_configuration(const std::vector<privilege::RouteEnrollment> &routes,
                                 const privilege::UserId popup_uid,
                                 const privilege::SeatServiceExpiryConfiguration &expiry)
    -> privilege::Result<LocalSeatStartupConfiguration> {
    auto local_routes = verified_local_seat_routes(routes);
    if (!local_routes.has_value()) {
        return std::unexpected{local_routes.error()};
    }
    auto admission =
        privilege::build_seat_service_startup_configuration(*local_routes, popup_uid, expiry);
    if (!admission.has_value()) {
        return std::unexpected{admission.error()};
    }
    return LocalSeatStartupConfiguration{
        .routes = std::move(*local_routes),
        .admission = std::move(*admission),
    };
}

auto report_startup_failure(const char *const stage) -> void {
    (void)::fputs("seat-service startup stage=", stderr);
    (void)::fputs(stage, stderr);
    (void)::fputc('\n', stderr);
}

auto report_startup_input_failure(const bool popup_uid, const bool policy) -> void {
    if (!popup_uid) {
        report_startup_failure("managed-account");
        return;
    }
    if (!policy) {
        report_startup_failure("root-policy");
        return;
    }
    report_startup_failure("expiry-configuration");
}

struct InboxServices final {
    std::unique_ptr<privilege::SeatInboxSupervisor> supervisor;
    std::unique_ptr<privilege::RootSeatInboxIssuer> issuer;
    std::unique_ptr<privilege::SeatInboxManagementSocket> management;
    std::unique_ptr<privilege::SeatInboxSigningSocket> signing;
};
[[nodiscard]] auto create_inbox_services(const std::vector<privilege::RouteEnrollment> &routes,
                                         const std::filesystem::path &key,
                                         const privilege::UserId uid)
    -> privilege::Result<InboxServices> {
    const auto configuration =
        privilege::load_root_owned_seat_inbox_configuration(inbox_configuration_path);
    if (!configuration) {
        report_startup_failure("inbox-configuration");
        return std::unexpected{configuration.error()};
    }
    auto supervisor = privilege::create_root_owned_seat_inbox_supervisor(routes, *configuration);
    auto signer = privilege::create_root_owned_seat_inbox_signer(key);
    if (!supervisor) {
        report_startup_failure("inbox-supervisor");
        return std::unexpected{privilege::Error::unavailable};
    }
    if (!signer) {
        report_startup_failure("inbox-signer");
        return std::unexpected{privilege::Error::unavailable};
    }
    auto issuer =
        privilege::RootSeatInboxIssuer::create_for_supervisor(**supervisor, std::move(*signer));
    if (!issuer) {
        report_startup_failure("inbox-issuer");
        return std::unexpected{issuer.error()};
    }
    auto management = privilege::SeatInboxManagementSocket::create(uid, **supervisor);
    auto signing = privilege::SeatInboxSigningSocket::create(uid, **issuer);
    if (!management) {
        report_startup_failure("inbox-management-socket");
        return std::unexpected{privilege::Error::unavailable};
    }
    if (!signing) {
        report_startup_failure("inbox-signing-socket");
        return std::unexpected{privilege::Error::unavailable};
    }
    return InboxServices{
        .supervisor = std::move(*supervisor),
        .issuer = std::move(*issuer),
        .management = std::move(*management),
        .signing = std::move(*signing),
    };
}
} // namespace

auto main() -> int {
    if (::geteuid() != root_uid) {
        report_startup_failure("euid");
        return 1;
    }
    if (!install_signal_handlers()) {
        report_startup_failure("signal-handlers");
        return 1;
    }
    const auto popup_uid = expected_popup_uid();
    const auto policy = privilege::RootPolicy::load_root_owned(root_policy_path);
    const auto expiry =
        privilege::load_root_owned_seat_service_expiry_configuration(expiry_configuration_path);
    if (!popup_uid.has_value() || !policy.has_value() || !expiry.has_value()) {
        report_startup_input_failure(popup_uid.has_value(), policy.has_value());
        return 1;
    }
    const auto local_startup =
        local_seat_startup_configuration(policy->routes(), *popup_uid, *expiry);
    if (!local_startup.has_value()) {
        report_startup_failure("seat-service-configuration");
        return 1;
    }
    const auto signing_configuration = privilege::build_seat_signing_startup_configuration(
        local_startup->routes, local_startup->admission, *expiry);
    if (!signing_configuration.has_value()) {
        report_startup_failure("seat-signing-configuration");
        return 1;
    }
    if (!privilege::verify_root_owned_seat_key_binding(local_startup->admission.issuer.private_key,
                                                       local_startup->admission.issuer.issuer)
             .has_value()) {
        report_startup_failure("seat-key-binding");
        return 1;
    }
    auto controller =
        privilege::RootSeatAdmissionController::create_root_owned(local_startup->admission);
    auto signing_controller =
        privilege::RootSeatSigningController::create_root_owned(*signing_configuration);
    if (!controller.has_value()) {
        report_startup_failure("admission-controller");
        return 1;
    }
    if (!signing_controller.has_value()) {
        report_startup_failure("signing-controller");
        return 1;
    }
    auto inbox = create_inbox_services(local_startup->routes,
                                       local_startup->admission.issuer.private_key, *popup_uid);
    if (!inbox) {
        return 1;
    }
    const auto inbox_management_fd = inbox->management->listener_fd();
    const auto inbox_signing_fd = inbox->signing->listener_fd();
    if (!inbox_management_fd) {
        report_startup_failure("inbox-management-listener");
        return 1;
    }
    if (!inbox_signing_fd) {
        report_startup_failure("inbox-signing-listener");
        return 1;
    }
    auto admission = privilege::SeatAdmissionSocket::create(*popup_uid, **controller, *policy);
    auto context = privilege::SeatContextSocket::create(*popup_uid, (*controller)->popup_service());
    auto signing = privilege::SeatSigningSocket::create(*popup_uid, **signing_controller);
    if (!admission.has_value()) {
        report_startup_failure("admission-socket");
        return 1;
    }
    if (!context.has_value()) {
        report_startup_failure("context-socket");
        return 1;
    }
    if (!signing.has_value()) {
        report_startup_failure("signing-socket");
        return 1;
    }
    const auto admission_fd = (*admission)->listener_fd();
    const auto context_fd = (*context)->listener_fd();
    const auto signing_fd = (*signing)->listener_fd();
    if (!admission_fd.has_value()) {
        report_startup_failure("admission-listener");
        return 1;
    }
    if (!context_fd.has_value()) {
        report_startup_failure("context-listener");
        return 1;
    }
    if (!signing_fd.has_value()) {
        report_startup_failure("signing-listener");
        return 1;
    }

    while (stop_requested() == 0) {
        (*controller)->tick();
        (*signing_controller)->tick();
        inbox->supervisor->tick();
        if (!(*admission)->progress().has_value() || !(*context)->progress().has_value() ||
            !(*signing)->progress().has_value() || !inbox->management->progress().has_value() ||
            !inbox->signing->progress().has_value()) {
            report_startup_failure("event-loop-progress");
            return 1;
        }
        std::array<pollfd, 5U> ready{
            {
                {.fd = *admission_fd, .events = POLLIN, .revents = 0},
                {.fd = *context_fd, .events = POLLIN, .revents = 0},
                {.fd = *signing_fd, .events = POLLIN, .revents = 0},
                {.fd = *inbox_management_fd, .events = POLLIN, .revents = 0},
                {.fd = *inbox_signing_fd, .events = POLLIN, .revents = 0},
            },
        };
        if (::poll(ready.data(), ready.size(), loop_wait_milliseconds) < 0 && errno != EINTR) {
            report_startup_failure("event-loop-poll");
            return 1;
        }
    }
    return 0;
}
