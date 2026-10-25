// Inactive root seat service. Installation and activation are deliberately separate.
#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_admission_socket.hpp"
#include "seat_context_socket.hpp"
#include "seat_hardware_signer.hpp"
#include "seat_key_binding.hpp"
#include "seat_service_configuration.hpp"
#include "seat_signing_socket.hpp"
#include "types.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <expected>
#include <filesystem>
#include <optional>
#include <pwd.h>
#include <sys/poll.h>
#include <unistd.h>

namespace {

namespace privilege = omarchy::privilege;

constexpr privilege::UserId root_uid{0U};
constexpr privilege::UserId managed_uid{1000U};
constexpr char managed_account[]{"ntw"};
constexpr char root_policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char expiry_configuration_path[]{"/etc/omarchy-privilege/seat-service-v1.conf"};
constexpr int loop_wait_milliseconds{25};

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

} // namespace

auto main() -> int {
    if (::geteuid() != root_uid || !install_signal_handlers()) {
        return 1;
    }
    const auto popup_uid = expected_popup_uid();
    const auto policy = privilege::RootPolicy::load_root_owned(root_policy_path);
    const auto expiry =
        privilege::load_root_owned_seat_service_expiry_configuration(expiry_configuration_path);
    if (!popup_uid.has_value() || !policy.has_value() || !expiry.has_value()) {
        return 1;
    }
    const auto configuration =
        privilege::build_seat_service_startup_configuration(policy->routes(), *popup_uid, *expiry);
    if (!configuration.has_value()) {
        return 1;
    }
    const auto signing_configuration = privilege::build_seat_signing_startup_configuration(
        policy->routes(), *configuration, *expiry);
    if (!signing_configuration.has_value()) {
        return 1;
    }
    if (!privilege::verify_root_owned_seat_key_binding(configuration->issuer.private_key,
                                                       configuration->issuer.issuer)
             .has_value()) {
        return 1;
    }
    auto controller = privilege::RootSeatAdmissionController::create_root_owned(*configuration);
    auto signing_controller =
        privilege::RootSeatSigningController::create_root_owned(*signing_configuration);
    if (!controller.has_value() || !signing_controller.has_value()) {
        return 1;
    }
    privilege::RootSeatHardwareSigner hardware_signer{*policy};
    auto admission =
        privilege::SeatAdmissionSocket::create(*popup_uid, **controller, &hardware_signer);
    auto context = privilege::SeatContextSocket::create(*popup_uid, (*controller)->popup_service());
    auto signing = privilege::SeatSigningSocket::create(*popup_uid, **signing_controller);
    if (!admission.has_value() || !context.has_value() || !signing.has_value()) {
        return 1;
    }
    const auto admission_fd = (*admission)->listener_fd();
    const auto context_fd = (*context)->listener_fd();
    const auto signing_fd = (*signing)->listener_fd();
    if (!admission_fd.has_value() || !context_fd.has_value() || !signing_fd.has_value()) {
        return 1;
    }

    while (stop_requested() == 0) {
        (*controller)->tick();
        (*signing_controller)->tick();
        if (!(*admission)->progress().has_value() || !(*context)->progress().has_value() ||
            !(*signing)->progress().has_value()) {
            return 1;
        }
        std::array<pollfd, 3U> ready{
            {
                {.fd = *admission_fd, .events = POLLIN, .revents = 0},
                {.fd = *context_fd, .events = POLLIN, .revents = 0},
                {.fd = *signing_fd, .events = POLLIN, .revents = 0},
            },
        };
        if (::poll(ready.data(), ready.size(), loop_wait_milliseconds) < 0 && errno != EINTR) {
            return 1;
        }
    }
    return 0;
}
