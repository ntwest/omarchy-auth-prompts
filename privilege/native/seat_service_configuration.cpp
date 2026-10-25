#include "seat_service_configuration.hpp"
#include "broker.hpp"
#include "root_seat_admission_controller.hpp"
#include "root_seat_signing_controller.hpp"
#include "seat_challenge_verifier.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <optional>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_configuration_bytes{1'024U};
constexpr std::string_view admission_name{"admission_open_milliseconds"};
constexpr std::string_view reply_name{"maximum_reply_milliseconds"};
constexpr auto maximum_admission = std::chrono::seconds{2};
constexpr UserId managed_uid{1000U};
constexpr char seat_private_key_path[]{"/var/lib/omarchy-privilege/identity/seat-broker-ed25519"};
constexpr char omarchy_path[]{"/usr/share/omarchy/bin/omarchy"};
constexpr char seat_name[]{"seat0"};

[[nodiscard]] auto is_secure_root_configuration(const struct stat &metadata) -> bool {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == 0 &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
           metadata.st_size > 0 &&
           std::cmp_less_equal(metadata.st_size, maximum_configuration_bytes);
}

[[nodiscard]] auto equal_timespec(const struct timespec &left, const struct timespec &right)
    -> bool {
    return left.tv_sec == right.tv_sec && left.tv_nsec == right.tv_nsec;
}

[[nodiscard]] auto unchanged_configuration_metadata(const struct stat &opened,
                                                    const struct stat &after_read) -> bool {
    return after_read.st_dev == opened.st_dev && after_read.st_ino == opened.st_ino &&
           after_read.st_uid == opened.st_uid && after_read.st_mode == opened.st_mode &&
           after_read.st_size == opened.st_size &&
           equal_timespec(after_read.st_mtim, opened.st_mtim) &&
           equal_timespec(after_read.st_ctim, opened.st_ctim);
}

[[nodiscard]] auto enrolled_seat_identity(const std::vector<RouteEnrollment> &routes)
    -> std::optional<MachineIdentity> {
    std::optional<MachineIdentity> identity;
    for (const RouteEnrollment &route : routes) {
        const bool relevant =
            std::ranges::find(route.caller_uids, managed_uid) != route.caller_uids.end() ||
            std::ranges::find(route.administrator_uids, managed_uid) !=
                route.administrator_uids.end();
        if (!relevant || route.seat_broker.pinned_key.empty()) {
            continue;
        }
        if (identity.has_value() && identity->pinned_key != route.seat_broker.pinned_key) {
            return std::nullopt;
        }
        identity = route.seat_broker;
    }
    return identity;
}

[[nodiscard]] auto valid_expiry(const SeatServiceExpiryConfiguration &expiry) -> bool {
    return expiry.admission_open_lifetime > std::chrono::nanoseconds{0} &&
           expiry.admission_open_lifetime <= maximum_admission &&
           expiry.maximum_reply_lifetime >= expiry.admission_open_lifetime &&
           expiry.maximum_reply_lifetime <= Limits::maximum_approval_duration;
}

[[nodiscard]] auto milliseconds(std::string_view value) -> std::optional<std::chrono::nanoseconds> {
    unsigned long long parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (error != std::errc{} || end != value.data() + value.size() || parsed == 0U ||
        parsed >
            static_cast<unsigned long long>(std::numeric_limits<long long>::max() / 1'000'000LL)) {
        return std::nullopt;
    }
    return std::chrono::milliseconds{static_cast<long long>(parsed)};
}

} // namespace

auto detail::validate_root_owned_seat_service_configuration_snapshot(
    const SeatServiceConfigurationSnapshot &snapshot) -> Result<SeatServiceExpiryConfiguration> {
    if (!is_secure_root_configuration(snapshot.opened) ||
        !unchanged_configuration_metadata(snapshot.opened, snapshot.after_read) ||
        snapshot.bytes_read <= 0 || !std::cmp_equal(snapshot.bytes_read, snapshot.opened.st_size) ||
        std::cmp_greater(snapshot.bytes_read, maximum_configuration_bytes) ||
        snapshot.contents.size() != static_cast<std::size_t>(snapshot.bytes_read)) {
        return std::unexpected{Error::denied};
    }
    return parse_seat_service_expiry_configuration(snapshot.contents);
}

auto parse_seat_service_expiry_configuration(const ByteView document)
    -> Result<SeatServiceExpiryConfiguration> {
    if (document.empty() || document.size() > maximum_configuration_bytes) {
        return std::unexpected{Error::invalid_input};
    }
    // INVARIANT: byte storage is contiguous and is viewed only for ASCII configuration parsing.
    std::string_view input{reinterpret_cast<const char *>(document.data()), document.size()};
    std::optional<std::chrono::nanoseconds> admission;
    std::optional<std::chrono::nanoseconds> reply;
    while (!input.empty()) {
        const std::size_t end = input.find('\n');
        const std::string_view line = input.substr(0U, end);
        input = end == std::string_view::npos ? std::string_view{} : input.substr(end + 1U);
        const std::size_t separator = line.find('=');
        if (line.empty() || separator == std::string_view::npos ||
            line.find('=', separator + 1U) != std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const auto value = milliseconds(line.substr(separator + 1U));
        if (!value.has_value()) {
            return std::unexpected{Error::invalid_input};
        }
        if (line.substr(0U, separator) == admission_name && !admission.has_value()) {
            admission = *value;
        } else if (line.substr(0U, separator) == reply_name && !reply.has_value()) {
            reply = *value;
        } else {
            return std::unexpected{Error::invalid_input};
        }
    }
    if (!admission.has_value() || !reply.has_value() || *admission > maximum_admission ||
        *reply < *admission || *reply > Limits::maximum_approval_duration) {
        return std::unexpected{Error::denied};
    }
    return SeatServiceExpiryConfiguration{
        .admission_open_lifetime = *admission,
        .maximum_reply_lifetime = *reply,
    };
}

auto load_root_owned_seat_service_expiry_configuration(const std::filesystem::path &path)
    -> Result<SeatServiceExpiryConfiguration> {
    if (::geteuid() != 0 || !path.is_absolute()) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::denied};
    }
    struct stat metadata{};
    const bool secure =
        ::fstat(descriptor, &metadata) == 0 && is_secure_root_configuration(metadata);
    std::array<std::byte, maximum_configuration_bytes + 1U> contents{};
    const ssize_t count = secure ? ::read(descriptor, contents.data(), contents.size()) : -1;
    struct stat current{};
    const bool current_read = ::fstat(descriptor, &current) == 0;
    static_cast<void>(::close(descriptor));
    if (!current_read) {
        return std::unexpected{Error::denied};
    }
    const std::size_t contents_size =
        count > 0 && std::cmp_less_equal(count, maximum_configuration_bytes)
            ? static_cast<std::size_t>(count)
            : 0U;
    return detail::validate_root_owned_seat_service_configuration_snapshot({
        .contents = ByteView{contents.data(), contents_size},
        .opened = metadata,
        .after_read = current,
        .bytes_read = count,
    });
}

auto build_seat_service_startup_configuration(const std::vector<RouteEnrollment> &routes,
                                              const UserId popup_uid,
                                              const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatAdmissionControllerConfiguration> {
    const auto identity = enrolled_seat_identity(routes);
    if (popup_uid == 0U || !valid_expiry(expiry) || !identity.has_value()) {
        return std::unexpected{Error::denied};
    }
    return RootSeatAdmissionControllerConfiguration{
        .admission_policy =
            {
                .maximum_active = 1U,
                .maximum_tracked_requests = 64U,
                .admission_open_lifetime = expiry.admission_open_lifetime,
                .maximum_reply_lifetime = expiry.maximum_reply_lifetime,
            },
        .lock_source =
            {
                .uid = popup_uid,
                .seat = seat_name,
                .omarchy_path = omarchy_path,
            },
        .popup_uid = popup_uid,
        .issuer =
            {
                .private_key = std::filesystem::path{seat_private_key_path},
                .issuer = *identity,
            },
    };
}

auto build_seat_signing_startup_configuration(
    const std::vector<RouteEnrollment> &routes,
    const RootSeatAdmissionControllerConfiguration &admission,
    const SeatServiceExpiryConfiguration &expiry)
    -> Result<RootSeatSigningControllerConfiguration> {
    const auto enrolled = enrolled_seat_identity(routes);
    if (!valid_expiry(expiry) || !enrolled.has_value() || admission.popup_uid != managed_uid ||
        admission.lock_source.uid != managed_uid || admission.lock_source.seat != seat_name ||
        admission.lock_source.omarchy_path != omarchy_path ||
        admission.issuer.issuer.pinned_key != enrolled->pinned_key ||
        admission.issuer.private_key != seat_private_key_path) {
        return std::unexpected{Error::denied};
    }
    return RootSeatSigningControllerConfiguration{
        .routes = routes,
        .lock_source = admission.lock_source,
        .issuer =
            {
                .private_key = admission.issuer.private_key,
                .issuer = admission.issuer.issuer,
            },
        .policy =
            {
                .maximum_active = Limits::maximum_pending_jobs_per_uid,
                .retention_lifetime = expiry.maximum_reply_lifetime,
            },
    };
}

auto build_seat_observation_route_configuration(const RouteEnrollment &enrolled,
                                                const ChallengeV2 &challenge,
                                                const MachineIdentity &local_seat_broker,
                                                const BootIdentity &local_seat_boot)
    -> Result<SeatChallengeVerifierConfiguration> {
    const auto nonzero_boot = [](const BootIdentity &boot) {
        return boot.value.size() == 32U &&
               std::ranges::any_of(boot.value,
                                   [](const std::byte value) { return value != std::byte{}; });
    };
    if (enrolled.route.id.value != challenge.route_id.value ||
        !std::ranges::any_of(enrolled.route.id.value,
                             [](const std::byte value) { return value != std::byte{}; }) ||
        enrolled.route.target.pinned_key.empty() || enrolled.route.seat.pinned_key.empty() ||
        enrolled.target_broker.pinned_key.empty() || enrolled.seat_broker.pinned_key.empty() ||
        enrolled.seat_broker.pinned_key != local_seat_broker.pinned_key ||
        enrolled.route.target.pinned_key != challenge.target.pinned_key ||
        enrolled.route.seat.pinned_key != challenge.seat.pinned_key ||
        !nonzero_boot(challenge.broker_boot_identity) || !nonzero_boot(local_seat_boot)) {
        return std::unexpected{Error::denied};
    }
    return SeatChallengeVerifierConfiguration{
        .target_broker = enrolled.target_broker,
        .target_boot_identity = challenge.broker_boot_identity,
        .seat_broker = enrolled.seat_broker,
        .route_target = enrolled.route.target,
        .route_seat = enrolled.route.seat,
        .route_id = enrolled.route.id,
        .seat_boot_identity = local_seat_boot,
    };
}

} // namespace omarchy::privilege
