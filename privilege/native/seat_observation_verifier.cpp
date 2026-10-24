#include "seat_observation_verifier.hpp"

#include "seat_boot_proof.hpp"
#include "seat_observation.hpp"
#include "seat_observation_wire.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <linux/sched.h>
#include <memory>
#include <optional>
#include <string>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr char verifier_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_helper_response_bytes = Limits::maximum_frame_bytes + 8'192U;
constexpr std::size_t maximum_signature_bytes = Limits::maximum_frame_bytes;

using MonotonicClock = std::chrono::steady_clock;

[[nodiscard]] auto valid_seat_identity(const MachineIdentity &identity) noexcept -> bool {
    constexpr std::array<unsigned char, 11> ed25519_name{
        's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9',
    };
    if (identity.pinned_key.size() != 51U ||
        std::to_integer<unsigned char>(identity.pinned_key[0]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[1]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[2]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[3]) != ed25519_name.size() ||
        std::to_integer<unsigned char>(identity.pinned_key[15]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[16]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[17]) != 0U ||
        std::to_integer<unsigned char>(identity.pinned_key[18]) != 32U) {
        return false;
    }
    for (std::size_t index{}; index < ed25519_name.size(); ++index) {
        if (std::to_integer<unsigned char>(identity.pinned_key[4U + index]) !=
            ed25519_name[index]) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    const std::filesystem::path parent = path.parent_path();
    if (!parent.is_absolute()) {
        return false;
    }
    int descriptor = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return false;
    }
    for (const std::filesystem::path &component : parent.relative_path()) {
        const std::string name = component.string();
        const int child =
            ::openat(descriptor, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        (void)::close(descriptor);
        if (child < 0) {
            return false;
        }
        struct stat metadata{};
        const bool secure =
            ::fstat(child, &metadata) == 0 && S_ISDIR(metadata.st_mode) && metadata.st_uid == 0 &&
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
        if (!secure) {
            (void)::close(child);
            return false;
        }
        descriptor = child;
    }
    (void)::close(descriptor);
    return true;
}

[[nodiscard]] auto secure_root_verifier() -> bool {
    const std::filesystem::path path{verifier_path};
    struct stat metadata{};
    return path.is_absolute() && ::lstat(path.c_str(), &metadata) == 0 &&
           S_ISREG(metadata.st_mode) && metadata.st_uid == 0 && secure_root_ancestors(path) &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
           (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
}

[[nodiscard]] auto milliseconds_until(const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    const auto remaining = deadline - MonotonicClock::now();
    if (remaining <= MonotonicClock::duration::zero()) {
        return std::nullopt;
    }
    const auto rounded = std::chrono::ceil<std::chrono::milliseconds>(remaining);
    if (rounded.count() > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(rounded.count());
}

[[nodiscard]] auto wait_for_descriptor(const int descriptor, const short events,
                                       const MonotonicClock::time_point deadline) -> bool {
    for (;;) {
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return false;
        }
        pollfd ready{.fd = descriptor, .events = events, .revents = 0};
        const int polled = ::poll(&ready, 1U, *timeout);
        if (polled < 0 && errno == EINTR) {
            continue;
        }
        return polled > 0;
    }
}

[[nodiscard]] auto write_all_until(const int descriptor, const ByteView contents,
                                   const MonotonicClock::time_point deadline) -> bool {
    std::size_t offset{};
    while (offset < contents.size()) {
        if (!wait_for_descriptor(descriptor, POLLOUT, deadline)) {
            return false;
        }
        const auto count = ::send(descriptor, contents.data() + offset, contents.size() - offset,
                                  MSG_NOSIGNAL | MSG_DONTWAIT);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto read_all_until(const int descriptor, const MonotonicClock::time_point deadline)
    -> Result<Bytes> {
    Bytes contents;
    std::array<std::byte, 4096> buffer{};
    for (;;) {
        if (!wait_for_descriptor(descriptor, POLLIN, deadline)) {
            return std::unexpected{Error::unavailable};
        }
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            return contents;
        }
        const auto read_size = static_cast<std::size_t>(count);
        if (read_size > maximum_helper_response_bytes - contents.size()) {
            return std::unexpected{Error::unavailable};
        }
        contents.insert(contents.end(), buffer.begin(),
                        buffer.begin() + static_cast<std::ptrdiff_t>(count));
    }
}

[[nodiscard]] auto reap_child_until(const int child_pidfd, const int child,
                                    const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    for (;;) {
        int status{};
        constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
        const int waited = ::waitpid(child, &status, do_not_block);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        if (!wait_for_descriptor(child_pidfd, POLLIN, deadline)) {
            return std::nullopt;
        }
    }
}

[[nodiscard]] auto reap_child_without_pidfd_until(const int child,
                                                  const MonotonicClock::time_point deadline)
    -> std::optional<int> {
    for (;;) {
        int status{};
        constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
        const int waited = ::waitpid(child, &status, do_not_block);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        const auto timeout = milliseconds_until(deadline);
        if (!timeout.has_value()) {
            return std::nullopt;
        }
        constexpr int poll_interval_milliseconds = 10;
        const int waited_milliseconds = std::min(*timeout, poll_interval_milliseconds);
        if (::poll(nullptr, 0U, waited_milliseconds) < 0 && errno != EINTR) {
            return std::nullopt;
        }
    }
}

auto terminate_and_reap(const int child_pidfd, const int child) -> void {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    const long sent = ::syscall(SYS_pidfd_send_signal, child_pidfd, kill_signal, nullptr, 0U);
    if (sent != 0) {
        (void)::syscall(SYS_kill, child, kill_signal);
    }
    const auto deadline = MonotonicClock::now() + cleanup_timeout;
    const auto reaped = reap_child_until(child_pidfd, child, deadline);
    if (!reaped.has_value()) {
        (void)reap_child_without_pidfd_until(child, deadline);
    }
}

[[nodiscard]] auto run_verifier(const ByteView request, const bool boot_proof) -> Result<Bytes> {
    const auto deadline = MonotonicClock::now() + helper_timeout;
    std::array<int, 2> stdin_pair{};
    std::array<int, 2> stdout_pipe{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, stdin_pair.data()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    if (::pipe2(stdout_pipe.data(), O_CLOEXEC) != 0) {
        (void)::close(stdin_pair[0]);
        (void)::close(stdin_pair[1]);
        return std::unexpected{Error::unavailable};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    char role_option[] = "--role";
    char role[] = "broker";
    char purpose_option[] = "--purpose";
    char observation_purpose[] = "seat-observation-v1";
    char boot_proof_purpose[] = "seat-boot-proof-v1";
    char *const purpose = boot_proof ? boot_proof_purpose : observation_purpose;
    char *const arguments[]{executable, role_option, role, purpose_option, purpose, nullptr};
    char *const environment[]{nullptr};
    std::array<int, 1> child_pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    child_settings.pidfd = std::bit_cast<std::uintptr_t>(child_pidfd_storage.data());
    constexpr int child_exit_signal = 17; // SIGCHLD, checked by CMake for this target.
    child_settings.exit_signal = child_exit_signal;
    const long spawned = ::syscall(SYS_clone3, &child_settings, sizeof(child_settings));
    if (spawned == 0) {
        if (::dup2(stdin_pair[0], STDIN_FILENO) < 0 || ::dup2(stdout_pipe[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        const int null_descriptor = ::open("/dev/null", O_WRONLY);
        if (null_descriptor < 0 || ::dup2(null_descriptor, STDERR_FILENO) < 0 ||
            ::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
            _exit(127);
        }
        ::execve(verifier_path, arguments, environment);
        _exit(127);
    }
    (void)::close(stdin_pair[0]);
    (void)::close(stdout_pipe[1]);
    if (spawned < 0) {
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        return std::unexpected{Error::unavailable};
    }
    const int child = static_cast<int>(spawned);
    const int child_pidfd = child_pidfd_storage.front();
    if (child_pidfd < 0) {
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
        (void)::syscall(SYS_kill, child, kill_signal);
        int ignored_status{};
        (void)::waitpid(child, &ignored_status, 0);
        return std::unexpected{Error::unavailable};
    }
    const bool sent = write_all_until(stdin_pair[1], request, deadline);
    (void)::close(stdin_pair[1]);
    const auto output = sent ? read_all_until(stdout_pipe[0], deadline)
                             : Result<Bytes>{std::unexpected{Error::unavailable}};
    (void)::close(stdout_pipe[0]);
    const auto status =
        output.has_value() ? reap_child_until(child_pidfd, child, deadline) : std::nullopt;
    if (!output.has_value() || !status.has_value()) {
        terminate_and_reap(child_pidfd, child);
        (void)::close(child_pidfd);
        return std::unexpected{Error::unavailable};
    }
    (void)::close(child_pidfd);
    if (*status != 0) {
        return std::unexpected{Error::denied};
    }
    return output;
}

[[nodiscard]] auto append_field(Bytes &target, const ByteView field) -> bool {
    if (field.size() > std::numeric_limits<std::uint32_t>::max() ||
        target.size() > Limits::maximum_frame_bytes - sizeof(std::uint32_t) ||
        field.size() > Limits::maximum_frame_bytes - target.size() - sizeof(std::uint32_t)) {
        return false;
    }
    const auto size = static_cast<std::uint32_t>(field.size());
    for (int shift = 24; shift >= 0; shift -= 8) {
        target.push_back(static_cast<std::byte>(size >> static_cast<unsigned int>(shift)));
    }
    target.insert(target.end(), field.begin(), field.end());
    return true;
}

[[nodiscard]] auto verification_response_matches(const ByteView response, const ByteView key,
                                                 const ByteView record, const std::byte purpose)
    -> bool {
    const std::array<std::byte, 6> prefix{
        std::byte{'P'}, std::byte{'V'}, std::byte{'F'}, std::byte{'Y'}, std::byte{1}, purpose,
    };
    if (response.size() < prefix.size() ||
        !std::ranges::equal(response.first(prefix.size()), prefix)) {
        return false;
    }
    std::size_t cursor = prefix.size();
    const auto parse = [&response, &cursor](const ByteView expected) -> bool {
        if (cursor > response.size() || response.size() - cursor < sizeof(std::uint32_t)) {
            return false;
        }
        std::uint32_t size{};
        for (unsigned int index{}; index < sizeof(std::uint32_t); ++index) {
            size = (size << 8U) | std::to_integer<std::uint8_t>(response[cursor++]);
        }
        if (size != expected.size() || response.size() - cursor < size) {
            return false;
        }
        const bool equal = std::ranges::equal(response.subspan(cursor, size), expected);
        cursor += size;
        return equal;
    };
    return parse(key) && parse(record) && cursor == response.size();
}

[[nodiscard]] auto verify_record(const ByteView key, const ByteView record,
                                 const ByteView signature, const std::byte purpose,
                                 const bool boot_proof) -> Result<void> {
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1}, purpose,
    };
    if (!append_field(request, key) || !append_field(request, record) ||
        !append_field(request, signature)) {
        return std::unexpected{Error::denied};
    }
    const auto response = run_verifier(request, boot_proof);
    if (!response.has_value() || !verification_response_matches(*response, key, record, purpose)) {
        return std::unexpected{response.has_value() ? Error::denied : response.error()};
    }
    return {};
}

} // namespace

#if defined(OMARCHY_PRIVILEGE_SEAT_OBSERVATION_VERIFIER_TEST_ACCESS)
auto seat_observation_verifier_terminate_for_test(const int child_pidfd, const int child) -> void {
    terminate_and_reap(child_pidfd, child);
}
#endif

auto RootSeatObservationVerifier::create(MachineIdentity seat_identity)
    -> Result<std::unique_ptr<RootSeatObservationVerifier>> {
    if (!valid_seat_identity(seat_identity) || ::geteuid() != 0 || !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RootSeatObservationVerifier>(std::move(seat_identity));
}

auto RootSeatObservationVerifier::verify_seat_observation(
    const SeatObservationSignaturePurpose purpose, const MachineIdentity &identity,
    const SeatObservation &observation, const ByteView signature) const -> Result<void> {
    if (purpose != SeatObservationSignaturePurpose::seat_observation_v1 ||
        !valid_seat_identity(identity) || identity.pinned_key != seat_identity_.pinned_key ||
        observation.context.seat_broker.pinned_key != seat_identity_.pinned_key ||
        signature.empty() || signature.size() > maximum_signature_bytes || ::geteuid() != 0 ||
        !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    const auto record = encode_seat_observation_record(observation);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    return verify_record(seat_identity_.pinned_key, *record, signature, std::byte{0xB6}, false);
}

auto RootSeatObservationVerifier::verify(const MachineIdentity &issuer, const ByteView record,
                                         const ByteView signature) const -> Result<void> {
    if (!valid_seat_identity(issuer) || issuer.pinned_key != seat_identity_.pinned_key ||
        signature.empty() || signature.size() > maximum_signature_bytes || ::geteuid() != 0 ||
        !secure_root_verifier()) {
        return std::unexpected{Error::denied};
    }
    const auto proof = decode_seat_boot_proof_record(record);
    if (!proof.has_value() || proof->seat_broker.pinned_key != seat_identity_.pinned_key) {
        return std::unexpected{Error::denied};
    }
    return verify_record(seat_identity_.pinned_key, record, signature, std::byte{0xB9}, true);
}

} // namespace omarchy::privilege
