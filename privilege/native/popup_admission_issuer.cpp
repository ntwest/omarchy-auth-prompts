#include "popup_admission_issuer.hpp"

#include "popup_admission.hpp"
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

constexpr char signer_path[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_helper_response_bytes = Limits::maximum_frame_bytes + 8'192U;

using MonotonicClock = std::chrono::steady_clock;

[[nodiscard]] auto valid_broker_identity(const MachineIdentity &identity) noexcept -> bool {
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

[[nodiscard]] auto secure_root_file(const std::filesystem::path &path, const bool private_key)
    -> bool {
    struct stat metadata{};
    const bool base =
        path.is_absolute() && ::lstat(path.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_uid == 0 && secure_root_ancestors(path) &&
        (static_cast<unsigned int>(metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U;
    if (!base) {
        return false;
    }
    if (private_key) {
        return (static_cast<unsigned int>(metadata.st_mode) &
                (static_cast<unsigned int>(S_IRWXG) | static_cast<unsigned int>(S_IRWXO))) == 0U;
    }
    return (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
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

auto terminate_and_reap(const int child_pidfd, const int child) -> void {
    constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
    (void)::syscall(SYS_pidfd_send_signal, child_pidfd, kill_signal, nullptr, 0U);
    (void)reap_child_until(child_pidfd, child, MonotonicClock::now() + cleanup_timeout);
}

[[nodiscard]] auto run_signer(const std::filesystem::path &private_key, const ByteView record)
    -> Result<Bytes> {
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
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    char purpose_option[] = "--purpose";
    char purpose[] = "popup-admission-v1";
    char key_option[] = "--key";
    std::string key_path = private_key.string();
    char *const arguments[]{
        executable, purpose_option, purpose, key_option, key_path.data(), nullptr,
    };
    char *const environment[]{nullptr};
    std::array<int, 1> child_pidfd_storage{-1};
    clone_args child_settings{};
    child_settings.flags = CLONE_PIDFD;
    // INVARIANT: clone3 writes exactly one pidfd into the supplied int storage for CLONE_PIDFD.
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
        ::execve(signer_path, arguments, environment);
        _exit(127);
    }
    (void)::close(stdin_pair[0]);
    (void)::close(stdout_pipe[1]);
    if (spawned < 0) {
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        return std::unexpected{Error::unavailable};
    }
    if (spawned > std::numeric_limits<int>::max() || child_pidfd_storage.front() < 0) {
        if (spawned <= std::numeric_limits<int>::max()) {
            constexpr int kill_signal = 9; // SIGKILL, checked by CMake for this target.
            (void)::syscall(SYS_kill, static_cast<int>(spawned), kill_signal);
        }
        (void)::close(stdin_pair[1]);
        (void)::close(stdout_pipe[0]);
        return std::unexpected{Error::unavailable};
    }
    const int child = static_cast<int>(spawned);
    const int child_pidfd = child_pidfd_storage.front();
    const bool sent = write_all_until(stdin_pair[1], record, deadline);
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
    if (*status != 0 || output->empty() || output->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{Error::denied};
    }
    return output;
}

class FixedPopupAdmissionRecordSigner final : public PopupAdmissionRecordSigner {
  public:
    explicit FixedPopupAdmissionRecordSigner(std::filesystem::path private_key)
        : private_key_{std::move(private_key)} {}

    [[nodiscard]] auto sign_popup_admission_v1(const ByteView canonical_record)
        -> Result<Bytes> override {
        constexpr std::array prefix{
            std::byte{'P'}, std::byte{'U'}, std::byte{'A'}, std::byte{1}, std::byte{0xB7},
        };
        if (canonical_record.size() < prefix.size() ||
            !std::ranges::equal(canonical_record.first(prefix.size()), prefix) ||
            canonical_record.size() > Limits::maximum_frame_bytes || ::geteuid() != 0 ||
            !secure_root_file(signer_path, false) || !secure_root_file(private_key_, true)) {
            return std::unexpected{Error::denied};
        }
        return run_signer(private_key_, canonical_record);
    }

  private:
    std::filesystem::path private_key_;
};

} // namespace

#if defined(OMARCHY_PRIVILEGE_POPUP_ADMISSION_ISSUER_TEST_ACCESS)
auto popup_admission_issuer_write_all_for_test(const int descriptor, const ByteView contents,
                                               const std::chrono::milliseconds timeout) -> bool {
    return write_all_until(descriptor, contents, MonotonicClock::now() + timeout);
}
#endif

auto RootPopupAdmissionIssuer::create_root_owned(PopupAdmissionIssuerConfiguration configuration)
    -> Result<std::unique_ptr<RootPopupAdmissionIssuer>> {
    if (!valid_broker_identity(configuration.issuer) || configuration.private_key.empty() ||
        !configuration.private_key.is_absolute() || ::geteuid() != 0 ||
        !secure_root_file(signer_path, false) ||
        !secure_root_file(configuration.private_key, true)) {
        return std::unexpected{Error::denied};
    }
    return std::make_unique<RootPopupAdmissionIssuer>(
        std::move(configuration.issuer),
        std::make_unique<FixedPopupAdmissionRecordSigner>(std::move(configuration.private_key)));
}

auto RootPopupAdmissionIssuer::create_for_testing(
    MachineIdentity issuer, std::unique_ptr<PopupAdmissionRecordSigner> signer)
    -> Result<std::unique_ptr<RootPopupAdmissionIssuer>> {
    if (!valid_broker_identity(issuer) || !signer) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<RootPopupAdmissionIssuer>(std::move(issuer), std::move(signer));
}

auto RootPopupAdmissionIssuer::issue(const PopupAdmission &admission)
    -> Result<SignedPopupAdmission> {
    if (!signer_ || admission.issuer_broker.pinned_key != issuer_.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto record = encode_popup_admission_record(admission);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto signature = signer_->sign_popup_admission_v1(*record);
    if (!signature.has_value() || signature->empty() ||
        signature->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    return SignedPopupAdmission{.admission = admission, .signature = *signature};
}

} // namespace omarchy::privilege
