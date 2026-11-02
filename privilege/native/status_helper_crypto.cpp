#include "status_helper_crypto.hpp"

#include "seat_inbox_controller.hpp"
#include "status_session.hpp"
#include "target_exchange_wire.hpp"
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
constexpr char verifier_path[] = "/usr/libexec/omarchy-privilege/privilege-verify";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
constexpr std::size_t maximum_broker_key_bytes{8'192U};
constexpr std::size_t maximum_helper_response_bytes = Limits::maximum_frame_bytes + 8'192U;

using MonotonicClock = std::chrono::steady_clock;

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
        const auto count =
            ::send(descriptor, contents.data() + offset, contents.size() - offset, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) {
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

[[nodiscard]] auto run_helper(const char *const helper, char *const arguments[],
                              const ByteView input) -> Result<Bytes> {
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
        ::execve(helper, arguments, environment);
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
    const bool sent = write_all_until(stdin_pair[1], input, deadline);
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

[[nodiscard]] auto status_purpose(const StatusSignaturePurpose purpose) -> bool {
    return purpose == StatusSignaturePurpose::recovery_status_v1;
}

[[nodiscard]] auto sign_record(const std::filesystem::path &signing_key, const ByteView record,
                               const char *const purpose) -> Result<Bytes> {
    if (record.empty() || record.size() > Limits::maximum_frame_bytes || ::geteuid() != 0 ||
        !secure_root_file(signer_path, false) || !secure_root_file(signing_key, true)) {
        return std::unexpected{Error::denied};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-broker-sign";
    char purpose_option[] = "--purpose";
    char key_option[] = "--key";
    std::string purpose_argument{purpose};
    std::string key_path = signing_key.string();
    char *const arguments[]{
        executable, purpose_option, purpose_argument.data(), key_option, key_path.data(), nullptr,
    };
    const auto signature = run_helper(signer_path, arguments, record);
    if (!signature.has_value() || signature->empty() ||
        signature->size() > Limits::maximum_frame_bytes) {
        return std::unexpected{signature.has_value() ? Error::denied : signature.error()};
    }
    return signature;
}

[[nodiscard]] auto verify_record(const MachineIdentity &identity, const ByteView record,
                                 const ByteView signature, const char *const purpose,
                                 const std::byte purpose_byte) -> Result<void> {
    if (identity.pinned_key.empty() || identity.pinned_key.size() > maximum_broker_key_bytes ||
        record.empty() || record.size() > Limits::maximum_frame_bytes || signature.empty() ||
        signature.size() > Limits::maximum_frame_bytes || ::geteuid() != 0 ||
        !secure_root_file(verifier_path, false)) {
        return std::unexpected{Error::denied};
    }
    Bytes request{
        std::byte{'P'}, std::byte{'V'}, std::byte{'R'}, std::byte{'Q'}, std::byte{1}, purpose_byte,
    };
    if (!append_field(request, identity.pinned_key) || !append_field(request, record) ||
        !append_field(request, signature)) {
        return std::unexpected{Error::denied};
    }
    char executable[] = "/usr/libexec/omarchy-privilege/privilege-verify";
    char role_option[] = "--role";
    char role[] = "broker";
    char purpose_option[] = "--purpose";
    std::string purpose_argument{purpose};
    char *const arguments[]{
        executable, role_option, role, purpose_option, purpose_argument.data(), nullptr,
    };
    const auto response = run_helper(verifier_path, arguments, request);
    if (!response.has_value() ||
        !verification_response_matches(*response, identity.pinned_key, record, purpose_byte)) {
        return std::unexpected{response.has_value() ? Error::denied : response.error()};
    }
    return {};
}

} // namespace

auto StatusHelperCrypto::create(StatusHelperCryptoConfiguration configuration)
    -> Result<std::unique_ptr<StatusHelperCrypto>> {
    if (configuration.signing_key.empty() || !configuration.signing_key.is_absolute()) {
        return std::unexpected{Error::invalid_input};
    }
    return std::make_unique<StatusHelperCrypto>(std::move(configuration));
}

auto StatusHelperCrypto::sign_status(const StatusSignaturePurpose purpose,
                                     const ByteView record) const -> Result<Bytes> {
    if (!status_purpose(purpose)) {
        return std::unexpected{Error::denied};
    }
    return sign_record(configuration_.signing_key, record, "status");
}

auto StatusHelperCrypto::verify_status(const StatusSignaturePurpose purpose,
                                       const MachineIdentity &identity, const ByteView record,
                                       const ByteView signature) const -> Result<void> {
    if (!status_purpose(purpose)) {
        return std::unexpected{Error::denied};
    }
    return verify_record(identity, record, signature, "status", std::byte{5});
}

auto StatusHelperCrypto::sign_target_result(const TargetExecutionResult &state,
                                            const MachineIdentity &target_broker) const
    -> Result<SignedTargetExecutionResult> {
    const auto record = encode_target_execution_result_record(state);
    if (!record.has_value() || target_broker.pinned_key.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto signature =
        sign_record(configuration_.signing_key, *record, "target-exchange-result-v1");
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    SignedTargetExecutionResult result{
        .state = state,
        .record = *record,
        .signature = *signature,
        .signer = target_broker,
    };
    const auto verified = verify_target_result(result, target_broker);
    return verified.has_value()
               ? Result<SignedTargetExecutionResult>{std::move(result)}
               : Result<SignedTargetExecutionResult>{std::unexpected{verified.error()}};
}

auto StatusHelperCrypto::verify_target_result(const SignedTargetExecutionResult &result,
                                              const MachineIdentity &target_broker) const
    -> Result<void> {
    if (target_broker.pinned_key.empty() || result.signer.pinned_key != target_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto canonical = encode_target_execution_result_record(result.state);
    if (!canonical.has_value() || *canonical != result.record) {
        return std::unexpected{Error::denied};
    }
    return verify_record(target_broker, result.record, result.signature,
                         "target-exchange-result-v1", std::byte{0xB8});
}

auto StatusHelperCrypto::sign_target_admission_probe(const TargetAdmissionProbe &probe,
                                                     const MachineIdentity &target_broker) const
    -> Result<SignedTargetAdmissionProbe> {
    const auto record = encode_target_admission_probe_record(probe);
    if (!record.has_value() || target_broker.pinned_key.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto signature =
        sign_record(configuration_.signing_key, *record, "target-admission-probe-v1");
    if (!signature.has_value()) {
        return std::unexpected{signature.error()};
    }
    SignedTargetAdmissionProbe result{
        .probe = probe,
        .record = *record,
        .signature = *signature,
        .signer = target_broker,
    };
    const auto verified = verify_target_admission_probe(result, target_broker);
    return verified.has_value()
               ? Result<SignedTargetAdmissionProbe>{std::move(result)}
               : Result<SignedTargetAdmissionProbe>{std::unexpected{verified.error()}};
}

auto StatusHelperCrypto::verify_target_admission_probe(const SignedTargetAdmissionProbe &probe,
                                                       const MachineIdentity &target_broker) const
    -> Result<void> {
    if (target_broker.pinned_key.empty() || probe.signer.pinned_key != target_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    const auto canonical = encode_target_admission_probe_record(probe.probe);
    if (!canonical.has_value() || *canonical != probe.record) {
        return std::unexpected{Error::denied};
    }
    return verify_record(target_broker, probe.record, probe.signature, "target-admission-probe-v1",
                         std::byte{0xBA});
}

auto StatusHelperCrypto::verify_seat_inbox_controller_claim(
    const ByteView record, const ByteView signature, const MachineIdentity &seat_broker) const
    -> Result<void> {
    const auto claim = decode_seat_inbox_controller_claim(record);
    if (!claim.has_value()) {
        return std::unexpected{claim.error()};
    }
    const auto canonical = encode_seat_inbox_controller_claim(*claim);
    if (!canonical.has_value() || canonical->size() != record.size() ||
        !std::ranges::equal(*canonical, record) ||
        claim->seat_broker.pinned_key != seat_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    return verify_record(seat_broker, record, signature, "seat-inbox-controller-v1",
                         std::byte{0xBB});
}

} // namespace omarchy::privilege
