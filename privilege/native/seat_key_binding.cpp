#include "seat_key_binding.hpp"

#include "seat_popup_service.hpp"

#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace omarchy::privilege {
namespace {

constexpr char ssh_keygen_path[] = "/usr/bin/ssh-keygen";
constexpr auto helper_timeout = std::chrono::seconds{5};
constexpr std::size_t maximum_public_key_output_bytes{4'096U};
constexpr std::size_t ed25519_public_blob_bytes{51U};
constexpr int kill_signal{9};  // Linux SIGKILL ABI value.
constexpr int do_not_block{1}; // Linux WNOHANG ABI value.
constexpr auto child_wait_poll_interval = std::chrono::milliseconds{10};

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

[[nodiscard]] auto regular_root_executable(const std::filesystem::path &path) -> bool {
    struct stat metadata{};
    return path.is_absolute() && ::lstat(path.c_str(), &metadata) == 0 &&
           S_ISREG(metadata.st_mode) && metadata.st_uid == 0 && secure_root_ancestors(path) &&
           (static_cast<unsigned int>(metadata.st_mode) &
            (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) == 0U &&
           (static_cast<unsigned int>(metadata.st_mode) & static_cast<unsigned int>(S_IXUSR)) != 0U;
}

[[nodiscard]] auto
private_key_metadata_is_secure(const std::filesystem::path &private_key,
                               const detail::SeatKeyBindingVerificationOptions &options) -> bool {
    struct stat metadata{};
    const bool secure =
        private_key.is_absolute() && ::lstat(private_key.c_str(), &metadata) == 0 &&
        S_ISREG(metadata.st_mode) &&
        static_cast<std::uintmax_t>(metadata.st_uid) == options.expected_owner &&
        (static_cast<unsigned int>(metadata.st_mode) &
         (static_cast<unsigned int>(S_IRWXG) | static_cast<unsigned int>(S_IRWXO))) == 0U;
    return secure && (!options.require_secure_root_ancestors || secure_root_ancestors(private_key));
}

auto close_descriptor(const int descriptor) -> void {
    if (descriptor >= 0) {
        (void)::close(descriptor);
    }
}

[[nodiscard]] auto wait_for_child_until(const int child, const MonotonicClock::time_point deadline,
                                        const SeatPopupReplyGuard *guard) -> std::optional<int> {
    for (;;) {
        if (guard != nullptr && !guard->check().has_value()) {
            return std::nullopt;
        }
        int status{};
        const int waited = ::waitpid(child, &status, do_not_block);
        if (waited == child) {
            return status;
        }
        if (waited < 0 && errno != EINTR) {
            return std::nullopt;
        }
        const auto remaining = deadline - MonotonicClock::now();
        if (remaining <= MonotonicClock::duration::zero()) {
            return std::nullopt;
        }
        const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(std::min(
            remaining,
            std::chrono::duration_cast<MonotonicClock::duration>(child_wait_poll_interval)));
        const int timeout = milliseconds.count() > std::numeric_limits<int>::max()
                                ? std::numeric_limits<int>::max()
                                : static_cast<int>(milliseconds.count());
        if (::poll(nullptr, 0U, timeout) < 0 && errno != EINTR) {
            return std::nullopt;
        }
    }
}

auto reap_child(const int child) -> void {
    for (;;) {
        int status{};
        const int waited = ::waitpid(child, &status, 0);
        if (waited == child || (waited < 0 && errno == ECHILD)) {
            return;
        }
        if (waited < 0 && errno != EINTR) {
            return;
        }
    }
}

auto terminate_child(const int child_pidfd, const int child, const int output_descriptor) -> void {
    if (child_pidfd >= 0) {
        (void)::syscall(SYS_pidfd_send_signal, child_pidfd, kill_signal, nullptr, 0U);
    }
    close_descriptor(output_descriptor);
    // pidfd_send_signal targets this child even if numeric PIDs are later reused. SIGKILL has no
    // user-space completion path, so a blocking reap prevents a lingering process or zombie.
    reap_child(child);
    close_descriptor(child_pidfd);
}

[[nodiscard]] auto close_inherited_descriptors() -> bool {
    const long result =
        ::syscall(SYS_close_range, 3U, std::numeric_limits<unsigned int>::max(), 0U);
    return result == 0L;
}

auto execute_ssh_keygen(const int null_descriptor, const int output_descriptor,
                        char *private_key_argument) -> void {
    if (null_descriptor < 0 || ::dup2(null_descriptor, STDIN_FILENO) < 0 ||
        ::dup2(output_descriptor, STDOUT_FILENO) < 0 ||
        ::dup2(null_descriptor, STDERR_FILENO) < 0 || !close_inherited_descriptors()) {
        _exit(127);
    }
    char executable[] = "/usr/bin/ssh-keygen";
    char public_option[] = "-y";
    char file_option[] = "-f";
    char *const arguments[]{
        executable, public_option, file_option, private_key_argument, nullptr,
    };
    char *const environment[]{nullptr};
    ::execve(executable, arguments, environment);
    _exit(127);
}

struct RunningSshKeygen final {
    int output_descriptor;
    int child;
    int child_pidfd;
};

[[nodiscard]] auto start_ssh_keygen(const std::filesystem::path &private_key,
                                    const bool force_pidfd_open_failure = false)
    -> Result<RunningSshKeygen> {
    if (!regular_root_executable(ssh_keygen_path)) {
        return std::unexpected{Error::denied};
    }
    int pipe_descriptors[2]{};
    if (::pipe2(pipe_descriptors, O_CLOEXEC | O_NONBLOCK) != 0) {
        return std::unexpected{Error::unavailable};
    }
    int start_descriptors[2]{};
    if (::pipe2(start_descriptors, O_CLOEXEC) != 0) {
        close_descriptor(pipe_descriptors[0]);
        close_descriptor(pipe_descriptors[1]);
        return std::unexpected{Error::unavailable};
    }
    std::string private_key_argument = private_key.string();
    const int child = ::fork();
    if (child < 0) {
        close_descriptor(pipe_descriptors[0]);
        close_descriptor(pipe_descriptors[1]);
        close_descriptor(start_descriptors[0]);
        close_descriptor(start_descriptors[1]);
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        close_descriptor(start_descriptors[1]);
        std::byte start{};
        ssize_t started{};
        do {
            started = ::read(start_descriptors[0], &start, sizeof(start));
        } while (started < 0 && errno == EINTR);
        close_descriptor(start_descriptors[0]);
        const auto expected_start_bytes = static_cast<ssize_t>(sizeof(start));
        if (started != expected_start_bytes) {
            _exit(127);
        }
        const int null_descriptor = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        execute_ssh_keygen(null_descriptor, pipe_descriptors[1], private_key_argument.data());
    }
    close_descriptor(pipe_descriptors[1]);
    close_descriptor(start_descriptors[0]);
    const int child_pidfd =
        force_pidfd_open_failure ? -1 : static_cast<int>(::syscall(SYS_pidfd_open, child, 0U));
    if (child_pidfd < 0) {
        close_descriptor(start_descriptors[1]);
        close_descriptor(pipe_descriptors[0]);
        // The child can only wait for start_descriptors[0] here. Closing its only writer makes
        // it exit before exec, so the blocking reap has no external dependency.
        reap_child(child);
        return std::unexpected{Error::unavailable};
    }
    const std::byte start{std::byte{1U}};
    const auto written = ::write(start_descriptors[1], &start, sizeof(start));
    close_descriptor(start_descriptors[1]);
    const auto expected_start_bytes = static_cast<ssize_t>(sizeof(start));
    if (written != expected_start_bytes) {
        terminate_child(child_pidfd, child, pipe_descriptors[0]);
        return std::unexpected{Error::unavailable};
    }
    return RunningSshKeygen{
        .output_descriptor = pipe_descriptors[0],
        .child = child,
        .child_pidfd = child_pidfd,
    };
}

[[nodiscard]] auto read_output_chunk(const int descriptor, Bytes &output) -> Result<bool> {
    std::array<std::byte, 512U> buffer{};
    const auto count = ::read(descriptor, buffer.data(), buffer.size());
    if (count < 0 && errno == EAGAIN) {
        return false;
    }
    if (count < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (count == 0) {
        return true;
    }
    const auto length = static_cast<std::size_t>(count);
    if (length > maximum_public_key_output_bytes - output.size()) {
        return std::unexpected{Error::denied};
    }
    output.insert(output.end(), buffer.begin(),
                  buffer.begin() + static_cast<std::ptrdiff_t>(count));
    return false;
}

[[nodiscard]] auto check_binding_guard(const SeatPopupReplyGuard *guard) -> Result<void> {
    return guard == nullptr ? Result<void>{} : guard->check();
}

[[nodiscard]] auto bounded_ssh_keygen_output(const std::filesystem::path &private_key,
                                             const bool force_pidfd_open_failure = false,
                                             const SeatPopupReplyGuard *guard = nullptr)
    -> Result<Bytes> {
    const auto before = check_binding_guard(guard);
    if (!before.has_value()) {
        return std::unexpected{before.error()};
    }
    const auto process = start_ssh_keygen(private_key, force_pidfd_open_failure);
    if (!process.has_value()) {
        return std::unexpected{process.error()};
    }
    Bytes output;
    bool pipe_closed{};
    const auto deadline = MonotonicClock::now() + helper_timeout;
    while (!pipe_closed) {
        const auto live = check_binding_guard(guard);
        if (!live.has_value()) {
            terminate_child(process->child_pidfd, process->child, process->output_descriptor);
            return std::unexpected{live.error()};
        }
        const auto remaining = deadline - MonotonicClock::now();
        if (remaining <= MonotonicClock::duration::zero()) {
            terminate_child(process->child_pidfd, process->child, process->output_descriptor);
            return std::unexpected{Error::unavailable};
        }
        const auto milliseconds = std::chrono::ceil<std::chrono::milliseconds>(remaining);
        const int timeout = milliseconds.count() > std::numeric_limits<int>::max()
                                ? std::numeric_limits<int>::max()
                                : static_cast<int>(milliseconds.count());
        pollfd ready{.fd = process->output_descriptor, .events = POLLIN, .revents = 0};
        const int polled = ::poll(&ready, 1U, guard == nullptr ? timeout : std::min(timeout, 50));
        if (polled < 0) {
            if (errno == EINTR) {
                continue;
            }
            terminate_child(process->child_pidfd, process->child, process->output_descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (polled == 0) {
            continue;
        }
        const auto read = read_output_chunk(process->output_descriptor, output);
        if (!read.has_value()) {
            terminate_child(process->child_pidfd, process->child, process->output_descriptor);
            return std::unexpected{read.error()};
        }
        pipe_closed = *read;
    }
    close_descriptor(process->output_descriptor);
    const auto status = wait_for_child_until(process->child, deadline, guard);
    if (!status.has_value()) {
        terminate_child(process->child_pidfd, process->child, -1);
        return std::unexpected{Error::unavailable};
    }
    close_descriptor(process->child_pidfd);
    if (*status != 0) {
        return std::unexpected{Error::denied};
    }
    return output;
}

[[nodiscard]] auto base64_value(const char character) -> std::optional<std::uint8_t> {
    if (character >= 'A' && character <= 'Z') {
        return static_cast<std::uint8_t>(character - 'A');
    }
    if (character >= 'a' && character <= 'z') {
        return static_cast<std::uint8_t>(character - 'a' + 26);
    }
    if (character >= '0' && character <= '9') {
        return static_cast<std::uint8_t>(character - '0' + 52);
    }
    if (character == '+') {
        return 62U;
    }
    if (character == '/') {
        return 63U;
    }
    return std::nullopt;
}

[[nodiscard]] auto decode_base64(const std::string_view input) -> std::optional<Bytes> {
    if (input.empty() || input.size() % 4U != 0U) {
        return std::nullopt;
    }
    Bytes result;
    result.reserve(input.size() / 4U * 3U);
    for (std::size_t offset{}; offset < input.size(); offset += 4U) {
        const bool penultimate_padding = input[offset + 2U] == '=';
        const bool final_padding = input[offset + 3U] == '=';
        if ((penultimate_padding && !final_padding) ||
            ((penultimate_padding || final_padding) && offset + 4U != input.size())) {
            return std::nullopt;
        }
        const auto first = base64_value(input[offset]);
        const auto second = base64_value(input[offset + 1U]);
        const auto third = penultimate_padding ? std::optional<std::uint8_t>{0U}
                                               : base64_value(input[offset + 2U]);
        const auto fourth =
            final_padding ? std::optional<std::uint8_t>{0U} : base64_value(input[offset + 3U]);
        if (!first.has_value() || !second.has_value() || !third.has_value() ||
            !fourth.has_value() || (penultimate_padding && (*second & 0x0FU) != 0U) ||
            (final_padding && !penultimate_padding && (*third & 0x03U) != 0U)) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>(static_cast<unsigned int>(*first) * 4U +
                                                static_cast<unsigned int>(*second) / 16U));
        if (!penultimate_padding) {
            result.push_back(static_cast<std::byte>(static_cast<unsigned int>(*second) * 16U +
                                                    static_cast<unsigned int>(*third) / 4U));
        }
        if (!final_padding) {
            result.push_back(static_cast<std::byte>(static_cast<unsigned int>(*third) * 64U +
                                                    static_cast<unsigned int>(*fourth)));
        }
    }
    return result;
}

[[nodiscard]] auto ed25519_public_blob(const Bytes &output) -> std::optional<Bytes> {
    // INVARIANT: Bytes is contiguous byte storage; the view lasts only for this function call.
    const std::string_view line{reinterpret_cast<const char *>(output.data()), output.size()};
    const std::size_t first_space = line.find(' ');
    if (first_space == std::string_view::npos || line.substr(0U, first_space) != "ssh-ed25519") {
        return std::nullopt;
    }
    const std::size_t key_begin = first_space + 1U;
    const std::size_t key_end = line.find_first_of(" \t\r\n", key_begin);
    if (key_begin == key_end) {
        return std::nullopt;
    }
    const auto decoded = decode_base64(line.substr(key_begin, key_end - key_begin));
    if (!decoded.has_value() || decoded->size() != ed25519_public_blob_bytes) {
        return std::nullopt;
    }
    constexpr std::array<std::byte, 15U> prefix{
        std::byte{0U},  std::byte{0U},  std::byte{0U},  std::byte{11U}, std::byte{'s'},
        std::byte{'s'}, std::byte{'h'}, std::byte{'-'}, std::byte{'e'}, std::byte{'d'},
        std::byte{'2'}, std::byte{'5'}, std::byte{'5'}, std::byte{'1'}, std::byte{'9'},
    };
    return std::equal(prefix.begin(), prefix.end(), decoded->begin()) ? decoded : std::nullopt;
}

[[nodiscard]] auto hardware_public_blob(const ByteView output) -> Result<Bytes> {
    // INVARIANT: ByteView is contiguous byte storage, borrowed only during this call.
    const std::string_view line{reinterpret_cast<const char *>(output.data()), output.size()};
    constexpr std::string_view type{"sk-ssh-ed25519@openssh.com "};
    if (!line.starts_with(type)) {
        return std::unexpected{Error::denied};
    }
    const auto key = line.substr(type.size());
    const auto decoded = decode_base64(key.substr(0U, key.find_first_of(" \t\r\n")));
    if (!decoded.has_value() || decoded->size() != 77U) {
        return std::unexpected{Error::denied};
    }
    // INVARIANT: decoded owns these bytes for the entire comparison; no view escapes.
    const std::string_view blob{reinterpret_cast<const char *>(decoded->data()), decoded->size()};
    constexpr std::string_view prefix{"\0\0\0\x1ask-ssh-ed25519@openssh.com\0\0\0\x20", 34U};
    constexpr std::string_view application{"\0\0\0\x07ssh:ntw", 11U};
    if (!blob.starts_with(prefix) || !blob.ends_with(application)) {
        return std::unexpected{Error::denied};
    }
    return *decoded;
}

class SshKeygenSeatKeyBindingProof final : public SeatKeyBindingProof {
  public:
    explicit SshKeygenSeatKeyBindingProof(const bool force_pidfd_open_failure = false,
                                          const SeatPopupReplyGuard *guard = nullptr)
        : force_pidfd_open_failure_{force_pidfd_open_failure}, guard_{guard} {}

    [[nodiscard]] auto prove(const std::filesystem::path &private_key,
                             const MachineIdentity &enrolled_identity) const
        -> Result<void> override {
        const auto output =
            bounded_ssh_keygen_output(private_key, force_pidfd_open_failure_, guard_);
        if (!output.has_value()) {
            return std::unexpected{output.error()};
        }
        const auto public_key = ed25519_public_blob(*output);
        if (!public_key.has_value() || *public_key != enrolled_identity.pinned_key) {
            return std::unexpected{Error::denied};
        }
        return {};
    }

  private:
    bool force_pidfd_open_failure_;
    const SeatPopupReplyGuard *guard_;
};

} // namespace

auto detail::decode_seat_hardware_public_key_for_testing(const ByteView output) -> Result<Bytes> {
    return hardware_public_blob(output);
}

auto detail::verify_seat_key_binding_for_testing(const std::filesystem::path &private_key,
                                                 const MachineIdentity &enrolled_identity,
                                                 const SeatKeyBindingVerificationOptions &options,
                                                 const SeatKeyBindingProof &proof) -> Result<void> {
    if ((options.require_root_caller && ::geteuid() != 0) || enrolled_identity.pinned_key.empty() ||
        !private_key_metadata_is_secure(private_key, options)) {
        return std::unexpected{Error::denied};
    }
    return proof.prove(private_key, enrolled_identity);
}

auto detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
    const std::filesystem::path &private_key, const MachineIdentity &enrolled_identity,
    const SeatKeyBindingVerificationOptions &options, const bool force_pidfd_open_failure,
    const SeatPopupReplyGuard *guard) -> Result<void> {
    const SshKeygenSeatKeyBindingProof proof{force_pidfd_open_failure, guard};
    return verify_seat_key_binding_for_testing(private_key, enrolled_identity, options, proof);
}

auto verify_root_owned_seat_key_binding(const std::filesystem::path &private_key,
                                        const MachineIdentity &enrolled_identity) -> Result<void> {
    return detail::verify_seat_key_binding_with_ssh_keygen_for_testing(
        private_key, enrolled_identity,
        {.expected_owner = 0U, .require_root_caller = true, .require_secure_root_ancestors = true});
}

auto verify_root_owned_hardware_key_binding(const std::filesystem::path &handle,
                                            const ByteView enrolled_public_key,
                                            const SeatPopupReplyGuard &guard) -> Result<void> {
    const detail::SeatKeyBindingVerificationOptions options{
        .expected_owner = 0U,
        .require_root_caller = true,
        .require_secure_root_ancestors = true,
    };
    if (::geteuid() != 0 || !private_key_metadata_is_secure(handle, options)) {
        return std::unexpected{Error::denied};
    }
    const auto output = bounded_ssh_keygen_output(handle, false, &guard);
    if (!output.has_value()) {
        return std::unexpected{output.error()};
    }
    const auto public_key = hardware_public_blob(*output);
    if (!public_key.has_value() || !std::ranges::equal(*public_key, enrolled_public_key)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

} // namespace omarchy::privilege
