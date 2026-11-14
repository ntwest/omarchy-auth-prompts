#include "seat_hardware_signer.hpp"

#include "protocol.hpp"
#include "root_seat_admission_controller.hpp"
#include "seat_key_binding.hpp"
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
#include <functional>
#include <iostream>
#include <limits>
#include <linux/sched.h>
#include <mutex>
#include <optional>
#include <string>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace omarchy::privilege {
namespace {

constexpr char helper_path[]{"/usr/libexec/omarchy-privilege/privilege-sign"};
constexpr char ssh_sk_helper_path[]{"/usr/lib/ssh/ssh-sk-helper"};
constexpr auto maximum_signing_time = std::chrono::seconds{120};
constexpr std::size_t maximum_pin_bytes{1'024U};
constexpr std::size_t maximum_pipe_record_bytes{4'096U};
constexpr int poll_interval_milliseconds{50};
constexpr int child_exit_signal{17}; // SIGCHLD, checked by CMake.
constexpr int kill_signal{9};        // SIGKILL, checked by CMake.
constexpr std::size_t helper_diagnostic_size{9U};
constexpr unsigned int maximum_helper_diagnostic_stage{8U};
constexpr unsigned int maximum_helper_diagnostic_error{10'000U};
constexpr unsigned int signer_precheck_stage{9U};
constexpr unsigned int signer_label_stage{10U};
constexpr unsigned int signer_binding_stage{11U};
constexpr unsigned int signer_helper_stage{12U};

class Descriptor final {
  public:
    explicit Descriptor(const int value = -1) noexcept : value_{value} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : value_{std::exchange(other.value_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return value_; }
    auto reset(const int value = -1) noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
        value_ = value;
    }

  private:
    int value_;
};

struct Pipe final {
    Descriptor input;
    Descriptor output;
};

struct HelperDiagnostic final {
    unsigned int stage{};
    int error{};
};

[[nodiscard]] auto make_pipe() -> Result<Pipe> {
    std::array<int, 2U> descriptors{};
    if (::pipe2(descriptors.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor first{descriptors[0]};
    const Descriptor second{descriptors[1]};
    // All source FDs stay above the five child destination FDs, so dup2 cannot clobber another
    // source even when the service started with a standard descriptor closed.
    Descriptor input{::fcntl(first.get(), F_DUPFD_CLOEXEC, 10)};
    Descriptor output{::fcntl(second.get(), F_DUPFD_CLOEXEC, 10)};
    if (input.get() < 0 || output.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return Pipe{.input = std::move(input), .output = std::move(output)};
}

[[nodiscard]] auto input_pipe(const ByteView contents) -> Result<Pipe> {
    auto pipe = make_pipe();
    if (!pipe.has_value()) {
        return std::unexpected{pipe.error()};
    }
    // At most PIPE_BUF bytes, with the reader still held locally. This write cannot block on a
    // helper or raise SIGPIPE. Closing the writer gives the helper an exact bounded EOF.
    if (contents.empty() || contents.size() > maximum_pipe_record_bytes ||
        ::write(pipe->output.get(), contents.data(), contents.size()) !=
            static_cast<ssize_t>(contents.size())) {
        return std::unexpected{Error::unavailable};
    }
    pipe->output.reset();
    return pipe;
}

class Child final {
  public:
    Child(const int process, const int pidfd) noexcept : process_{process}, pidfd_{pidfd} {}
    Child(const Child &) = delete;
    auto operator=(const Child &) -> Child & = delete;
    Child(Child &&) = delete;
    auto operator=(Child &&) -> Child & = delete;
    ~Child() {
        // Do this before reaping: the unreaped owned leader reserves its process-group number.
        // The group includes any ssh-sk-helper descendant, so cancellation releases hardware.
        if (reaped_) {
            return;
        }
        static_cast<void>(::syscall(SYS_kill, -process_, kill_signal));
        static_cast<void>(::syscall(SYS_pidfd_send_signal, pidfd_.get(), kill_signal, nullptr, 0U));
        int status{};
        while (::waitpid(process_, &status, 0) < 0 && errno == EINTR) {
        }
    }
    [[nodiscard]] auto status() -> Result<std::optional<int>> {
        if (reaped_) {
            return terminal_;
        }
        pollfd exited{.fd = pidfd_.get(), .events = POLLIN, .revents = 0};
        const int ready = ::poll(&exited, 1U, 0);
        if (ready < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (ready == 0) {
            return std::optional<int>{};
        }
        static_cast<void>(::syscall(SYS_kill, -process_, kill_signal));
        int status{};
        constexpr int do_not_block{1}; // Linux WNOHANG.
        const int waited = ::waitpid(process_, &status, do_not_block);
        if (waited != process_) {
            return std::unexpected{Error::unavailable};
        }
        reaped_ = true;
        terminal_ = status;
        return terminal_;
    }

  private:
    int process_;
    Descriptor pidfd_;
    bool reaped_{};
    std::optional<int> terminal_;
};

[[nodiscard]] auto read_signature_piece(const int descriptor, Bytes &signature) -> Result<bool> {
    std::array<std::byte, 4'096U> chunk{};
    const ssize_t count = ::read(descriptor, chunk.data(), chunk.size());
    if (count < 0) {
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
                   ? Result<bool>{false}
                   : Result<bool>{std::unexpected{Error::unavailable}};
    }
    if (count == 0) {
        return true;
    }
    const auto size = static_cast<std::size_t>(count);
    if (size > Limits::maximum_frame_bytes - signature.size()) {
        return std::unexpected{Error::denied};
    }
    signature.insert(signature.end(), chunk.begin(), chunk.begin() + count);
    return false;
}

[[nodiscard]] auto read_helper_diagnostic(const int descriptor) -> std::optional<HelperDiagnostic> {
    std::array<std::byte, helper_diagnostic_size> record{};
    const ssize_t count = ::read(descriptor, record.data(), record.size());
    if (count != static_cast<ssize_t>(record.size()) || record[0] != std::byte{'P'} ||
        record[1] != std::byte{'H'} || record[2] != std::byte{'D'} || record[3] != std::byte{1}) {
        return std::nullopt;
    }
    const unsigned int stage = std::to_integer<unsigned int>(record[4]);
    const unsigned int encoded_error = (std::to_integer<unsigned int>(record[5]) << 24U) |
                                       (std::to_integer<unsigned int>(record[6]) << 16U) |
                                       (std::to_integer<unsigned int>(record[7]) << 8U) |
                                       std::to_integer<unsigned int>(record[8]);
    if (stage == 0U || stage > maximum_helper_diagnostic_stage) {
        return std::nullopt;
    }
    if (encoded_error <= maximum_helper_diagnostic_error) {
        return HelperDiagnostic{.stage = stage, .error = static_cast<int>(encoded_error)};
    }
    const unsigned int magnitude = ~encoded_error + 1U;
    if (magnitude > maximum_helper_diagnostic_error) {
        return std::nullopt;
    }
    return HelperDiagnostic{.stage = stage, .error = -static_cast<int>(magnitude)};
}

[[nodiscard]] auto child_exit_code(const int status) -> int {
    return WIFEXITED(status) ? WEXITSTATUS(status)
                             : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
}

auto log_helper_failure(const std::optional<HelperDiagnostic> diagnostic, const int status)
    -> void {
    const unsigned int stage = diagnostic.has_value() ? diagnostic->stage : 0U;
    const int error = diagnostic.has_value() ? diagnostic->error : 0;
    std::cerr << "omarchy-privilege seat-hardware stage=" << stage << " error=" << error
              << " exit=" << child_exit_code(status) << '\n';
}

auto log_signer_failure(const unsigned int stage, const Error error) -> void {
    std::cerr << "omarchy-privilege seat-hardware stage=" << stage
              << " error=" << static_cast<int>(error) << " exit=0\n";
}

[[nodiscard]] auto wait_output(const int output, const bool ended,
                               const std::chrono::steady_clock::time_point deadline) -> bool {
    pollfd ready{.fd = ended ? -1 : output, .events = POLLIN, .revents = 0};
    const auto remaining =
        std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    const int wait = remaining.count() <= 0
                         ? 0
                         : static_cast<int>(std::min<std::chrono::milliseconds::rep>(
                               remaining.count(), poll_interval_milliseconds));
    return ::poll(&ready, 1U, wait) >= 0 || errno == EINTR;
}

[[nodiscard]] auto collect(Child &child, const int output, const int diagnostic,
                           const SeatHardwareApprovalGuard &guard,
                           const std::chrono::steady_clock::time_point deadline) -> Result<Bytes> {
    Bytes signature;
    bool ended{};
    for (;;) {
        const auto live = guard.check();
        if (!live.has_value()) {
            return std::unexpected{live.error()};
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return std::unexpected{Error::expired};
        }
        if (!ended) {
            const auto read = read_signature_piece(output, signature);
            if (!read.has_value()) {
                return std::unexpected{read.error()};
            }
            ended = *read;
        }
        const auto status = child.status();
        if (!status.has_value()) {
            return std::unexpected{status.error()};
        }
        if (status->has_value() && **status != 0) {
            log_helper_failure(read_helper_diagnostic(diagnostic), **status);
            return std::unexpected{Error::denied};
        }
        if (ended && status->has_value()) {
            return signature.empty() ? Result<Bytes>{std::unexpected{Error::denied}}
                                     : Result<Bytes>{std::move(signature)};
        }
        if (!wait_output(output, ended, deadline)) {
            return std::unexpected{Error::unavailable};
        }
    }
}

[[nodiscard]] auto run_helper(const std::filesystem::path &helper,
                              const std::filesystem::path &handle, const ByteView record,
                              const ByteView pin, const SeatHardwareApprovalGuard &guard,
                              const std::chrono::milliseconds timeout,
                              const char *const purpose_name) -> Result<Bytes> {
    const auto live = guard.check();
    if (!live.has_value()) {
        return std::unexpected{live.error()};
    }
    if (pin.empty() || pin.size() > maximum_pin_bytes ||
        std::ranges::find(pin, std::byte{}) != pin.end() ||
        timeout <= std::chrono::milliseconds::zero() || timeout > maximum_signing_time) {
        return std::unexpected{Error::invalid_input};
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto input = input_pipe(record);
    auto pin_input = input_pipe(pin);
    constexpr std::array admission_byte{std::byte{'A'}};
    auto admission = input_pipe(admission_byte);
    auto output = make_pipe();
    auto diagnostic = make_pipe();
    if (!input.has_value() || !pin_input.has_value() || !admission.has_value() ||
        !output.has_value() || !diagnostic.has_value() ||
        ::fcntl(output->input.get(), F_SETFL, O_NONBLOCK) != 0 ||
        ::fcntl(diagnostic->input.get(), F_SETFL, O_NONBLOCK) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor original_null{::open("/dev/null", O_WRONLY | O_CLOEXEC)};
    const Descriptor null{
        original_null.get() < 0 ? -1 : ::fcntl(original_null.get(), F_DUPFD_CLOEXEC, 10)};
    if (null.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::string executable = helper.string();
    std::string handle_path = handle.string();
    char purpose_option[]{"--purpose"};
    std::string purpose_text{purpose_name};
    char handle_option[]{"--handle"};
    char provider_option[]{"--provider"};
    char provider[]{"builtin"};
    char admission_option[]{"--admission-fd"};
    char admission_fd[]{"3"};
    char pin_option[]{"--pin-fd"};
    char pin_fd[]{"4"};
    char diagnostic_option[]{"--diagnostic-fd"};
    char diagnostic_fd[]{"5"};
    // Strings and argv are prepared before clone; the child performs only syscalls until exec.
    char *const arguments[]{
        executable.data(),
        purpose_option,
        purpose_text.data(),
        handle_option,
        handle_path.data(),
        provider_option,
        provider,
        admission_option,
        admission_fd,
        pin_option,
        pin_fd,
        diagnostic_option,
        diagnostic_fd,
        nullptr,
    };
    char ssh_sk_helper[] = "SSH_SK_HELPER=/usr/lib/ssh/ssh-sk-helper";
    char *const environment[]{ssh_sk_helper, nullptr};
    std::array<int, 1U> pidfd{-1};
    clone_args settings{};
    settings.flags = CLONE_PIDFD;
    settings.pidfd = std::bit_cast<std::uintptr_t>(pidfd.data());
    settings.exit_signal = child_exit_signal;
    const long spawned = ::syscall(SYS_clone3, &settings, sizeof(settings));
    if (spawned == 0) {
        if (::setsid() < 0 || ::dup2(input->input.get(), STDIN_FILENO) < 0 ||
            ::dup2(output->output.get(), STDOUT_FILENO) < 0 ||
            ::dup2(null.get(), STDERR_FILENO) < 0 || ::dup2(admission->input.get(), 3) < 0 ||
            ::dup2(pin_input->input.get(), 4) < 0 || ::dup2(diagnostic->output.get(), 5) < 0 ||
            ::syscall(SYS_close_range, 6U, std::numeric_limits<unsigned int>::max(), 0U) != 0) {
            _exit(127);
        }
        ::execve(executable.c_str(), arguments, environment);
        _exit(127);
    }
    if (spawned < 0) {
        return std::unexpected{Error::unavailable};
    }
    Child child{static_cast<int>(spawned), pidfd.front()};
    input->input.reset();
    pin_input->input.reset();
    admission->input.reset();
    output->output.reset();
    diagnostic->output.reset();
    return collect(child, output->input.get(), diagnostic->input.get(), guard, deadline);
}

[[nodiscard]] auto secure_root_executable(const std::filesystem::path &path) -> bool {
    if (!path.is_absolute()) {
        return false;
    }
    std::filesystem::path current{"/"};
    for (const auto &component : path.parent_path().relative_path()) {
        current /= component;
        struct stat parent{};
        if (::lstat(current.c_str(), &parent) != 0 || !S_ISDIR(parent.st_mode) ||
            parent.st_uid != 0 || std::bit_and<mode_t>{}(parent.st_mode, S_IWGRP | S_IWOTH) != 0U) {
            return false;
        }
    }
    struct stat metadata{};
    return ::lstat(path.c_str(), &metadata) == 0 && S_ISREG(metadata.st_mode) &&
           metadata.st_uid == 0 &&
           std::bit_and<mode_t>{}(metadata.st_mode, S_IWGRP | S_IWOTH) == 0U &&
           std::bit_and<mode_t>{}(metadata.st_mode, S_IXUSR) != 0U;
}

} // namespace

auto detail::run_seat_hardware_helper_for_testing(const std::filesystem::path &helper,
                                                  const std::filesystem::path &handle,
                                                  const ByteView record, const ByteView pin,
                                                  const SeatHardwareApprovalGuard &guard,
                                                  const std::chrono::milliseconds timeout)
    -> Result<Bytes> {
    return run_helper(helper, handle, record, pin, guard, timeout, "approval-v2");
}

auto RootSeatHardwareSigner::sign(const ApprovalRecordV2 &record, const ByteView pin,
                                  const SeatHardwareApprovalGuard &guard) -> Result<Bytes> {
    const std::unique_lock lock{hardware_mutex_, std::try_to_lock};
    if (!lock.owns_lock()) {
        log_signer_failure(signer_precheck_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    if (::geteuid() != 0 || !secure_root_executable(helper_path) ||
        !secure_root_executable(ssh_sk_helper_path)) {
        log_signer_failure(signer_precheck_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto label = policy_.label_for_displayed_key(record.selected_key);
    const auto enrolled = policy_.public_key_for_selected(record.selected_key);
    const auto canonical = encode_approval_record_v2(record);
    if (!label.has_value() || !enrolled.has_value()) {
        log_signer_failure(signer_label_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    if (!canonical.has_value()) {
        log_signer_failure(signer_label_stage, canonical.error());
        return std::unexpected{canonical.error()};
    }
    if (!std::ranges::equal(
            *label, std::array{std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'6'}}) &&
        !std::ranges::equal(
            *label, std::array{std::byte{'0'}, std::byte{'4'}, std::byte{'0'}, std::byte{'7'}})) {
        log_signer_failure(signer_label_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    std::string name;
    for (const std::byte value : *label) {
        name.push_back(static_cast<char>(value));
    }
    const std::filesystem::path handle =
        std::filesystem::path{"/etc/omarchy-privilege/handles"} / name;
    const auto binding = verify_root_owned_hardware_key_binding(handle, *enrolled, guard);
    if (!binding.has_value()) {
        log_signer_failure(signer_binding_stage, binding.error());
        return std::unexpected{binding.error()};
    }
    const auto signature = run_helper(helper_path, handle, *canonical, pin, guard,
                                      maximum_signing_time, onward_approval_helper_purpose(record));
    if (!signature.has_value()) {
        log_signer_failure(signer_helper_stage, signature.error());
    }
    return signature;
}

} // namespace omarchy::privilege
