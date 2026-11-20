#include "seat_hardware_signer.hpp"

#include "approval_verification.hpp"
#include "broker.hpp"
#include "protocol.hpp"
#include "root_seat_admission_controller.hpp"
#include "seat_fido_census.hpp"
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
#include <span>
#include <string>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr char helper_path[]{"/usr/libexec/omarchy-privilege/privilege-sign"};
constexpr char ssh_sk_helper_path[]{"/usr/lib/ssh/ssh-sk-helper"};
constexpr char handles_directory[]{"/etc/omarchy-privilege/handles"};
constexpr char hidraw_class_path[]{"/sys/class/hidraw"};
constexpr char boot_id_path[]{"/proc/sys/kernel/random/boot_id"};
constexpr auto maximum_signing_time = std::chrono::seconds{120};
// One PIN check and touch must still fit before a try starts.
constexpr auto minimum_try_time = std::chrono::seconds{10};
// ssh-sk-helper's catch-all failure at the signing stage. Signing with a credential the plugged
// key does not hold ends this way, so only this outcome moves on to the next listed key.
constexpr SeatHelperDiagnostic wrong_handle_diagnostic{.stage = 7U, .error = -4};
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
// The FIDO device census could not be taken or changed between tries.
constexpr unsigned int signer_census_stage{22U};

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

// Touch signing sends no PIN. The helper does not read the pin descriptor, and an empty write
// is not a record, so the descriptor is closed at once and the helper sees EOF.
[[nodiscard]] auto eof_pipe() -> Result<Pipe> {
    auto pipe = make_pipe();
    if (!pipe.has_value()) {
        return std::unexpected{pipe.error()};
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

[[nodiscard]] auto read_helper_diagnostic(const int descriptor)
    -> std::optional<SeatHelperDiagnostic> {
    std::array<std::byte, helper_diagnostic_size> record{};
    const ssize_t count = ::read(descriptor, record.data(), record.size());
    if (std::cmp_not_equal(count, record.size()) || record[0] != std::byte{'P'} ||
        record[1] != std::byte{'H'} || record[2] != std::byte{'D'} || record[3] != std::byte{1}) {
        return std::nullopt;
    }
    const auto stage = std::to_integer<unsigned int>(record[4]);
    const unsigned int encoded_error = (std::to_integer<unsigned int>(record[5]) << 24U) |
                                       (std::to_integer<unsigned int>(record[6]) << 16U) |
                                       (std::to_integer<unsigned int>(record[7]) << 8U) |
                                       std::to_integer<unsigned int>(record[8]);
    if (stage == 0U || stage > maximum_helper_diagnostic_stage) {
        return std::nullopt;
    }
    // Both narrowings below are in range: stage is 1 to 8 and the magnitude at most 10'000.
    const auto narrow_stage = static_cast<std::uint8_t>(stage);
    if (encoded_error <= maximum_helper_diagnostic_error) {
        return SeatHelperDiagnostic{
            .stage = narrow_stage,
            .error = static_cast<std::int32_t>(encoded_error),
        };
    }
    const unsigned int magnitude = ~encoded_error + 1U;
    if (magnitude > maximum_helper_diagnostic_error) {
        return std::nullopt;
    }
    return SeatHelperDiagnostic{
        .stage = narrow_stage,
        .error = -static_cast<std::int32_t>(magnitude),
    };
}

[[nodiscard]] auto child_exit_code(const int status) -> int {
    constexpr unsigned int signal_mask{0x7fU};
    constexpr unsigned int stopped{0x7fU};
    constexpr unsigned int exit_code_shift{8U};
    if (status < 0) {
        return -1;
    }
    const auto encoded = static_cast<unsigned int>(status);
    const auto signal = encoded & signal_mask;
    return signal == 0U ? static_cast<int>((encoded >> exit_code_shift) & 0xffU)
                        : (signal != stopped ? 128 + static_cast<int>(signal) : -1);
}

auto log_helper_failure(const std::optional<SeatHelperDiagnostic> diagnostic, const int status)
    -> void {
    const unsigned int stage = diagnostic.has_value() ? diagnostic->stage : 0U;
    const std::int32_t error = diagnostic.has_value() ? diagnostic->error : 0;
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

[[nodiscard]] auto failed_run(const Error error) -> SeatHelperOutcome {
    return {.signature = std::unexpected{error}, .diagnostic = std::nullopt};
}

[[nodiscard]] auto collect(Child &child, const int output, const int diagnostic,
                           const SeatHardwareApprovalGuard &guard,
                           const std::chrono::steady_clock::time_point deadline)
    -> SeatHelperOutcome {
    Bytes signature;
    bool ended{};
    for (;;) {
        const auto live = guard.check();
        if (!live.has_value()) {
            return failed_run(live.error());
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return failed_run(Error::expired);
        }
        if (!ended) {
            const auto read = read_signature_piece(output, signature);
            if (!read.has_value()) {
                return failed_run(read.error());
            }
            ended = *read;
        }
        const auto status = child.status();
        if (!status.has_value()) {
            return failed_run(status.error());
        }
        if (status->has_value() && **status != 0) {
            const auto reported = read_helper_diagnostic(diagnostic);
            log_helper_failure(reported, **status);
            return {.signature = std::unexpected{Error::denied}, .diagnostic = reported};
        }
        if (ended && status->has_value()) {
            return signature.empty() ? failed_run(Error::denied)
                                     : SeatHelperOutcome{
                                           .signature = std::move(signature),
                                           .diagnostic = std::nullopt,
                                       };
        }
        if (!wait_output(output, ended, deadline)) {
            return failed_run(Error::unavailable);
        }
    }
}

[[nodiscard]] auto
run_helper(const std::filesystem::path &helper, const std::filesystem::path &handle,
           const ByteView record, const ByteView pin, const SeatHardwareApprovalGuard &guard,
           const std::chrono::milliseconds timeout, const char *const purpose_name,
           const ApprovalVerification verification = ApprovalVerification::pin)
    -> SeatHelperOutcome {
    const auto live = guard.check();
    if (!live.has_value()) {
        return failed_run(live.error());
    }
    const bool touch = verification == ApprovalVerification::touch;
    if ((!touch && pin.empty()) || pin.size() > maximum_pin_bytes ||
        std::ranges::find(pin, std::byte{}) != pin.end() ||
        timeout <= std::chrono::milliseconds::zero() || timeout > maximum_signing_time) {
        return failed_run(Error::invalid_input);
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    auto input = input_pipe(record);
    auto pin_input = pin.empty() ? eof_pipe() : input_pipe(pin);
    constexpr std::array admission_byte{std::byte{'A'}};
    auto admission = input_pipe(admission_byte);
    auto output = make_pipe();
    auto diagnostic = make_pipe();
    if (!input.has_value() || !pin_input.has_value() || !admission.has_value() ||
        !output.has_value() || !diagnostic.has_value() ||
        ::fcntl(output->input.get(), F_SETFL, O_NONBLOCK) != 0 ||
        ::fcntl(diagnostic->input.get(), F_SETFL, O_NONBLOCK) != 0) {
        return failed_run(Error::unavailable);
    }
    const Descriptor original_null{::open("/dev/null", O_WRONLY | O_CLOEXEC)};
    const Descriptor null{
        original_null.get() < 0 ? -1 : ::fcntl(original_null.get(), F_DUPFD_CLOEXEC, 10)};
    if (null.get() < 0) {
        return failed_run(Error::unavailable);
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
    char verification_option[]{"--verification"};
    char verification_touch[]{"touch"};
    // Strings and argv are prepared before clone; the child performs only syscalls until exec.
    // Touch fills the pair after the diagnostic descriptor. Pin mode puts a null there, so exec
    // stops at the command an older helper already accepts.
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
        touch ? verification_option : nullptr,
        touch ? verification_touch : nullptr,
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
        return failed_run(Error::unavailable);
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

[[nodiscard]] auto signer_prechecks_pass() -> bool {
    return ::geteuid() == 0 && secure_root_executable(helper_path) &&
           secure_root_executable(ssh_sk_helper_path);
}

struct BoundHandle final {
    HardwareKeyFingerprint key;
    Bytes label;
    std::filesystem::path path;
};

// The handle for one enrolled key: its root label names a file in the fixed handle directory,
// and that file must hold the credential root enrolled for the key. valid_key_label admits only
// [0-9A-Za-z_-], so the label cannot leave the directory.
[[nodiscard]] auto bound_handle(const RootPolicy &policy, const HardwareKeyFingerprint &key,
                                const SeatHardwareApprovalGuard &guard) -> Result<BoundHandle> {
    auto label = policy.label_for_displayed_key(key);
    const auto enrolled = policy.public_key_for_selected(key);
    if (!label.has_value() || !enrolled.has_value() || !valid_key_label(*label)) {
        log_signer_failure(signer_label_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    std::string name;
    for (const std::byte value : *label) {
        name.push_back(static_cast<char>(value));
    }
    std::filesystem::path handle = std::filesystem::path{handles_directory} / name;
    const auto binding = verify_root_owned_hardware_key_binding(handle, *enrolled, guard);
    if (!binding.has_value()) {
        log_signer_failure(signer_binding_stage, binding.error());
        return std::unexpected{binding.error()};
    }
    return BoundHandle{.key = key, .label = std::move(*label), .path = std::move(handle)};
}

[[nodiscard]] auto is_wrong_handle(const std::optional<SeatHelperDiagnostic> &diagnostic) noexcept
    -> bool {
    return diagnostic.has_value() && diagnostic->stage == wrong_handle_diagnostic.stage &&
           diagnostic->error == wrong_handle_diagnostic.error;
}

[[nodiscard]] auto same_key(const HardwareKeyFingerprint &left,
                            const HardwareKeyFingerprint &right) noexcept -> bool {
    return left.value == right.value;
}

[[nodiscard]] auto valid_signing_input(
    const ChallengeV2 &challenge,
    const std::function<SeatHelperOutcome(const ApprovalRecordV2 &, std::chrono::milliseconds)>
        &run_one,
    const std::function<Result<void>()> &device_unchanged,
    const std::function<std::chrono::nanoseconds()> &time_left) -> bool {
    if (!run_one || !device_unchanged || !time_left || !is_challenge_v4(challenge) ||
        !valid_allowed_keys(challenge.allowed_keys)) {
        return false;
    }
    return std::ranges::any_of(challenge.allowed_keys,
                               [&challenge](const HardwareKeyFingerprint &key) {
                                   return same_key(key, challenge.hint_key);
                               });
}

[[nodiscard]] auto key_is_selected(const std::span<const HardwareKeyFingerprint> only,
                                   const HardwareKeyFingerprint &key) -> bool {
    if (only.empty()) {
        return true;
    }
    return std::ranges::any_of(
        only, [&key](const HardwareKeyFingerprint &wanted) { return wanted.value == key.value; });
}

[[nodiscard]] auto key_try_order(const ChallengeV2 &challenge, const std::size_t device_count,
                                 const std::span<const HardwareKeyFingerprint> only)
    -> std::vector<const HardwareKeyFingerprint *> {
    std::vector<const HardwareKeyFingerprint *> order;
    if (key_is_selected(only, challenge.hint_key)) {
        order.push_back(&challenge.hint_key);
    }
    // A filter names the class to try and ignores the device count. Without one, several devices
    // still try only the hint.
    if (only.empty() && device_count != 1U) {
        return order;
    }
    for (const HardwareKeyFingerprint &key : challenge.allowed_keys) {
        if (key_is_selected(only, key) && !same_key(key, challenge.hint_key)) {
            order.push_back(&key);
        }
    }
    return order;
}

} // namespace

auto detail::run_seat_hardware_helper_for_testing(const std::filesystem::path &helper,
                                                  const std::filesystem::path &handle,
                                                  const ByteView record, const ByteView pin,
                                                  const SeatHardwareApprovalGuard &guard,
                                                  const std::chrono::milliseconds timeout,
                                                  const ApprovalVerification verification)
    -> Result<Bytes> {
    return run_helper(helper, handle, record, pin, guard, timeout, "approval-v2", verification)
        .signature;
}

auto detail::sign_trying_keys(
    const ChallengeV2 &challenge, const std::size_t device_count,
    const std::function<SeatHelperOutcome(const ApprovalRecordV2 &, std::chrono::milliseconds)>
        &run_one,
    const std::function<Result<void>()> &device_unchanged, const SeatHardwareApprovalGuard &guard,
    const std::function<std::chrono::nanoseconds()> &time_left,
    const std::span<const HardwareKeyFingerprint> only, bool *const touch_missed)
    -> Result<SignedSeatKeyApproval> {
    if (touch_missed != nullptr) {
        *touch_missed = false;
    }
    if (!valid_signing_input(challenge, run_one, device_unchanged, time_left)) {
        return std::unexpected{Error::invalid_input};
    }
    // Pointers into the challenge, which outlives this call and is not modified during it.
    const auto order = key_try_order(challenge, device_count, only);
    std::size_t tries{};
    for (const HardwareKeyFingerprint *const key : order) {
        const std::chrono::nanoseconds left = time_left();
        if (left < minimum_try_time) {
            return std::unexpected{Error::expired};
        }
        if (!device_unchanged().has_value()) {
            log_signer_failure(signer_census_stage, Error::denied);
            return std::unexpected{Error::denied};
        }
        const auto live = guard.check();
        if (!live.has_value()) {
            return std::unexpected{live.error()};
        }
        auto record = approval_record_for_onward_challenge(challenge, *key);
        if (!record.has_value()) {
            return std::unexpected{Error::denied};
        }
        ++tries;
        const auto timeout = std::chrono::floor<std::chrono::milliseconds>(
            std::min<std::chrono::nanoseconds>(maximum_signing_time, left));
        auto outcome = run_one(*record, timeout);
        if (outcome.signature.has_value()) {
            if (!device_unchanged().has_value()) {
                log_signer_failure(signer_census_stage, Error::denied);
                return std::unexpected{Error::denied};
            }
            if (outcome.signature->empty()) {
                return std::unexpected{Error::denied};
            }
            return SignedSeatKeyApproval{
                .record = std::move(*record),
                .signature = std::move(*outcome.signature),
                .key_label = {},
                .tries = tries,
            };
        }
        if (!is_wrong_handle(outcome.diagnostic)) {
            return std::unexpected{Error::denied};
        }
    }
    if (touch_missed != nullptr && tries > 0U) {
        *touch_missed = true;
    }
    return std::unexpected{Error::denied};
}

auto RootSeatHardwareSigner::sign(const ApprovalRecordV2 &record, const ByteView pin,
                                  const SeatHardwareApprovalGuard &guard) -> Result<Bytes> {
    const std::unique_lock lock{hardware_mutex_, std::try_to_lock};
    if (!lock.owns_lock()) {
        log_signer_failure(signer_precheck_stage, Error::unavailable);
        return std::unexpected{Error::denied};
    }
    if (!signer_prechecks_pass()) {
        log_signer_failure(signer_precheck_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto canonical = encode_approval_record_v2(record);
    if (!canonical.has_value()) {
        log_signer_failure(signer_label_stage, canonical.error());
        return std::unexpected{canonical.error()};
    }
    const auto handle = bound_handle(policy_, record.selected_key, guard);
    if (!handle.has_value()) {
        return std::unexpected{handle.error()};
    }
    auto outcome = run_helper(helper_path, handle->path, *canonical, pin, guard,
                              maximum_signing_time, onward_approval_helper_purpose(record));
    if (!outcome.signature.has_value()) {
        log_signer_failure(signer_helper_stage, outcome.signature.error());
    }
    return std::move(outcome.signature);
}

auto RootSeatHardwareSigner::sign_listed(const ChallengeV2 &challenge, const ByteView pin,
                                         const SeatHardwareApprovalGuard &guard,
                                         const std::chrono::nanoseconds time_left,
                                         const ApprovalVerification verification,
                                         bool *const touch_missed,
                                         const std::span<const HardwareKeyFingerprint> only)
    -> Result<SignedSeatKeyApproval> {
    const auto started = std::chrono::steady_clock::now();
    const std::unique_lock lock{hardware_mutex_, std::try_to_lock};
    if (!lock.owns_lock()) {
        log_signer_failure(signer_precheck_stage, Error::unavailable);
        return std::unexpected{Error::denied};
    }
    if (!signer_prechecks_pass() || !is_challenge_v4(challenge)) {
        log_signer_failure(signer_precheck_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    const auto pinned = take_fido_census(hidraw_class_path, boot_id_path);
    if (!pinned.has_value()) {
        log_signer_failure(signer_census_stage, pinned.error());
        return std::unexpected{Error::denied};
    }
    const auto selected = [&only](const HardwareKeyFingerprint &key) {
        return only.empty() ||
               std::ranges::any_of(only, [&key](const HardwareKeyFingerprint &wanted) {
                   return wanted.value == key.value;
               });
    };
    std::vector<BoundHandle> handles;
    handles.reserve(challenge.allowed_keys.size());
    for (const HardwareKeyFingerprint &key : challenge.allowed_keys) {
        if (!selected(key)) {
            continue;
        }
        auto handle = bound_handle(policy_, key, guard);
        if (!handle.has_value()) {
            return std::unexpected{handle.error()};
        }
        handles.push_back(std::move(*handle));
    }
    const auto handle_for = [&handles](const HardwareKeyFingerprint &key) -> const BoundHandle * {
        const auto found = std::ranges::find_if(
            handles, [&key](const BoundHandle &handle) { return handle.key.value == key.value; });
        return found == handles.end() ? nullptr : &*found;
    };
    // Every closure below runs synchronously inside sign_trying_keys and captures only locals
    // and parameters of this call.
    const auto run_one = [&handle_for, &pin, &guard,
                          verification](const ApprovalRecordV2 &record,
                                        const std::chrono::milliseconds timeout) {
        const BoundHandle *const handle = handle_for(record.selected_key);
        if (handle == nullptr) {
            return failed_run(Error::denied);
        }
        const auto canonical = encode_approval_record_v2(record);
        if (!canonical.has_value()) {
            return failed_run(canonical.error());
        }
        return run_helper(helper_path, handle->path, *canonical, pin, guard, timeout,
                          onward_approval_helper_purpose(record), verification);
    };
    const auto device_unchanged = [&pinned] -> Result<void> {
        const auto now = take_fido_census(hidraw_class_path, boot_id_path);
        return now.has_value() && same_fido_census(*pinned, *now)
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
    };
    const auto remaining = [started, time_left] {
        return time_left - (std::chrono::steady_clock::now() - started);
    };
    auto result = detail::sign_trying_keys(challenge, pinned->devices.size(), run_one,
                                           device_unchanged, guard, remaining, only, touch_missed);
    if (!result.has_value()) {
        log_signer_failure(signer_helper_stage, result.error());
        return result;
    }
    const BoundHandle *const used = handle_for(result->record.selected_key);
    if (used == nullptr) {
        log_signer_failure(signer_helper_stage, Error::denied);
        return std::unexpected{Error::denied};
    }
    result->key_label = used->label;
    return result;
}

} // namespace omarchy::privilege
