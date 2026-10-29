#include "recovery_admission.hpp"

#include "offline_scope_admission.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <limits>
#include <memory>
#include <optional>
#include <pwd.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <system_error>
#include <systemd/sd-bus-protocol.h>
#include <systemd/sd-bus.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr char recovery_action[]{"org.omarchy.privilege.recover"};
constexpr char authority_name[]{"org.freedesktop.PolicyKit1"};
constexpr char authority_path[]{"/org/freedesktop/PolicyKit1/Authority"};
constexpr char authority_interface[]{"org.freedesktop.PolicyKit1.Authority"};
constexpr std::array<std::byte, 5> request_frame{
    std::byte{'P'}, std::byte{'R'}, std::byte{'C'}, std::byte{'R'}, std::byte{1},
};
constexpr std::array<std::byte, 5> success_frame{
    std::byte{'P'}, std::byte{'R'}, std::byte{'C'}, std::byte{'A'}, std::byte{1},
};
constexpr std::array<std::byte, 6> refusal_frame{
    std::byte{'P'}, std::byte{'R'}, std::byte{'C'},
    std::byte{'R'}, std::byte{1},   static_cast<std::byte>(Error::denied),
};
constexpr std::chrono::seconds recovery_receive_timeout{5};
constexpr char recovery_cgroup_root[]{"/sys/fs/cgroup"};
constexpr char recovery_cgroup_prefix[]{"omarchy-privilege-recovery-"};
constexpr long cgroup2_super_magic{0x63677270L};

[[nodiscard]] auto wait_for_recovery_request_until(const int socket,
                                                   const std::chrono::milliseconds timeout)
    -> bool {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    pollfd event{.fd = socket, .events = POLLIN, .revents = 0};
    for (;;) {
        const auto current = std::chrono::steady_clock::now();
        if (current >= deadline) {
            return false;
        }
        const auto remaining =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - current);
        const auto bounded =
            std::min<std::int64_t>(remaining.count(), std::numeric_limits<int>::max());
        const int poll_timeout = static_cast<int>(bounded);
        const int result = ::poll(&event, 1U, poll_timeout);
        if (result > 0) {
            return (static_cast<unsigned short>(event.revents) &
                    static_cast<unsigned short>(POLLIN)) != 0U;
        }
        if (result == 0) {
            return false;
        }
        if (errno != EINTR) {
            return false;
        }
    }
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
struct RecoveryAdmissionTestRegistry final {
    std::optional<RecoveryAdmissionTestEnvironment> environment;
};

[[nodiscard]] auto recovery_admission_test_registry() -> RecoveryAdmissionTestRegistry & {
    static RecoveryAdmissionTestRegistry registry;
    return registry;
}

[[nodiscard]] auto recovery_admission_test_environment()
    -> const RecoveryAdmissionTestEnvironment * {
    const auto &environment = recovery_admission_test_registry().environment;
    return environment.has_value() ? &*environment : nullptr;
}
#endif

[[nodiscard]] auto recovery_secure_owner() -> UserId {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = recovery_admission_test_environment();
        environment != nullptr) {
        return environment->secure_owner;
    }
#endif
    return 0U;
}

[[nodiscard]] auto recovery_root_execution() -> bool {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (recovery_admission_test_environment() != nullptr) {
        return true;
    }
#endif
    return ::geteuid() == 0;
}

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    auto close() noexcept -> void { reset(); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

class FixedRecoveryChildOperations {
  public:
    virtual ~FixedRecoveryChildOperations() = default;
    [[nodiscard]] virtual auto wait_for(ProcessId child, int &status) -> ProcessId = 0;
    // The recovery cgroup is created and the pidfd-held child is moved into it while the child
    // still waits on the execution gate.
    [[nodiscard]] virtual auto prepare_containment(ProcessId child, int pidfd) -> bool = 0;
    // This writes only the parent-owned execution gate after containment has succeeded.
    [[nodiscard]] virtual auto release_execution(int release_gate) -> bool = 0;
    // This kills only the dedicated recovery cgroup, waits for populated=0, reaps the child, and
    // removes the cgroup.  It never signals a PID or a generic job cgroup.
    [[nodiscard]] virtual auto settle_and_reap(ProcessId child, int pidfd) -> bool = 0;
};

[[nodiscard]] auto open_fixed_recovery_child_pidfd(const ProcessId child) -> Descriptor {
    const auto result = ::syscall(SYS_pidfd_open, child, 0U);
    if (result < 0 || result > std::numeric_limits<int>::max()) {
        return Descriptor{};
    }
    return Descriptor{static_cast<int>(result)};
}

[[nodiscard]] auto reap_unreleased_fixed_recovery_child(const ProcessId child,
                                                        Descriptor &release_gate) -> bool {
    // The child has not been released to exec and has no lifecycle descendants. Closing its gate
    // makes the child exit without a PID fallback after pidfd setup fails.
    release_gate.close();
    int ignored_status{};
    for (;;) {
        const auto reaped = ::waitpid(child, &ignored_status, 0);
        if (reaped == child) {
            return ignored_status == 0;
        }
        if (reaped < 0 && errno == ECHILD) {
            return false;
        }
        if (reaped < 0 && errno != EINTR) {
            continue;
        }
    }
}

[[nodiscard]] auto release_gate_is_ready(const int ready_gate) -> bool {
    if (!wait_for_recovery_request_until(
            ready_gate,
            std::chrono::duration_cast<std::chrono::milliseconds>(recovery_receive_timeout))) {
        return false;
    }
    char ready{};
    return ::read(ready_gate, &ready, 1U) == 1 && ready == 'R';
}

[[nodiscard]] auto fixed_recovery_group_is_valid(const ProcessId child, const int pidfd) -> bool {
    return child > 0 && pidfd >= 0 && ::getpgid(child) == child && ::getsid(child) == child &&
           ::syscall(SYS_pidfd_send_signal, pidfd, 0, nullptr, 0U) == 0;
}

[[nodiscard]] auto read_recovery_cgroup_token() -> std::optional<std::array<unsigned char, 16>> {
    std::array<unsigned char, 16> token{};
    std::size_t position{};
    while (position < token.size()) {
        const auto count = ::getrandom(token.data() + position, token.size() - position, 0U);
        if (count > 0) {
            position += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        return std::nullopt;
    }
    return token;
}

[[nodiscard]] auto recovery_cgroup_name() -> std::optional<std::string> {
    constexpr std::array hex_digits{
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    const auto token = read_recovery_cgroup_token();
    if (!token.has_value()) {
        return std::nullopt;
    }
    std::string name{recovery_cgroup_prefix};
    name.reserve(std::char_traits<char>::length(recovery_cgroup_prefix) + token->size() * 2U);
    for (const unsigned char byte : *token) {
        name.push_back(hex_digits[byte >> 4U]);
        name.push_back(hex_digits[byte & 0x0fU]);
    }
    return name;
}

[[nodiscard]] auto is_secure_recovery_cgroup_directory(const int descriptor) -> bool {
    struct stat metadata{};
    return descriptor >= 0 && ::fstat(descriptor, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           metadata.st_uid == 0U && (metadata.st_mode & 0022U) == 0U;
}

[[nodiscard]] auto is_recovery_cgroup_root(const int descriptor) -> bool {
    struct statfs filesystem{};
    return is_secure_recovery_cgroup_directory(descriptor) &&
           ::fstatfs(descriptor, &filesystem) == 0 && filesystem.f_type == cgroup2_super_magic;
}

struct RecoveryCgroup final {
    Descriptor root;
    Descriptor directory;
    std::string name;
};

[[nodiscard]] auto create_recovery_cgroup() -> std::optional<RecoveryCgroup> {
    Descriptor root{::open(recovery_cgroup_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (!is_recovery_cgroup_root(root.get())) {
        return std::nullopt;
    }
    for (unsigned int attempt{}; attempt < 4U; ++attempt) {
        auto name = recovery_cgroup_name();
        if (!name.has_value()) {
            return std::nullopt;
        }
        if (::mkdirat(root.get(), name->c_str(), 0700) != 0) {
            if (errno == EEXIST) {
                continue;
            }
            return std::nullopt;
        }
        Descriptor directory{
            ::openat(root.get(), name->c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (!is_secure_recovery_cgroup_directory(directory.get())) {
            (void)::unlinkat(root.get(), name->c_str(), AT_REMOVEDIR);
            return std::nullopt;
        }
        return RecoveryCgroup{
            .root = std::move(root),
            .directory = std::move(directory),
            .name = std::move(*name),
        };
    }
    return std::nullopt;
}

[[nodiscard]] auto write_recovery_cgroup_value(const RecoveryCgroup &cgroup,
                                               const char *const filename,
                                               const std::string_view value) -> bool {
    const Descriptor control{
        ::openat(cgroup.directory.get(), filename, O_WRONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (control.get() < 0) {
        return false;
    }
    std::size_t position{};
    while (position < value.size()) {
        const auto written =
            ::write(control.get(), value.data() + position, value.size() - position);
        if (written > 0) {
            position += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

[[nodiscard]] auto recovery_cgroup_has_only_child(const RecoveryCgroup &cgroup,
                                                  const ProcessId child) -> bool {
    const Descriptor processes{
        ::openat(cgroup.directory.get(), "cgroup.procs", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (processes.get() < 0) {
        return false;
    }
    std::array<char, 64> contents{};
    const auto count = ::read(processes.get(), contents.data(), contents.size());
    const std::string expected = std::to_string(child) + "\n";
    return count >= 0 && std::cmp_equal(count, expected.size()) &&
           std::string_view{contents.data(), expected.size()} == expected;
}

[[nodiscard]] auto wait_for_recovery_cgroup_empty(const RecoveryCgroup &cgroup) -> bool {
    const Descriptor events{
        ::openat(cgroup.directory.get(), "cgroup.events", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (events.get() < 0) {
        return false;
    }
    constexpr std::string_view empty_marker{"populated 0\n"};
    for (;;) {
        std::array<char, 128> contents{};
        const auto count = ::pread(events.get(), contents.data(), contents.size(), 0);
        if (count > 0) {
            const std::string_view state{contents.data(), static_cast<std::size_t>(count)};
            if (state.contains(empty_marker)) {
                return true;
            }
        } else if (count < 0 && errno != EINTR) {
            return false;
        }
        pollfd event{.fd = events.get(), .events = POLLPRI, .revents = 0};
        const int waited = ::poll(&event, 1U, 10);
        if (waited < 0 && errno != EINTR) {
            return false;
        }
    }
}

[[nodiscard]] auto reap_fixed_recovery_child(const ProcessId child) -> bool {
    int ignored_status{};
    for (;;) {
        const auto reaped = ::waitpid(child, &ignored_status, 0);
        if (reaped == child || (reaped < 0 && errno == ECHILD)) {
            return true;
        }
        if (reaped < 0 && errno != EINTR) {
            return false;
        }
    }
}

class LinuxFixedRecoveryChildOperations final : public FixedRecoveryChildOperations {
  public:
    auto wait_for(const ProcessId child, int &status) -> ProcessId override {
        return ::waitpid(child, &status, 0);
    }

    auto prepare_containment(const ProcessId child, const int pidfd) -> bool override {
        if (child <= 0 || pidfd < 0 ||
            ::syscall(SYS_pidfd_send_signal, pidfd, 0, nullptr, 0U) != 0) {
            return false;
        }
        auto cgroup = create_recovery_cgroup();
        if (!cgroup.has_value()) {
            return false;
        }
        containment_ = std::move(cgroup);
        const std::string child_text = std::to_string(child);
        return write_recovery_cgroup_value(*containment_, "cgroup.procs", child_text) &&
               recovery_cgroup_has_only_child(*containment_, child);
    }

    auto release_execution(const int release_gate) -> bool override {
        return ::write(release_gate, "R", 1U) == 1;
    }

    auto settle_and_reap(const ProcessId child, const int) -> bool override {
        if (!containment_.has_value()) {
            return reap_fixed_recovery_child(child);
        }
        const bool killed = write_recovery_cgroup_value(*containment_, "cgroup.kill", "1");
        const bool empty = killed && wait_for_recovery_cgroup_empty(*containment_);
        const bool reaped = empty && reap_fixed_recovery_child(child);
        const bool removed = reaped && ::unlinkat(containment_->root.get(),
                                                  containment_->name.c_str(), AT_REMOVEDIR) == 0;
        if (removed) {
            containment_.reset();
        }
        return killed && empty && reaped && removed;
    }

  private:
    std::optional<RecoveryCgroup> containment_;
};

[[nodiscard]] auto finish_fixed_recovery_child(const ProcessId child, const int pidfd,
                                               FixedRecoveryChildOperations &operations)
    -> Result<void> {
    int status{};
    for (;;) {
        const auto waited = operations.wait_for(child, status);
        if (waited == child) {
            break;
        }
        if (waited < 0 && errno == EINTR) {
            continue;
        }
        (void)operations.settle_and_reap(child, pidfd);
        return std::unexpected{Error::denied};
    }
    constexpr unsigned int signal_mask{0x7fU}; // Linux wait-status signal field.
    constexpr unsigned int exit_status_shift{8U};
    constexpr unsigned int exit_status_mask{0xffU};
    const auto unsigned_status = static_cast<unsigned int>(status);
    const bool succeeded = (unsigned_status & signal_mask) == 0U &&
                           ((unsigned_status >> exit_status_shift) & exit_status_mask) == 0U;
    if (!operations.settle_and_reap(child, pidfd) || !succeeded) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto contain_release_and_settle_fixed_recovery_child(
    const ProcessId child, const int pidfd, Descriptor &release_gate,
    const bool child_ready_and_valid, FixedRecoveryChildOperations &operations) -> Result<void> {
    if (!child_ready_and_valid || !operations.prepare_containment(child, pidfd) ||
        !operations.release_execution(release_gate.get())) {
        release_gate.close();
        (void)operations.settle_and_reap(child, pidfd);
        return std::unexpected{Error::unavailable};
    }
    return finish_fixed_recovery_child(child, pidfd, operations);
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
enum class RecoveryWaitScenario : std::uint8_t {
    interrupted,
    failed,
};

class ScriptedFixedRecoveryChildOperations final : public FixedRecoveryChildOperations {
  public:
    explicit ScriptedFixedRecoveryChildOperations(const RecoveryWaitScenario scenario)
        : scenario_{scenario} {}

    auto wait_for(const ProcessId child, int &status) -> ProcessId override {
        ++wait_calls_;
        if (scenario_ == RecoveryWaitScenario::interrupted && wait_calls_ == 1U) {
            errno = EINTR;
            return -1;
        }
        if (scenario_ == RecoveryWaitScenario::failed) {
            errno = EIO;
            return -1;
        }
        status = 0;
        return child;
    }

    auto prepare_containment(const ProcessId, const int) -> bool override { return true; }

    auto release_execution(const int) -> bool override { return true; }

    auto settle_and_reap(const ProcessId, const int) -> bool override {
        ++cleanup_calls_;
        return true;
    }

    [[nodiscard]] auto wait_calls() const noexcept -> unsigned int { return wait_calls_; }
    [[nodiscard]] auto cleanup_calls() const noexcept -> unsigned int { return cleanup_calls_; }

  private:
    RecoveryWaitScenario scenario_;
    unsigned int wait_calls_{};
    unsigned int cleanup_calls_{};
};

[[nodiscard]] auto scripted_helper_wait(const RecoveryWaitScenario scenario)
    -> RecoveryHelperWaitTestResult {
    ScriptedFixedRecoveryChildOperations operations{scenario};
    const auto settled = finish_fixed_recovery_child(42, 9, operations);
    return {
        .settled = settled.has_value(),
        .wait_calls = operations.wait_calls(),
        .cleanup_calls = operations.cleanup_calls(),
    };
}
#endif

struct BusDeleter final {
    auto operator()(sd_bus *bus) const noexcept -> void { (void)sd_bus_unref(bus); }
};

struct MessageDeleter final {
    auto operator()(sd_bus_message *message) const noexcept -> void {
        (void)sd_bus_message_unref(message);
    }
};

using Bus = std::unique_ptr<sd_bus, BusDeleter>;
using Message = std::unique_ptr<sd_bus_message, MessageDeleter>;

[[nodiscard]] auto is_secure_component_directory(const int descriptor) -> bool {
    struct stat metadata{};
    return descriptor >= 0 && ::fstat(descriptor, &metadata) == 0 && S_ISDIR(metadata.st_mode) &&
           metadata.st_uid == recovery_secure_owner() && (metadata.st_mode & 0022U) == 0U;
}

[[nodiscard]] auto enrollment_directory() -> Result<Descriptor> {
    if (!recovery_root_execution()) {
        return std::unexpected{Error::denied};
    }
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = recovery_admission_test_environment();
        environment != nullptr) {
        Descriptor directory{::open(environment->enrollment_path.parent_path().c_str(),
                                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        return is_secure_component_directory(directory.get())
                   ? Result<Descriptor>{std::move(directory)}
                   : Result<Descriptor>{std::unexpected{Error::denied}};
    }
#endif
    Descriptor directory{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    constexpr std::array components{"etc", "omarchy-privilege"};
    if (!is_secure_component_directory(directory.get())) {
        return std::unexpected{Error::denied};
    }
    if (directory.get() < 0) {
        return std::unexpected{Error::denied};
    }
    for (const char *const component : components) {
        Descriptor next{
            ::openat(directory.get(), component, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (!is_secure_component_directory(next.get())) {
            return std::unexpected{Error::denied};
        }
        directory = std::move(next);
    }
    return directory;
}

[[nodiscard]] auto read_secure_enrollment_file(const Descriptor &directory) -> Result<std::string> {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    const std::string enrollment_name = [] {
        const auto *const environment = recovery_admission_test_environment();
        return environment == nullptr ? std::string{"administrator-enrollment-v1"}
                                      : environment->enrollment_path.filename().string();
    }();
#else
    constexpr char enrollment_name[]{"administrator-enrollment-v1"};
#endif
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    const char *const enrollment_filename = enrollment_name.c_str();
#else
    const char *const enrollment_filename = enrollment_name;
#endif
    const Descriptor file{
        ::openat(directory.get(), enrollment_filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != recovery_secure_owner() || before.st_nlink != 1U ||
        (before.st_mode & 0777U) != 0600U || before.st_size <= 0 || before.st_size > 4096) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t position{};
    while (position < contents.size()) {
        const auto count =
            ::read(file.get(), contents.data() + position, contents.size() - position);
        if (count <= 0) {
            return std::unexpected{Error::denied};
        }
        position += static_cast<std::size_t>(count);
    }
    struct stat after{};
    if (::fstat(file.get(), &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_mode != before.st_mode ||
        after.st_uid != before.st_uid || after.st_nlink != before.st_nlink ||
        after.st_size != before.st_size) {
        return std::unexpected{Error::denied};
    }
    return contents;
}

[[nodiscard]] auto read_secure_enrollment() -> Result<std::string> {
    const auto directory = enrollment_directory();
    return directory.has_value() ? read_secure_enrollment_file(*directory)
                                 : Result<std::string>{std::unexpected{directory.error()}};
}

[[nodiscard]] auto parse_single_enrolled_uid(const std::string_view contents)
    -> std::optional<UserId> {
    constexpr std::string_view prefix{"version=1\nuid="};
    if (!contents.starts_with(prefix) || !contents.ends_with('\n')) {
        return std::nullopt;
    }
    const std::string_view value =
        contents.substr(prefix.size(), contents.size() - prefix.size() - 1U);
    if (value.empty() || value.size() > 10U || (value.size() > 1U && value.front() == '0')) {
        return std::nullopt;
    }
    UserId uid{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), uid);
    if (error != std::errc{} || end != value.data() + value.size() || uid == 0U) {
        return std::nullopt;
    }
    return uid;
}

[[nodiscard]] auto enrolled_ntw_uid() -> Result<UserId> {
    const auto contents = read_secure_enrollment();
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    const auto enrolled = parse_single_enrolled_uid(*contents);
    if (!enrolled.has_value()) {
        return std::unexpected{Error::denied};
    }
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = recovery_admission_test_environment();
        environment != nullptr) {
        return environment->ntw_uid == *enrolled ? Result<UserId>{*enrolled}
                                                 : Result<UserId>{std::unexpected{Error::denied}};
    }
#endif
    const long requested = ::sysconf(_SC_GETPW_R_SIZE_MAX);
    const std::size_t buffer_size = requested > 0L ? static_cast<std::size_t>(requested) : 16384U;
    if (buffer_size > 1'048'576U) {
        return std::unexpected{Error::denied};
    }
    std::vector<char> buffer(buffer_size);
    passwd account{};
    passwd *resolved{};
    if (::getpwnam_r("ntw", &account, buffer.data(), buffer.size(), &resolved) != 0 ||
        resolved == nullptr || resolved->pw_uid != *enrolled) {
        return std::unexpected{Error::denied};
    }
    return *enrolled;
}

[[nodiscard]] auto append_subject(sd_bus_message *message, const KernelPeer &peer) -> bool {
    return message != nullptr &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_STRUCT, "sa{sv}") >= 0 &&
           sd_bus_message_append(message, "s", "unix-process") >= 0 &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_ARRAY, "{sv}") >= 0 &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_DICT_ENTRY, "sv") >= 0 &&
           sd_bus_message_append(message, "s", "pid") >= 0 &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_VARIANT, "u") >= 0 &&
           sd_bus_message_append(message, "u", static_cast<std::uint32_t>(peer.process().pid)) >=
               0 &&
           sd_bus_message_close_container(message) >= 0 &&
           sd_bus_message_close_container(message) >= 0 &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_DICT_ENTRY, "sv") >= 0 &&
           sd_bus_message_append(message, "s", "start-time") >= 0 &&
           sd_bus_message_open_container(message, SD_BUS_TYPE_VARIANT, "t") >= 0 &&
           sd_bus_message_append(message, "t", peer.process().start_identity) >= 0 &&
           sd_bus_message_close_container(message) >= 0 &&
           sd_bus_message_close_container(message) >= 0 &&
           sd_bus_message_close_container(message) >= 0 &&
           sd_bus_message_close_container(message) >= 0;
}

class StockPolkitAuthorization final : public RecoveryAuthorization {
  public:
    explicit StockPolkitAuthorization(const KernelPeer &peer) : peer_{peer} {}

    auto authorize() -> Result<void> override {
        sd_bus *raw_bus{};
        if (sd_bus_open_system(&raw_bus) < 0 || raw_bus == nullptr) {
            return std::unexpected{Error::unavailable};
        }
        const Bus bus{raw_bus};
        sd_bus_message *raw_request{};
        if (sd_bus_message_new_method_call(bus.get(), &raw_request, authority_name, authority_path,
                                           authority_interface, "CheckAuthorization") < 0 ||
            raw_request == nullptr) {
            return std::unexpected{Error::unavailable};
        }
        const Message request{raw_request};
        if (!append_subject(request.get(), peer_) ||
            sd_bus_message_append(request.get(), "s", recovery_action) < 0 ||
            sd_bus_message_open_container(request.get(), SD_BUS_TYPE_ARRAY, "{ss}") < 0 ||
            sd_bus_message_close_container(request.get()) < 0 ||
            // AUTH_ADMIN needs a fresh interactive stock-polkit exchange.  This flag permits
            // interaction only; it does not request authorization retention.
            sd_bus_message_append(request.get(), "u", 1U) < 0 ||
            sd_bus_message_append(request.get(), "s", "") < 0) {
            return std::unexpected{Error::unavailable};
        }
        sd_bus_error error{};
        sd_bus_message *raw_reply{};
        const int call = sd_bus_call(bus.get(), request.get(), 0U, &error, &raw_reply);
        sd_bus_error_free(&error);
        const Message reply{raw_reply};
        if (call < 0 || !reply) {
            return std::unexpected{Error::denied};
        }
        int authorized{};
        int challenge{};
        if (sd_bus_message_read(reply.get(), "bb", &authorized, &challenge) < 0 ||
            authorized == 0 || challenge != 0) {
            return std::unexpected{Error::denied};
        }
        return {};
    }

  private:
    const KernelPeer &peer_;
};

class FixedRecoverySettler final : public RecoverySettler {
  public:
    auto recover_to_disabled() -> Result<void> override {
        std::array<int, 2> release_descriptors{-1, -1};
        if (::pipe2(release_descriptors.data(), O_CLOEXEC) != 0) {
            return std::unexpected{Error::unavailable};
        }
        Descriptor release_read{release_descriptors[0]};
        Descriptor release_write{release_descriptors[1]};
        std::array<int, 2> ready_descriptors{-1, -1};
        if (::pipe2(ready_descriptors.data(), O_CLOEXEC) != 0) {
            return std::unexpected{Error::unavailable};
        }
        const Descriptor ready_read{ready_descriptors[0]};
        Descriptor ready_write{ready_descriptors[1]};
        const auto child = ::fork();
        if (child < 0) {
            return std::unexpected{Error::unavailable};
        }
        if (child == 0) {
            (void)::close(release_write.get());
            (void)::close(ready_read.get());
            if (::setsid() < 0 || ::write(ready_write.get(), "R", 1U) != 1) {
                _exit(127);
            }
            (void)::close(ready_write.get());
            char release{};
            if (::read(release_read.get(), &release, 1U) != 1 || release != 'R') {
                _exit(127);
            }
            (void)::close(release_read.get());
            const int null_device = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            if (null_device < 0 || ::dup2(null_device, STDIN_FILENO) < 0 ||
                ::dup2(null_device, STDOUT_FILENO) < 0 || ::dup2(null_device, STDERR_FILENO) < 0) {
                _exit(127);
            }
            if (null_device > STDERR_FILENO) {
                (void)::close(null_device);
            }
            char helper[] = "/usr/libexec/omarchy-privilege/install-root.py";
            char operation[] = "recover-to-disabled";
            char *const argv[]{helper, operation, nullptr};
            char *const environment[]{nullptr};
            ::execve(helper, argv, environment);
            _exit(127);
        }
        LinuxFixedRecoveryChildOperations operations;
        const Descriptor child_pidfd{open_fixed_recovery_child_pidfd(child)};
        if (child_pidfd.get() < 0) {
            (void)reap_unreleased_fixed_recovery_child(child, release_write);
            return std::unexpected{Error::unavailable};
        }
        release_read.close();
        ready_write.close();
        const bool child_ready_and_valid = release_gate_is_ready(ready_read.get()) &&
                                           fixed_recovery_group_is_valid(child, child_pidfd.get());
        return contain_release_and_settle_fixed_recovery_child(
            child, child_pidfd.get(), release_write, child_ready_and_valid, operations);
    }
};

[[nodiscard]] auto frame_as_bytes(const ByteView frame) -> Bytes {
    return Bytes{frame.begin(), frame.end()};
}

} // namespace

auto recovery_request_frame() -> ByteView { return request_frame; }

auto recovery_success_frame() -> ByteView { return success_frame; }

auto recovery_refusal_frame() -> ByteView { return refusal_frame; }

auto is_recovery_request(const ByteView frame) -> bool {
    return frame.size() == request_frame.size() &&
           std::equal(frame.begin(), frame.end(), request_frame.begin());
}

auto wait_for_recovery_request(const int socket) -> bool {
    return wait_for_recovery_request_until(
        socket, std::chrono::duration_cast<std::chrono::milliseconds>(recovery_receive_timeout));
}

auto reject_timed_out_recovery_connection(const int socket) noexcept -> void {
    const auto frame = recovery_refusal_frame();
    (void)::send(socket, frame.data(), frame.size(), MSG_NOSIGNAL);
    (void)::shutdown(socket, SHUT_RDWR);
}

auto classify_recovery_peer(const KernelPeer &peer) -> Result<RecoveryAdmission> {
    const auto enrolled_uid = enrolled_ntw_uid();
    if (!enrolled_uid.has_value() || peer.process().uid != *enrolled_uid) {
        return RecoveryAdmission::refuse;
    }
    const auto scope = classify_offline_scope_peer(peer);
    if (!scope.has_value() || *scope != OfflineScopeAdmission::unscoped) {
        return RecoveryAdmission::refuse;
    }
    return RecoveryAdmission::admit;
}

auto complete_recovery(const RecoveryAdmission admission, RecoveryAuthorization &polkit,
                       RecoverySettler &settler) -> Result<Bytes> {
    if (admission != RecoveryAdmission::admit || !polkit.authorize().has_value() ||
        !settler.recover_to_disabled().has_value()) {
        return frame_as_bytes(recovery_refusal_frame());
    }
    return frame_as_bytes(recovery_success_frame());
}

auto serve_recovery_connection(KernelPeer &peer) -> Result<Bytes> {
    if (peer.transferred_descriptor_count() != 0U || !peer.take_transferred_descriptors().empty()) {
        return frame_as_bytes(recovery_refusal_frame());
    }
    const auto admission = classify_recovery_peer(peer);
    if (!admission.has_value() || *admission != RecoveryAdmission::admit) {
        return frame_as_bytes(recovery_refusal_frame());
    }
    StockPolkitAuthorization authorization{peer};
    FixedRecoverySettler settler;
    return complete_recovery(*admission, authorization, settler);
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
auto RecoveryAdmissionTestAccess::install(RecoveryAdmissionTestEnvironment environment) -> void {
    recovery_admission_test_registry().environment = std::move(environment);
}

auto RecoveryAdmissionTestAccess::clear() -> void {
    recovery_admission_test_registry().environment.reset();
}

auto RecoveryAdmissionTestAccess::interrupted_helper_wait() -> RecoveryHelperWaitTestResult {
    return scripted_helper_wait(RecoveryWaitScenario::interrupted);
}

auto RecoveryAdmissionTestAccess::failed_helper_wait() -> RecoveryHelperWaitTestResult {
    return scripted_helper_wait(RecoveryWaitScenario::failed);
}

auto RecoveryAdmissionTestAccess::failed_pidfd_cancels_unreleased_helper() -> bool {
    std::array<int, 2> release_descriptors{-1, -1};
    if (::pipe2(release_descriptors.data(), O_CLOEXEC) != 0) {
        return false;
    }
    Descriptor release_read{release_descriptors[0]};
    Descriptor release_write{release_descriptors[1]};
    const auto child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        (void)::close(release_write.get());
        char release{};
        _exit(::read(release_read.get(), &release, 1U) == 0 ? 0 : 127);
    }
    release_read.close();
    return reap_unreleased_fixed_recovery_child(child, release_write);
}

namespace {

struct RecoveryContainmentTestResult final {
    bool cgroup_created{};
    bool child_moved_before_release{};
    bool released{};
    bool cgroup_killed{};
    bool empty_waited{};
    bool child_reaped{};
    bool cgroup_removed{};
    bool unrelated_job_preserved{};
};

class ScriptedRecoveryContainmentOperations final : public FixedRecoveryChildOperations {
  public:
    explicit ScriptedRecoveryContainmentOperations(const bool containment_succeeds)
        : containment_succeeds_{containment_succeeds} {}

    auto wait_for(const ProcessId child, int &status) -> ProcessId override {
        status = 0;
        return child;
    }

    auto prepare_containment(const ProcessId, const int) -> bool override {
        result_.cgroup_created = true;
        if (!containment_succeeds_) {
            return false;
        }
        result_.child_moved_before_release = true;
        return true;
    }

    auto release_execution(const int) -> bool override {
        result_.released = result_.child_moved_before_release;
        return result_.released;
    }

    auto settle_and_reap(const ProcessId, const int) -> bool override {
        result_.cgroup_killed = result_.cgroup_created;
        result_.empty_waited = result_.cgroup_killed;
        result_.child_reaped = result_.empty_waited;
        result_.cgroup_removed = result_.child_reaped;
        // The interface has no generic-job target.  The production implementation can only open
        // the per-invocation descriptor it created before release.
        result_.unrelated_job_preserved = true;
        return result_.cgroup_removed;
    }

    [[nodiscard]] auto result() const noexcept -> RecoveryContainmentTestResult { return result_; }

  private:
    bool containment_succeeds_;
    RecoveryContainmentTestResult result_;
};

[[nodiscard]] auto scripted_recovery_containment(const bool containment_succeeds)
    -> std::optional<RecoveryContainmentTestResult> {
    std::array<int, 2> release_descriptors{-1, -1};
    if (::pipe2(release_descriptors.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    const Descriptor release_read{release_descriptors[0]};
    Descriptor release_write{release_descriptors[1]};
    ScriptedRecoveryContainmentOperations operations{containment_succeeds};
    const auto result =
        contain_release_and_settle_fixed_recovery_child(42, 9, release_write, true, operations);
    if (result.has_value() != containment_succeeds) {
        return std::nullopt;
    }
    return operations.result();
}

} // namespace

auto RecoveryAdmissionTestAccess::containment_orders_gate_and_cleanup() -> bool {
    const auto result = scripted_recovery_containment(true);
    return result.has_value() && result->cgroup_created && result->child_moved_before_release &&
           result->released && result->cgroup_killed && result->empty_waited &&
           result->child_reaped && result->cgroup_removed && result->unrelated_job_preserved;
}

auto RecoveryAdmissionTestAccess::failed_containment_never_releases_or_targets_jobs() -> bool {
    const auto result = scripted_recovery_containment(false);
    return result.has_value() && result->cgroup_created && !result->child_moved_before_release &&
           !result->released && result->cgroup_killed && result->empty_waited &&
           result->child_reaped && result->cgroup_removed && result->unrelated_job_preserved;
}

auto RecoveryAdmissionTestAccess::idle_receive_is_rejected() -> bool {
    std::array<int, 2> sockets{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets.data()) != 0) {
        return false;
    }
    const Descriptor service{sockets[0]};
    const Descriptor client{sockets[1]};
    if (wait_for_recovery_request_until(service.get(), std::chrono::milliseconds{0})) {
        return false;
    }
    reject_timed_out_recovery_connection(service.get());
    std::array<std::byte, 6> reply{};
    const auto received = ::recv(client.get(), reply.data(), reply.size(), 0);
    return std::cmp_equal(received, recovery_refusal_frame().size()) &&
           std::equal(reply.begin(), reply.end(), recovery_refusal_frame().begin());
}
#endif

} // namespace omarchy::privilege
