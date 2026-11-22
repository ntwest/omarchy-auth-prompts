#include "launcher.hpp"

#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "origin_preflight.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "polkit_agent.hpp"
#include "protocol.hpp"
#include "queued_command.hpp"
#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <atomic>
#include <bits/types/struct_iovec.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <grp.h>
#include <iostream>
#include <limits>
#include <linux/prctl.h>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <system_error>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr char authentication_lock_path[] = "/run/omarchy-privilege/authentication.lock";
constexpr char target_turn_path[] = "/run/user/1000/omarchy-auth-prompts/pkexec.lock";
constexpr char guest_marker_path[] = "/etc/omarchy-privilege-lab-guest";
constexpr UserId managed_requester_uid = 1000U;
constexpr int forced_termination_signal = 9;

auto text_of(const Bytes &bytes) -> std::string;
auto one_thread_only() -> bool;
auto components(const std::string &path) -> std::vector<std::string>;
auto read_exact(int descriptor, void *bytes, std::size_t remaining) -> bool;
auto identity_bytes(const struct stat &metadata) -> Bytes;

class Descriptor final {
  public:
    Descriptor() noexcept = default;
    explicit Descriptor(const int value) noexcept : value_{value} {}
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
    [[nodiscard]] auto valid() const noexcept -> bool { return value_ >= 0; }
    auto reset(const int value = -1) noexcept -> void {
        if (value_ >= 0) {
            (void)::close(value_);
        }
        value_ = value;
    }

  private:
    int value_{-1};
};

struct JobRecord final {
    RequestId request_id;
    Invocation invocation;
    Challenge challenge;
    std::optional<ChallengeV2> challenge_v2;
    std::optional<OriginProofSidecar> origin_proof;
    Scope scope;
    std::chrono::steady_clock::time_point deadline;
    Descriptor executable;
    Descriptor authentication_turn;
    Descriptor parent_pidfd;
    Descriptor child_pidfd;
    Descriptor start_barrier;
    Descriptor status_channel;
    Descriptor stdout_writer;
    Descriptor stderr_writer;
    bool direct_output_writers_bound{};
    std::array<std::byte, sizeof(int)> status_bytes{};
    std::size_t status_bytes_received{};
    std::optional<PrecommitSources> precommit_sources;
    ProcessIdentity parent;
    ProcessIdentity child;
    std::unique_ptr<PolkitAgent> agent;
    std::atomic<bool> stop_authentication;
    std::atomic<bool> command_started;
    bool authentication_started{};
    bool authentication_settled{};
    bool parent_released{};
    bool committed{};
};

auto same_invocation(const Invocation &left, const Invocation &right) -> bool {
    return left.argv == right.argv && left.executable.path == right.executable.path &&
           left.executable.file_identity == right.executable.file_identity &&
           left.working_directory == right.working_directory &&
           left.environment_policy.digest == right.environment_policy.digest &&
           left.stdin_policy == right.stdin_policy &&
           left.output_recipient.machine.pinned_key == right.output_recipient.machine.pinned_key &&
           left.output_recipient.uid == right.output_recipient.uid;
}

auto same_authority_instance(const AuthorityInstance &left, const AuthorityInstance &right)
    -> bool {
    return left.profile.value == right.profile.value &&
           left.broker_boot_identity.value == right.broker_boot_identity.value &&
           left.policy_generation == right.policy_generation &&
           left.authority_process.uid == right.authority_process.uid &&
           left.authority_process.pid == right.authority_process.pid &&
           left.authority_process.start_identity == right.authority_process.start_identity &&
           left.mount_namespace == right.mount_namespace &&
           left.system_bus_owner == right.system_bus_owner &&
           left.policy_snapshot_digest == right.policy_snapshot_digest &&
           left.policy_snapshot_verity_digest == right.policy_snapshot_verity_digest &&
           left.policy_snapshot_device == right.policy_snapshot_device &&
           left.policy_snapshot_inode == right.policy_snapshot_inode;
}

auto same_route(const Route &left, const Route &right) -> bool {
    return left.id.value == right.id.value && left.profile.value == right.profile.value &&
           left.requester.pinned_key == right.requester.pinned_key &&
           left.target.pinned_key == right.target.pinned_key &&
           left.seat.pinned_key == right.seat.pinned_key &&
           left.selected_key.value == right.selected_key.value &&
           left.policy_generation == right.policy_generation &&
           left.remaining_lifetime == right.remaining_lifetime;
}

auto precommit_sources_live(const JobRecord &record, const LauncherOptions &options) -> bool {
    if (!record.precommit_sources.has_value()) {
        return options.controller_requirement ==
               LauncherOptions::ControllerRequirement::disposable_guest_compatibility;
    }
    return record.precommit_sources->live();
}

auto direct_output_writers_ready(const JobRecord &record) noexcept -> bool {
    return record.stdout_writer.valid() && record.stderr_writer.valid();
}

auto held_pair_requirements_ready(const JobRecord &record) noexcept -> bool {
    return record.authentication_turn.valid() &&
           (!record.direct_output_writers_bound || direct_output_writers_ready(record));
}

auto report_launcher_commit_stage(const char *const stage, const Error error) -> void {
    std::cerr << "launcher commit stage=" << stage << " error=" << static_cast<int>(error) << '\n';
}

auto report_launcher_start_stage(const char *const stage, const int error_number) -> void {
    std::cerr << "launcher start stage=" << stage << " errno=" << error_number << '\n';
}

auto process_start(const ProcessId pid) -> ProcessStartIdentity {
    if (pid <= 0) {
        return 0U;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    std::getline(input, line);
    const std::size_t end = line.rfind(')');
    if (end == std::string::npos) {
        return 0U;
    }
    std::size_t cursor = end + 2U;
    for (int field = 3; field < 22; ++field) {
        cursor = line.find(' ', cursor);
        if (cursor == std::string::npos) {
            return 0U;
        }
        ++cursor;
    }
    ProcessStartIdentity result{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        const auto digit = static_cast<ProcessStartIdentity>(line[cursor] - '0');
        if (result > (UINT64_MAX - digit) / 10U) {
            return 0U;
        }
        result = result * 10U + digit;
        ++cursor;
    }
    return result;
}

[[nodiscard]] auto
authentication_settlement_evidence(const AuthorityInstance &instance, const Route &route,
                                   const Scope &scope, const RequestId &request_id,
                                   const UserId caller_uid, const ProcessIdentity original_caller)
    -> Result<AuthenticationSettlementEvidence> {
    const auto epoch = current_profile_epoch();
    const auto raw_self = ::getpid();
    const auto maximum_process_id =
        static_cast<decltype(raw_self)>(std::numeric_limits<ProcessId>::max());
    if (!epoch.has_value() || *epoch != instance.policy_generation ||
        route.policy_generation != instance.policy_generation || raw_self <= 0 ||
        raw_self > maximum_process_id) {
        return std::unexpected{Error::denied};
    }
    const auto self = static_cast<ProcessId>(raw_self);
    const auto self_start = process_start(self);
    if (self_start == 0U) {
        return std::unexpected{Error::unavailable};
    }
    return AuthenticationSettlementEvidence{
        .request_id = request_id,
        .route_id = route.id,
        .scope_id = scope.request_id,
        .caller_uid = caller_uid,
        .caller_pid = original_caller.pid,
        .caller_start_identity = original_caller.start_identity,
        .caller_cgroup = scope.cgroup_identity,
        .broker_pid = self,
        .broker_start_identity = self_start,
        .boot = instance.broker_boot_identity,
        .profile_epoch = *epoch,
        .policy_generation = route.policy_generation,
    };
}

enum class AuthenticationPollObservation;

template <typename DurableWrite, typename Continuation>
auto durable_before_continuation(DurableWrite &&write, Continuation &&continuation)
    -> std::invoke_result_t<Continuation> {
    const auto durable = std::forward<DurableWrite>(write)();
    if (!durable.has_value()) {
        return std::unexpected{durable.error()};
    }
    return std::forward<Continuation>(continuation)();
}

#ifdef OMARCHY_PRIVILEGE_LAUNCHER_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
class FixtureAuthenticationSettlementLedger final {
  public:
    explicit FixtureAuthenticationSettlementLedger(const std::filesystem::path &directory)
        : paths_{.directory = directory} {}

    [[nodiscard]] auto write_prepared(const AuthenticationSettlementEvidence &evidence)
        -> Result<void> {
        return AuthenticationSettlementTestAccess::write_prepared(paths_, evidence);
    }

    [[nodiscard]] auto transition(const RequestId &request_id,
                                  const AuthenticationSettlementState state) -> Result<void> {
        return AuthenticationSettlementTestAccess::transition(paths_, request_id, state);
    }

  private:
    AuthenticationSettlementTestPaths paths_;
};
#endif

auto process_executable_is(const ProcessId pid, const std::string_view expected) -> bool {
    std::array<char, 4096> buffer{};
    const std::string path = "/proc/" + std::to_string(pid) + "/exe";
    const auto count = ::readlink(path.c_str(), buffer.data(), buffer.size());
    return count > 0 && static_cast<std::size_t>(count) == expected.size() &&
           std::string_view{buffer.data(), static_cast<std::size_t>(count)} == expected;
}

auto open_pidfd(const ProcessId pid) -> Descriptor {
    const long descriptor = ::syscall(SYS_pidfd_open, pid, 0U);
    if (descriptor < 0 || descriptor > std::numeric_limits<int>::max()) {
        return {};
    }
    return Descriptor{static_cast<int>(descriptor)};
}

auto pidfd_alive(const int descriptor) -> bool {
    if (descriptor < 0) {
        return false;
    }
    struct pollfd item{.fd = descriptor, .events = POLLIN, .revents = 0};
    return ::poll(&item, 1U, 0) == 0;
}

auto kill_pidfd(const int descriptor) -> void {
    if (descriptor >= 0) {
        (void)::syscall(SYS_pidfd_send_signal, descriptor, forced_termination_signal, nullptr, 0U);
    }
}

auto outside_logind_session() -> bool {
    std::ifstream input{"/proc/self/cgroup"};
    std::string line;
    while (std::getline(input, line)) {
        if (line.contains("session-") || line.contains("user@")) {
            return false;
        }
    }
    return input.eof();
}

auto disposable_guest_origin() -> bool {
    struct stat marker_status{};
    if (::lstat(guest_marker_path, &marker_status) != 0 || !S_ISREG(marker_status.st_mode) ||
        marker_status.st_uid != 0U || (marker_status.st_mode & static_cast<mode_t>(022)) != 0 ||
        marker_status.st_nlink != 1U) {
        return false;
    }
    std::ifstream product{"/sys/class/dmi/id/product_name"};
    std::ifstream marker{guest_marker_path};
    std::string product_name;
    std::string sentinel;
    std::getline(product, product_name);
    std::getline(marker, sentinel);
    return product_name == "PrivilegeLab" && sentinel == "omarchy-privilege-lab-v1";
}

auto load_administrator_enrollment(const std::filesystem::path &path)
    -> Result<std::vector<UserId>> {
    if (!path.is_absolute() || path.lexically_normal() != path || ::geteuid() != 0) {
        return std::unexpected{Error::invalid_input};
    }
    for (const auto &part : components(path.native())) {
        struct stat metadata{};
        if (::lstat(part.c_str(), &metadata) != 0 || metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             static_cast<unsigned int>(S_IWGRP | S_IWOTH)) != 0U) {
            return std::unexpected{Error::denied};
        }
    }
    struct stat path_metadata{};
    if (::lstat(path.c_str(), &path_metadata) != 0 || !S_ISREG(path_metadata.st_mode) ||
        (path_metadata.st_mode & 0077U) != 0U) {
        return std::unexpected{Error::denied};
    }
    Descriptor const file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat opened{};
    if (!file.valid() || ::fstat(file.get(), &opened) != 0 ||
        opened.st_dev != path_metadata.st_dev || opened.st_ino != path_metadata.st_ino ||
        opened.st_size <= 0 || opened.st_size > 4096) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(opened.st_size), '\0');
    if (!read_exact(file.get(), contents.data(), contents.size()) ||
        !contents.starts_with("version=1\n")) {
        return std::unexpected{Error::denied};
    }
    std::vector<UserId> identities;
    std::size_t cursor = sizeof("version=1\n") - 1U;
    while (cursor < contents.size()) {
        const auto end = contents.find('\n', cursor);
        if (end == std::string::npos || end == cursor || end - cursor > 32U) {
            return std::unexpected{Error::invalid_input};
        }
        const std::string_view line{contents.data() + cursor, end - cursor};
        if (!line.starts_with("uid=")) {
            return std::unexpected{Error::invalid_input};
        }
        UserId uid{};
        const auto digits = line.substr(4U);
        const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), uid);
        if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size() ||
            std::ranges::find(identities, uid) != identities.end()) {
            return std::unexpected{Error::invalid_input};
        }
        identities.push_back(uid);
        cursor = end + 1U;
        if (identities.size() > 32U) {
            return std::unexpected{Error::invalid_input};
        }
    }
    if (identities.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    return identities;
}

auto write_exact(const int descriptor, const void *bytes, std::size_t remaining) -> bool {
    const auto *cursor = static_cast<const char *>(bytes);
    while (remaining > 0U) {
        const auto count = ::write(descriptor, cursor, remaining);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        remaining -= static_cast<std::size_t>(count);
    }
    return true;
}

auto read_exact(const int descriptor, void *bytes, std::size_t remaining) -> bool {
    auto *cursor = static_cast<char *>(bytes);
    while (remaining > 0U) {
        const auto count = ::read(descriptor, cursor, remaining);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        cursor += count;
        remaining -= static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto make_nonblocking(const int descriptor) noexcept -> bool {
    const int flags = ::fcntl(descriptor, F_GETFL);
    if (flags < 0) {
        return false;
    }
    const auto requested = std::bit_or<unsigned int>{}(static_cast<unsigned int>(flags),
                                                       static_cast<unsigned int>(O_NONBLOCK));
    return requested <= static_cast<unsigned int>(std::numeric_limits<int>::max()) &&
           ::fcntl(descriptor, F_SETFL, static_cast<int>(requested)) == 0;
}

auto open_maintenance_lease() -> Descriptor {
    Descriptor lease{::open(authentication_lock_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)};
    if (!lease.valid()) {
        report_launcher_start_stage("maintenance_lease_open", errno);
        return {};
    }
    struct stat metadata{};
    if (::fstat(lease.get(), &metadata) != 0) {
        report_launcher_start_stage("maintenance_lease_fstat", errno);
        return {};
    }
    if (!S_ISREG(metadata.st_mode) || metadata.st_uid != 0 || (metadata.st_mode & 0077U) != 0U) {
        report_launcher_start_stage("maintenance_lease_metadata", 0);
        return {};
    }
    if (::flock(lease.get(), LOCK_SH | LOCK_NB) != 0) {
        report_launcher_start_stage("maintenance_lease_flock", errno);
        return {};
    }
    return lease;
}

auto valid_target_turn(const int descriptor) -> bool {
    constexpr std::array<std::pair<const char *, UserId>, 3> directories{
        std::pair{"/run/user", 0U},
        std::pair{"/run/user/1000", managed_requester_uid},
        std::pair{"/run/user/1000/omarchy-auth-prompts", managed_requester_uid},
    };
    for (const auto &[path, owner] : directories) {
        struct stat metadata{};
        if (::lstat(path, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != owner || (metadata.st_mode & 0022U) != 0U) {
            return false;
        }
    }
    struct stat path_metadata{};
    struct stat held_metadata{};
    if (::lstat(target_turn_path, &path_metadata) != 0 ||
        ::fstat(descriptor, &held_metadata) != 0 || !S_ISREG(path_metadata.st_mode) ||
        !S_ISREG(held_metadata.st_mode) || path_metadata.st_uid != managed_requester_uid ||
        path_metadata.st_nlink != 1 || (path_metadata.st_mode & 0022U) != 0U ||
        path_metadata.st_dev != held_metadata.st_dev ||
        path_metadata.st_ino != held_metadata.st_ino) {
        return false;
    }
    Descriptor const probe{::open(target_turn_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat probe_metadata{};
    if (!probe.valid() || ::fstat(probe.get(), &probe_metadata) != 0 ||
        probe_metadata.st_dev != held_metadata.st_dev ||
        probe_metadata.st_ino != held_metadata.st_ino) {
        return false;
    }
    errno = 0;
    if (::flock(probe.get(), LOCK_EX | LOCK_NB) == 0) {
        (void)::flock(probe.get(), LOCK_UN);
        return false;
    }
    if (errno != EWOULDBLOCK || ::flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
        return false;
    }
    errno = 0;
    return ::flock(probe.get(), LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
}

auto close_except_six(const int first, const int second, const int third, const int fourth,
                      const int fifth, const int sixth) -> bool {
    std::array<int, 6> keep{first, second, third, fourth, fifth, sixth};
    std::ranges::sort(keep);
    unsigned int begin = 3U;
    for (const int descriptor : keep) {
        if (descriptor < 3) {
            return false;
        }
        const auto end = static_cast<unsigned int>(descriptor);
        if (begin < end && ::close_range(begin, end - 1U, 0) != 0) {
            return false;
        }
        begin = end + 1U;
    }
    return ::close_range(begin, UINT_MAX, 0) == 0;
}

auto run_pkexec_child(const int barrier, const int turn, const int lease, const int stdout_writer,
                      const int stderr_writer, char *const *const arguments) -> void {
    if (::prctl(PR_SET_PDEATHSIG, forced_termination_signal) != 0 ||
        ::prctl(PR_SET_DUMPABLE, 0) != 0 || ::dup2(stdout_writer, STDOUT_FILENO) != STDOUT_FILENO ||
        ::dup2(stderr_writer, STDERR_FILENO) != STDERR_FILENO || ::dup2(barrier, 8) != 8 ||
        ::dup2(turn, 9) != 9 || ::dup2(lease, 10) != 10 || ::close_range(3U, 7U, 0) != 0 ||
        ::close_range(11U, UINT_MAX, 0) != 0) {
        _exit(127);
    }
    const int null_input = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_input < 0 || ::dup2(null_input, STDIN_FILENO) != STDIN_FILENO) {
        _exit(127);
    }
    (void)::close(null_input);
    char token{};
    const bool released = ::read(8, &token, 1U) == 1 && token == 'G';
    (void)::close(8);
    if (!released || ::chdir("/") != 0) {
        _exit(127);
    }
    char *const empty_environment[] = {nullptr};
    ::execve("/usr/bin/pkexec", arguments, empty_environment);
    _exit(127);
}

auto run_owned_parent(const int status_channel, const int barrier, const int turn, const int lease,
                      const int stdout_writer, const int stderr_writer,
                      char *const *const arguments) -> void {
    if (!close_except_six(status_channel, barrier, turn, lease, stdout_writer, stderr_writer)) {
        report_launcher_start_stage("owned_parent_close", errno);
        _exit(127);
    }
    if (::prctl(PR_SET_PDEATHSIG, forced_termination_signal) != 0) {
        report_launcher_start_stage("owned_parent_pdeathsig", errno);
        _exit(127);
    }
    if (::setsid() < 0) {
        report_launcher_start_stage("owned_parent_setsid", errno);
        _exit(127);
    }
    if (::setgroups(0U, nullptr) != 0) {
        report_launcher_start_stage("owned_parent_setgroups", errno);
        _exit(127);
    }
    if (::setgid(managed_requester_uid) != 0) {
        report_launcher_start_stage("owned_parent_setgid", errno);
        _exit(127);
    }
    if (::setuid(managed_requester_uid) != 0) {
        report_launcher_start_stage("owned_parent_setuid", errno);
        _exit(127);
    }
    if (::prctl(PR_SET_DUMPABLE, 0) != 0) {
        report_launcher_start_stage("owned_parent_dumpable", errno);
        _exit(127);
    }
    const auto child = ::fork();
    if (child == 0) {
        (void)::close(status_channel);
        run_pkexec_child(barrier, turn, lease, stdout_writer, stderr_writer, arguments);
    }
    (void)::close(barrier);
    (void)::close(turn);
    (void)::close(lease);
    (void)::close(stdout_writer);
    (void)::close(stderr_writer);
    if (child <= 0 || child > INT32_MAX) {
        report_launcher_start_stage("owned_child_fork", child < 0 ? errno : 0);
        _exit(127);
    }
    const auto child_pid = static_cast<ProcessId>(child);
    if (!write_exact(status_channel, &child_pid, sizeof(child_pid))) {
        report_launcher_start_stage("owned_child_pid_send", errno);
        (void)::syscall(SYS_kill, child, forced_termination_signal);
        _exit(127);
    }
    int status{};
    if (::waitpid(child, &status, 0) != child ||
        !write_exact(status_channel, &status, sizeof(status))) {
        _exit(127);
    }
    // Keep the authorization subject available while the broker closes the agent.
    // EOF releases it if the broker drops the status channel.
    constexpr int terminal_hold_ms{1000};
    pollfd release{.fd = status_channel, .events = POLLIN, .revents = 0};
    (void)::poll(&release, 1U, terminal_hold_ms);
    _exit(0);
}

auto build_pkexec_arguments(const Invocation &invocation, std::vector<std::string> &storage,
                            std::vector<char *> &arguments) -> bool {
    storage.clear();
    arguments.clear();
    storage.reserve(invocation.argv.size() + 3U);
    storage.emplace_back("pkexec");
    storage.emplace_back("--disable-internal-agent");
    storage.emplace_back("--keep-cwd");
    for (const Bytes &bytes : invocation.argv) {
        storage.push_back(text_of(bytes));
    }
    arguments.reserve(storage.size() + 1U);
    for (auto &word : storage) {
        arguments.push_back(word.data());
    }
    arguments.push_back(nullptr);
    return arguments.size() == invocation.argv.size() + 4U;
}

struct HeldPairDescriptors final {
    Descriptor barrier_read;
    Descriptor barrier_write;
    Descriptor status_read;
    Descriptor status_write;
    Descriptor child_status;
    Descriptor child_barrier;
    Descriptor child_turn;
    Descriptor child_lease;
    Descriptor child_stdout;
    Descriptor child_stderr;
};

[[nodiscard]] auto prepare_held_pair_descriptors(const JobRecord &record, const Descriptor &lease)
    -> std::optional<HeldPairDescriptors> {
    std::array<int, 2> barrier{};
    std::array<int, 2> status{};
    if (::pipe2(barrier.data(), O_CLOEXEC) != 0) {
        report_launcher_start_stage("barrier_pipe", errno);
        return std::nullopt;
    }
    Descriptor barrier_read{barrier[0]};
    Descriptor barrier_write{barrier[1]};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, status.data()) != 0) {
        report_launcher_start_stage("status_socket", errno);
        return std::nullopt;
    }
    Descriptor status_read{status[0]};
    Descriptor status_write{status[1]};
    Descriptor child_status{::fcntl(status_write.get(), F_DUPFD_CLOEXEC, 10)};
    if (!child_status.valid()) {
        report_launcher_start_stage("status_duplicate", errno);
        return std::nullopt;
    }
    Descriptor child_barrier{::fcntl(barrier_read.get(), F_DUPFD_CLOEXEC, 10)};
    if (!child_barrier.valid()) {
        report_launcher_start_stage("barrier_duplicate", errno);
        return std::nullopt;
    }
    Descriptor child_turn{::fcntl(record.authentication_turn.get(), F_DUPFD_CLOEXEC, 10)};
    if (!child_turn.valid()) {
        report_launcher_start_stage("turn_duplicate", errno);
        return std::nullopt;
    }
    Descriptor child_lease{::fcntl(lease.get(), F_DUPFD_CLOEXEC, 10)};
    if (!child_lease.valid()) {
        report_launcher_start_stage("lease_duplicate", errno);
        return std::nullopt;
    }
    const int stdout_source =
        record.direct_output_writers_bound ? record.stdout_writer.get() : STDOUT_FILENO;
    const int stderr_source =
        record.direct_output_writers_bound ? record.stderr_writer.get() : STDERR_FILENO;
    Descriptor child_stdout{::fcntl(stdout_source, F_DUPFD_CLOEXEC, 11)};
    if (!child_stdout.valid()) {
        report_launcher_start_stage("stdout_duplicate", errno);
        return std::nullopt;
    }
    Descriptor child_stderr{::fcntl(stderr_source, F_DUPFD_CLOEXEC, 11)};
    if (!child_stderr.valid()) {
        report_launcher_start_stage("stderr_duplicate", errno);
        return std::nullopt;
    }
    return HeldPairDescriptors{
        .barrier_read = std::move(barrier_read),
        .barrier_write = std::move(barrier_write),
        .status_read = std::move(status_read),
        .status_write = std::move(status_write),
        .child_status = std::move(child_status),
        .child_barrier = std::move(child_barrier),
        .child_turn = std::move(child_turn),
        .child_lease = std::move(child_lease),
        .child_stdout = std::move(child_stdout),
        .child_stderr = std::move(child_stderr),
    };
}

[[nodiscard]] auto reap_parent_nonblocking(const JobRecord &record) -> Result<bool>;

[[nodiscard]] auto stop_and_reap_failed_held_parent(const JobRecord &record) -> bool {
    if (!record.parent_pidfd.valid()) {
        return false;
    }
    constexpr auto cleanup_timeout = std::chrono::milliseconds{250};
    kill_pidfd(record.parent_pidfd.get());
    const auto deadline = std::chrono::steady_clock::now() + cleanup_timeout;
    pollfd pending{.fd = record.parent_pidfd.get(), .events = POLLIN, .revents = 0};
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds{0}) {
            return false;
        }
        const int ready = ::poll(&pending, 1U, static_cast<int>(remaining.count()));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        return ready > 0 && reap_parent_nonblocking(record).value_or(false);
    }
}

[[nodiscard]] auto read_held_child_pid(const int status, ProcessId &child,
                                       const std::chrono::steady_clock::time_point deadline)
    -> bool {
    pollfd pending{.fd = status, .events = POLLIN, .revents = 0};
    for (;;) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds{0}) {
            errno = ETIMEDOUT;
            return false;
        }
        const int ready = ::poll(&pending, 1U, static_cast<int>(remaining.count()));
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready == 0) {
            errno = ETIMEDOUT;
        }
        // The owned parent writes one native PID in a single pipe write.
        return ready > 0 && std::cmp_equal(::read(status, &child, sizeof(child)), sizeof(child));
    }
}

auto capture_held_pair_processes(JobRecord &record, const ProcessId parent,
                                 const Descriptor &status_read) -> bool {
    record.parent = {
        .uid = managed_requester_uid,
        .pid = parent,
        .start_identity = process_start(parent),
    };
    record.parent_pidfd = open_pidfd(record.parent.pid);
    if (!record.parent_pidfd.valid()) {
        report_launcher_start_stage("parent_pidfd", errno);
        return false;
    }
    if (record.parent.start_identity == 0U) {
        report_launcher_start_stage("parent_start_identity", 0);
        kill_pidfd(record.parent_pidfd.get());
        return false;
    }
    ProcessId child{};
    errno = 0;
    constexpr auto startup_timeout = std::chrono::milliseconds{500};
    const auto startup_deadline =
        std::min(record.deadline, std::chrono::steady_clock::now() + startup_timeout);
    if (!read_held_child_pid(status_read.get(), child, startup_deadline)) {
        report_launcher_start_stage("child_pid_receive", errno);
        return false;
    }
    if (child <= 0) {
        report_launcher_start_stage("child_pid_value", 0);
        kill_pidfd(record.parent_pidfd.get());
        return false;
    }
    record.child = {
        .uid = managed_requester_uid,
        .pid = child,
        .start_identity = process_start(child),
    };
    record.child_pidfd = open_pidfd(child);
    if (!record.child_pidfd.valid()) {
        report_launcher_start_stage("child_pidfd", errno);
        kill_pidfd(record.parent_pidfd.get());
        return false;
    }
    if (record.child.start_identity == 0U) {
        report_launcher_start_stage("child_start_identity", 0);
        kill_pidfd(record.parent_pidfd.get());
        kill_pidfd(record.child_pidfd.get());
        return false;
    }
    errno = 0;
    if (!pidfd_alive(record.child_pidfd.get())) {
        report_launcher_start_stage("child_liveness", errno);
        kill_pidfd(record.parent_pidfd.get());
        kill_pidfd(record.child_pidfd.get());
        return false;
    }
    return true;
}

auto start_held_pair(JobRecord &record) -> bool {
    std::vector<std::string> words;
    std::vector<char *> arguments;
    if (!build_pkexec_arguments(record.invocation, words, arguments)) {
        report_launcher_start_stage("arguments", 0);
        return false;
    }
    Descriptor lease = open_maintenance_lease();
    if (!lease.valid()) {
        return false;
    }
    if (!held_pair_requirements_ready(record)) {
        report_launcher_start_stage("authentication_turn", 0);
        return false;
    }
    auto descriptors = prepare_held_pair_descriptors(record, lease);
    if (!descriptors.has_value()) {
        return false;
    }
    if (!one_thread_only()) {
        report_launcher_start_stage("thread_count", 0);
        return false;
    }
    const auto parent = ::fork();
    if (parent == 0) {
        run_owned_parent(descriptors->child_status.get(), descriptors->child_barrier.get(),
                         descriptors->child_turn.get(), descriptors->child_lease.get(),
                         descriptors->child_stdout.get(), descriptors->child_stderr.get(),
                         arguments.data());
    }
    descriptors->child_status.reset();
    descriptors->child_barrier.reset();
    descriptors->child_turn.reset();
    descriptors->child_lease.reset();
    descriptors->child_stdout.reset();
    descriptors->child_stderr.reset();
    descriptors->barrier_read.reset();
    descriptors->status_write.reset();
    lease.reset();
    record.authentication_turn.reset();
    if (parent <= 0 || parent > INT32_MAX) {
        report_launcher_start_stage("parent_fork", parent < 0 ? errno : 0);
        return false;
    }
    if (!capture_held_pair_processes(record, static_cast<ProcessId>(parent),
                                     descriptors->status_read)) {
        descriptors->barrier_write.reset();
        if (!stop_and_reap_failed_held_parent(record)) {
            report_launcher_start_stage("held_parent_cleanup", 0);
        }
        return false;
    }
    errno = 0;
    if (!make_nonblocking(descriptors->status_read.get())) {
        report_launcher_start_stage("status_nonblocking", errno);
        kill_pidfd(record.parent_pidfd.get());
        kill_pidfd(record.child_pidfd.get());
        return false;
    }
    record.start_barrier = std::move(descriptors->barrier_write);
    record.status_channel = std::move(descriptors->status_read);
    return true;
}

auto executable_and_held_pair_ready(JobRecord &record) -> bool {
    const auto measured =
        measure_executable_identity(record.invocation.executable.path, managed_requester_uid);
    if (!measured.has_value()) {
        report_launcher_commit_stage("executable_measure", measured.error());
        return false;
    }
    if (measured->file_identity != record.invocation.executable.file_identity) {
        report_launcher_commit_stage("executable_identity", Error::denied);
        return false;
    }
    struct stat pinned{};
    if (::fstat(record.executable.get(), &pinned) != 0) {
        report_launcher_start_stage("pinned_executable_fstat", errno);
        return false;
    }
    if (identity_bytes(pinned) != measured->file_identity) {
        report_launcher_commit_stage("pinned_executable_identity", Error::denied);
        return false;
    }
    if (!start_held_pair(record)) {
        report_launcher_commit_stage("held_pair_start", Error::denied);
        return false;
    }
    return true;
}

auto text_of(const Bytes &bytes) -> std::string {
    std::string result;
    result.reserve(bytes.size());
    for (const std::byte value : bytes) {
        result.push_back(static_cast<char>(std::to_integer<unsigned char>(value)));
    }
    return result;
}

auto valid_unicode_scalar(const std::uint32_t codepoint, const unsigned int continuation) -> bool {
    if ((continuation == 1U && codepoint < 0x80U) || (continuation == 2U && codepoint < 0x800U) ||
        (continuation == 3U && codepoint < 0x10000U)) {
        return false;
    }
    return (codepoint < 0xd800U || codepoint > 0xdfffU) && codepoint <= 0x10ffffU;
}

auto valid_utf8(const Bytes &bytes) -> bool {
    std::size_t index{};
    while (index < bytes.size()) {
        const auto first = std::to_integer<std::uint8_t>(bytes[index]);
        if (first == 0U) {
            return false;
        }
        if (first < 0x80U) {
            ++index;
            continue;
        }
        unsigned int continuation{};
        std::uint32_t codepoint{};
        if (first >= 0xc2U && first <= 0xdfU) {
            continuation = 1U;
            codepoint = first & 0x1fU;
        } else if (first >= 0xe0U && first <= 0xefU) {
            continuation = 2U;
            codepoint = first & 0x0fU;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            continuation = 3U;
            codepoint = first & 0x07U;
        } else {
            return false;
        }
        if (index + continuation >= bytes.size()) {
            return false;
        }
        for (unsigned int offset = 1U; offset <= continuation; ++offset) {
            const auto next = std::to_integer<std::uint8_t>(bytes[index + offset]);
            if ((next & 0xc0U) != 0x80U) {
                return false;
            }
            codepoint = (codepoint << 6U) | (next & 0x3fU);
        }
        if (!valid_unicode_scalar(codepoint, continuation)) {
            return false;
        }
        index += continuation + 1U;
    }
    return true;
}

auto canonical_absolute_path(const Bytes &bytes) -> bool {
    if (bytes.empty() || bytes.size() > 4096U || !valid_utf8(bytes)) {
        return false;
    }
    const std::string text = text_of(bytes);
    const std::filesystem::path path{text};
    return path.is_absolute() && path.lexically_normal() == path && !text.contains("//") &&
           text.back() != '/';
}

auto append_number(Bytes &bytes, std::uint64_t number) -> void {
    constexpr std::string_view digits{"0123456789abcdef"};
    for (int shift = 60; shift >= 0; shift -= 4) {
        const auto nibble =
            static_cast<std::size_t>((number >> static_cast<unsigned int>(shift)) & 0x0fU);
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(digits[nibble])));
    }
}

auto identity_bytes(const struct stat &metadata) -> Bytes {
    Bytes result;
    result.reserve(128U);
    append_number(result, static_cast<std::uint64_t>(metadata.st_dev));
    append_number(result, static_cast<std::uint64_t>(metadata.st_ino));
    append_number(result, static_cast<std::uint64_t>(metadata.st_size));
    append_number(result, static_cast<std::uint64_t>(metadata.st_ctim.tv_sec));
    append_number(result, static_cast<std::uint64_t>(metadata.st_ctim.tv_nsec));
    append_number(result, static_cast<std::uint64_t>(metadata.st_mtim.tv_sec));
    append_number(result, static_cast<std::uint64_t>(metadata.st_mtim.tv_nsec));
    append_number(result, static_cast<std::uint64_t>(metadata.st_mode));
    return result;
}

auto components(const std::string &path) -> std::vector<std::string> {
    std::vector<std::string> result{"/"};
    for (const auto &part : std::filesystem::path{path}.relative_path()) {
        std::string next = result.back();
        if (next != "/") {
            next.push_back('/');
        }
        next += part.native();
        result.push_back(std::move(next));
    }
    return result;
}

auto one_thread_only() -> bool {
    std::size_t count{};
    for (const auto &entry : std::filesystem::directory_iterator{"/proc/self/task"}) {
        (void)entry;
        ++count;
        if (count > 1U) {
            return false;
        }
    }
    return count == 1U;
}

auto refuse_precommit(OutcomeStore &outcomes, const RequestId &id, const Error reason)
    -> Result<ExecutionResult> {
    const auto cancelled = outcomes.cancel(id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    return std::unexpected{reason};
}

auto terminal_from_linux_wait_status(const int status) -> Result<TerminalStatus> {
    const auto raw = static_cast<unsigned int>(status);
    const auto signal = raw & 0x7fU;
    if (signal == 0U) {
        return TerminalStatus{Exited{.status = static_cast<std::int32_t>((raw >> 8U) & 0xffU)}};
    }
    if (signal != 0x7fU) {
        return TerminalStatus{Signaled{.signal = static_cast<std::int32_t>(signal)}};
    }
    return std::unexpected{Error::unknown_execution_outcome};
}

enum class StatusChannelState { pending, complete, lost };

[[nodiscard]] auto consume_status_channel(JobRecord &record) -> Result<StatusChannelState> {
    while (record.status_bytes_received < record.status_bytes.size()) {
        const std::size_t remaining = record.status_bytes.size() - record.status_bytes_received;
        const auto received =
            ::read(record.status_channel.get(),
                   record.status_bytes.data() + record.status_bytes_received, remaining);
        if (received > 0) {
            record.status_bytes_received += static_cast<std::size_t>(received);
            continue;
        }
        if (received == 0) {
            return StatusChannelState::lost;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return StatusChannelState::pending;
        }
        return std::unexpected{Error::unavailable};
    }
    return StatusChannelState::complete;
}

[[nodiscard]] auto reap_parent_nonblocking(const JobRecord &record) -> Result<bool> {
    int status{};
    constexpr int do_not_block = 1; // Linux WNOHANG ABI value.
    const auto reaped = ::waitpid(record.parent.pid, &status, do_not_block);
    if (reaped == record.parent.pid || (reaped < 0 && errno == ECHILD)) {
        return true;
    }
    if (reaped == 0) {
        return false;
    }
    return std::unexpected{Error::unavailable};
}

[[nodiscard]] auto terminal_status_from_channel(const JobRecord &record) -> Result<TerminalStatus> {
    if (record.status_bytes_received != record.status_bytes.size()) {
        return std::unexpected{Error::invalid_input};
    }
    int status{};
    // INVARIANT: status_bytes contains exactly the parent process's one native int wait status.
    std::memcpy(&status, record.status_bytes.data(), sizeof(status));
    return terminal_from_linux_wait_status(status);
}

[[nodiscard]] auto settle_authenticated_record(JobRecord &record) -> Result<void> {
    if (record.authentication_settled) {
        return {};
    }
    const auto settled = AuthenticationSettlementLedger::transition(
        record.request_id, AuthenticationSettlementState::settled);
    if (!settled.has_value()) {
        return std::unexpected{settled.error()};
    }
    record.authentication_settled = true;
    return {};
}

[[nodiscard]] auto cancel_uncommitted_record(OutcomeStore &outcomes, JobRecord &record)
    -> Result<void> {
    if (record.committed) {
        return std::unexpected{Error::denied};
    }
    const auto cancelled = outcomes.cancel(record.request_id);
    if (!cancelled.has_value()) {
        return std::unexpected{cancelled.error()};
    }
    if (!std::holds_alternative<NotStarted>(cancelled->outcome)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    // A native pre-commit refusal is definitive even if no polkit receipt was possible.
    // Preserve the job when either durable write fails so cancellation can retry.
    if (record.authentication_started) {
        return settle_authenticated_record(record);
    }
    if (record.authentication_settled) {
        return {};
    }
    const auto settled = AuthenticationSettlementLedger::settle_cancelled_before_start(*cancelled);
    if (!settled.has_value()) {
        return std::unexpected{settled.error()};
    }
    record.authentication_settled = true;
    return {};
}

[[nodiscard]] auto held_approval_frame(const JobRecord &record,
                                       const HardwareKeyFingerprint &receipt_key) -> Result<Bytes> {
    return approval_frame_for_job(record.challenge, record.challenge_v2, receipt_key);
}

enum class AuthenticationPollObservation {
    receipt,
    identity_refusal,
    ambiguous,
    unavailable,
    idle,
};

[[nodiscard]] auto settlement_proven(const AuthenticationPollObservation observation) noexcept
    -> bool {
    return observation == AuthenticationPollObservation::receipt ||
           observation == AuthenticationPollObservation::identity_refusal;
}

[[nodiscard]] auto observe_authentication_poll(const Result<bool> &authentication,
                                               const bool authenticated,
                                               const bool identity_refused)
    -> AuthenticationPollObservation {
    if (!authentication.has_value()) {
        return authentication.error() == Error::denied && identity_refused
                   ? AuthenticationPollObservation::identity_refusal
               : authentication.error() == Error::unavailable
                   ? AuthenticationPollObservation::unavailable
                   : AuthenticationPollObservation::ambiguous;
    }
    if (*authentication && authenticated) {
        return AuthenticationPollObservation::receipt;
    }
    return *authentication ? AuthenticationPollObservation::ambiguous
                           : AuthenticationPollObservation::idle;
}

template <typename Settler>
auto dispatch_authentication_poll(const Result<bool> &authentication, const bool authenticated,
                                  const bool identity_refused, Settler &&settler)
    -> Result<AuthenticationPollObservation> {
    const auto observation =
        observe_authentication_poll(authentication, authenticated, identity_refused);
    if (settlement_proven(observation)) {
        const auto settled = std::forward<Settler>(settler)();
        if (!settled.has_value()) {
            return std::unexpected{settled.error()};
        }
    }
    return observation;
}

[[nodiscard]] auto drive_active_committed_job(JobRecord &record, const bool terminal_poll)
    -> Result<void> {
    if (process_executable_is(record.child.pid, text_of(record.invocation.executable.path))) {
        record.command_started.store(true);
    }
    if (!record.command_started.load() && std::chrono::steady_clock::now() >= record.deadline) {
        record.stop_authentication.store(true);
        if (process_executable_is(record.child.pid, "/usr/bin/pkexec")) {
            kill_pidfd(record.child_pidfd.get());
        }
    }
    if ((record.stop_authentication.load() && !terminal_poll) || record.agent == nullptr) {
        return {};
    }
    const auto authentication = record.agent->poll(std::chrono::milliseconds{0});
    const auto observation = dispatch_authentication_poll(
        authentication, record.agent->authenticated(), record.agent->identity_refused(),
        [&record] { return settle_authenticated_record(record); });
    if (!observation.has_value()) {
        return std::unexpected{observation.error()};
    }
    if (*observation != AuthenticationPollObservation::receipt &&
        *observation != AuthenticationPollObservation::idle) {
        record.stop_authentication.store(true);
    }
    return {};
}

[[nodiscard]] auto durable_outcome(OutcomeStore &outcomes, const RequestId &request_id)
    -> Result<std::optional<ExecutionResult>> {
    const auto outcome = outcomes.query(request_id);
    if (!outcome.has_value()) {
        return std::unexpected{outcome.error()};
    }
    return std::optional{*outcome};
}

[[nodiscard]] auto release_terminal_parent(JobRecord &record) -> bool {
    if (terminal_status_from_channel(record).has_value() && record.agent != nullptr) {
        const auto retired = record.agent->poll_retirement();
        if (retired.has_value() && !*retired && pidfd_alive(record.parent_pidfd.get())) {
            return false;
        }
        if (retired.has_value() && *retired) {
            const auto settled = settle_authenticated_record(record);
            if (!settled.has_value()) {
                report_launcher_commit_stage("agent_retirement_ledger", settled.error());
            }
        } else {
            report_launcher_commit_stage("agent_retirement",
                                         retired.has_value() ? Error::expired : retired.error());
        }
    }
    (void)::shutdown(record.status_channel.get(), SHUT_WR);
    record.parent_released = true;
    return true;
}

[[nodiscard]] auto resolve_stopped_committed_job(JobRecord &record, OutcomeStore &outcomes,
                                                 const RequestId &request_id)
    -> Result<std::optional<ExecutionResult>> {
    const auto channel = consume_status_channel(record);
    if (!channel.has_value()) {
        return std::unexpected{channel.error()};
    }
    if (*channel == StatusChannelState::pending) {
        return std::nullopt;
    }
    if (*channel == StatusChannelState::complete && !record.parent_released &&
        !release_terminal_parent(record)) {
        return std::nullopt;
    }
    const auto parent_reaped = reap_parent_nonblocking(record);
    if (!parent_reaped.has_value()) {
        return std::unexpected{parent_reaped.error()};
    }
    if (!*parent_reaped) {
        if (*channel == StatusChannelState::lost) {
            kill_pidfd(record.parent_pidfd.get());
        }
        return std::nullopt;
    }
    if (*channel == StatusChannelState::lost) {
        return durable_outcome(outcomes, request_id);
    }
    const auto terminal = terminal_status_from_channel(record);
    if (!terminal.has_value()) {
        return durable_outcome(outcomes, request_id);
    }
    const auto finished = outcomes.finish(request_id, *terminal);
    if (!finished.has_value()) {
        return std::unexpected{finished.error()};
    }
    return std::optional{*finished};
}

} // namespace

auto PrecommitSources::create(const int seat_lock_eventfd, const int transport_socket) noexcept
    -> Result<PrecommitSources> {
    std::array<char, 64> link_path{};
    const int path_size =
        std::snprintf(link_path.data(), link_path.size(), "/proc/self/fd/%d", seat_lock_eventfd);
    std::array<char, 64> target{};
    const auto target_size = path_size > 0 && std::cmp_less(path_size, link_path.size())
                                 ? ::readlink(link_path.data(), target.data(), target.size())
                                 : -1;
    constexpr std::string_view eventfd_name{"anon_inode:[eventfd]"};
    int socket_type{};
    socklen_t type_size = sizeof(socket_type);
    int domain{};
    socklen_t domain_size = sizeof(domain);
    ucred peer{};
    socklen_t peer_size = sizeof(peer);
    if (!std::cmp_equal(target_size, eventfd_name.size()) ||
        std::string_view{target.data(), eventfd_name.size()} != eventfd_name ||
        ::getsockopt(transport_socket, SOL_SOCKET, SO_TYPE, &socket_type, &type_size) != 0 ||
        type_size != sizeof(socket_type) || socket_type != SOCK_SEQPACKET ||
        ::getsockopt(transport_socket, SOL_SOCKET, SO_DOMAIN, &domain, &domain_size) != 0 ||
        domain_size != sizeof(domain) || domain != AF_UNIX ||
        ::getsockopt(transport_socket, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 ||
        peer_size != sizeof(peer) || peer.uid != ::geteuid()) {
        return std::unexpected{Error::denied};
    }
    const int seat_copy = ::fcntl(seat_lock_eventfd, F_DUPFD_CLOEXEC, 3);
    if (seat_copy < 0) {
        return std::unexpected{Error::unavailable};
    }
    const int transport_copy = ::fcntl(transport_socket, F_DUPFD_CLOEXEC, 3);
    if (transport_copy < 0) {
        (void)::close(seat_copy);
        return std::unexpected{Error::unavailable};
    }
    PrecommitSources source{seat_copy, transport_copy, std::nullopt};
    if (!source.live()) {
        return std::unexpected{Error::denied};
    }
    return source;
}

auto PrecommitSources::create(const int seat_lock_eventfd, const int transport_socket,
                              DirectQueuedPrecommitWatch watch) noexcept
    -> Result<PrecommitSources> {
    if (!watch.live()) {
        return std::unexpected{Error::denied};
    }
    auto sources = create(seat_lock_eventfd, transport_socket);
    if (!sources.has_value()) {
        return std::unexpected{sources.error()};
    }
    sources->watch_.emplace(std::move(watch));
    if (!sources->live()) {
        return std::unexpected{Error::denied};
    }
    return sources;
}

PrecommitSources::PrecommitSources(PrecommitSources &&other) noexcept
    : seat_lock_eventfd_{std::exchange(other.seat_lock_eventfd_, -1)},
      transport_socket_{std::exchange(other.transport_socket_, -1)},
      watch_{std::move(other.watch_)} {}

auto PrecommitSources::operator=(PrecommitSources &&other) noexcept -> PrecommitSources & {
    if (this != &other) {
        if (seat_lock_eventfd_ >= 0) {
            (void)::close(seat_lock_eventfd_);
        }
        if (transport_socket_ >= 0) {
            (void)::close(transport_socket_);
        }
        seat_lock_eventfd_ = std::exchange(other.seat_lock_eventfd_, -1);
        transport_socket_ = std::exchange(other.transport_socket_, -1);
        watch_ = std::move(other.watch_);
    }
    return *this;
}

PrecommitSources::~PrecommitSources() {
    if (seat_lock_eventfd_ >= 0) {
        (void)::close(seat_lock_eventfd_);
    }
    if (transport_socket_ >= 0) {
        (void)::close(transport_socket_);
    }
}

auto PrecommitSources::live() const noexcept -> bool {
    if (seat_lock_eventfd_ < 0 || transport_socket_ < 0) {
        return false;
    }
    std::array<pollfd, 2> watched{
        pollfd{.fd = seat_lock_eventfd_, .events = POLLIN, .revents = 0},
        pollfd{.fd = transport_socket_, .events = POLLRDHUP, .revents = 0},
    };
    if (::poll(watched.data(), watched.size(), 0) < 0) {
        return false;
    }
    constexpr auto transport_loss =
        static_cast<unsigned int>(POLLRDHUP | POLLHUP | POLLERR | POLLNVAL);
    return watched[0].revents == 0 &&
           (static_cast<unsigned int>(watched[1].revents) & transport_loss) == 0U &&
           (!watch_.has_value() || watch_->live());
}

auto PrecommitSources::duplicate() const noexcept -> Result<PrecommitSources> {
    if (!live()) {
        return std::unexpected{Error::denied};
    }
    const int seat_copy = ::fcntl(seat_lock_eventfd_, F_DUPFD_CLOEXEC, 3);
    if (seat_copy < 0) {
        return std::unexpected{Error::unavailable};
    }
    const int transport_copy = ::fcntl(transport_socket_, F_DUPFD_CLOEXEC, 3);
    if (transport_copy < 0) {
        (void)::close(seat_copy);
        return std::unexpected{Error::unavailable};
    }
    std::optional<DirectQueuedPrecommitWatch> copied_watch;
    if (watch_.has_value()) {
        auto watch_copy = watch_->duplicate();
        if (!watch_copy.has_value()) {
            (void)::close(seat_copy);
            (void)::close(transport_copy);
            return std::unexpected{watch_copy.error()};
        }
        copied_watch.emplace(std::move(*watch_copy));
    }
    PrecommitSources copy{seat_copy, transport_copy, std::move(copied_watch)};
    if (!copy.live()) {
        return std::unexpected{Error::denied};
    }
    return copy;
}

auto ProcessHandoff::create(const int socket) noexcept -> Result<ProcessHandoff> {
    int type{};
    socklen_t type_size = sizeof(type);
    int domain{};
    socklen_t domain_size = sizeof(domain);
    ucred peer{};
    socklen_t peer_size = sizeof(peer);
    if (socket < 0 || ::getsockopt(socket, SOL_SOCKET, SO_TYPE, &type, &type_size) != 0 ||
        type_size != sizeof(type) || type != SOCK_SEQPACKET ||
        ::getsockopt(socket, SOL_SOCKET, SO_DOMAIN, &domain, &domain_size) != 0 ||
        domain_size != sizeof(domain) || domain != AF_UNIX ||
        ::getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 ||
        peer_size != sizeof(peer) || peer.uid != ::geteuid()) {
        return std::unexpected{Error::denied};
    }
    const int owned = ::fcntl(socket, F_DUPFD_CLOEXEC, 3);
    if (owned < 0) {
        return std::unexpected{Error::unavailable};
    }
    return ProcessHandoff{owned};
}

ProcessHandoff::ProcessHandoff(ProcessHandoff &&other) noexcept
    : socket_{std::exchange(other.socket_, -1)} {}

auto ProcessHandoff::operator=(ProcessHandoff &&other) noexcept -> ProcessHandoff & {
    if (this != &other) {
        if (socket_ >= 0) {
            (void)::close(socket_);
        }
        socket_ = std::exchange(other.socket_, -1);
    }
    return *this;
}

ProcessHandoff::~ProcessHandoff() {
    if (socket_ >= 0) {
        (void)::close(socket_);
    }
}

auto ProcessHandoff::send(const RequestId &job, const HeldProcessPair &pair) const noexcept
    -> bool {
    if (socket_ < 0 || pair.parent_pidfd < 0 || pair.child_pidfd < 0) {
        return false;
    }
    ProcessHandoffReport report{.job = job, .parent = pair.parent, .child = pair.child};
    std::array<int, 2> descriptors{pair.parent_pidfd, pair.child_pidfd};
    iovec payload{.iov_base = &report, .iov_len = sizeof(report)};
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(descriptors))> control{};
    msghdr message{};
    message.msg_iov = &payload;
    message.msg_iovlen = 1U;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    auto *const ancillary = CMSG_FIRSTHDR(&message);
    if (ancillary == nullptr) {
        return false;
    }
    ancillary->cmsg_level = SOL_SOCKET;
    ancillary->cmsg_type = SCM_RIGHTS;
    ancillary->cmsg_len = CMSG_LEN(sizeof(descriptors));
    // INVARIANT: the ancillary buffer and cmsg_len both reserve exactly two descriptors.
    std::memcpy(CMSG_DATA(ancillary), descriptors.data(), sizeof(descriptors));
    return ::sendmsg(socket_, &message, MSG_DONTWAIT | MSG_NOSIGNAL) ==
           static_cast<ssize_t>(sizeof(report));
}

auto ProcessHandoff::send_committed(const RequestId &job) const noexcept -> bool {
    if (socket_ < 0) {
        return false;
    }
    const DurableCommitNotice notice{.job = job, .tag = durable_commit_notice_tag};
    return ::send(socket_, &notice, sizeof(notice), MSG_DONTWAIT | MSG_NOSIGNAL) ==
           static_cast<ssize_t>(sizeof(notice));
}

auto canonical_wire_boot_identity(const BootIdentity &raw_boot_identity) -> Result<BootIdentity> {
    if (raw_boot_identity.value.size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    return raw_boot_identity;
}

namespace {

auto canonical_v1_wire_boot_identity(const BootIdentity &raw_boot_identity)
    -> Result<BootIdentity> {
    if (raw_boot_identity.value.size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    BootIdentity result;
    result.value.reserve(64U);
    for (const auto value : raw_boot_identity.value) {
        const auto octet = std::to_integer<unsigned int>(value);
        result.value.push_back(
            static_cast<std::byte>(static_cast<unsigned char>(digits[octet >> 4U])));
        result.value.push_back(
            static_cast<std::byte>(static_cast<unsigned char>(digits[octet & 0x0fU])));
    }
    return result;
}

} // namespace

struct Launcher::Impl final {
    AuthorityInstance instance;
    Route route;
    MachineIdentity requester_broker;
    OutcomeStore &outcomes;
    LauncherOptions options;
    std::vector<UserId> administrator_uids;
    std::mutex mutex;
    std::map<std::array<std::byte, 16>, std::shared_ptr<JobRecord>> jobs;
    std::map<std::array<std::byte, 16>, bool> authentications;
    std::map<std::array<std::byte, 16>, bool> authentication_callbacks;
    std::map<std::array<std::byte, 16>, std::chrono::steady_clock::time_point> authentication_times;
    std::map<std::array<std::byte, 16>, bool> identity_refusals;

    Impl(AuthorityInstance source_instance, Route source_route,
         MachineIdentity source_requester_broker, OutcomeStore &source_outcomes,
         std::vector<UserId> administrators, const LauncherOptions source_options)
        : instance{std::move(source_instance)}, route{std::move(source_route)},
          requester_broker{std::move(source_requester_broker)}, outcomes{source_outcomes},
          options{source_options}, administrator_uids{std::move(administrators)} {}

    auto retain_authentication_and_erase(const RequestId &request_id,
                                         const std::shared_ptr<JobRecord> &record) -> void {
        std::scoped_lock const guard{mutex};
        const auto found = jobs.find(request_id.value);
        if (found == jobs.end() || found->second != record) {
            return;
        }
        if (record->agent != nullptr) {
            authentications.insert_or_assign(request_id.value, record->agent->authenticated());
            authentication_callbacks.insert_or_assign(request_id.value,
                                                      record->agent->callback_observed());
            authentication_times.insert_or_assign(request_id.value,
                                                  record->agent->authenticated_at());
            identity_refusals.insert_or_assign(request_id.value, record->agent->identity_refused());
        }
        if (authentications.size() > 64U) {
            authentications.erase(authentications.begin());
            authentication_callbacks.erase(authentication_callbacks.begin());
            authentication_times.erase(authentication_times.begin());
            identity_refusals.erase(identity_refusals.begin());
        }
        jobs.erase(found);
    }
};

auto job_key_is_usable(const HardwareKeyFingerprint &selected_key) noexcept -> bool {
    return !selected_key.value.empty();
}

auto job_challenge_key(const Challenge &challenge,
                       const std::optional<ChallengeV2> &challenge_v2) noexcept
    -> const HardwareKeyFingerprint & {
    return challenge_v2.has_value() ? challenge_v2->selected_key : challenge.selected_key;
}

auto receipt_key_matches_job(const HardwareKeyFingerprint &receipt_key, const Challenge &challenge,
                             const std::optional<ChallengeV2> &challenge_v2) noexcept -> bool {
    if (challenge_v2.has_value() && is_challenge_v4(*challenge_v2)) {
        return job_key_is_usable(receipt_key) &&
               std::ranges::any_of(challenge_v2->allowed_keys,
                                   [&receipt_key](const HardwareKeyFingerprint &listed) {
                                       return listed.value == receipt_key.value;
                                   });
    }
    const HardwareKeyFingerprint &expected = job_challenge_key(challenge, challenge_v2);
    return job_key_is_usable(expected) && receipt_key.value == expected.value;
}

auto approval_frame_for_job(const Challenge &challenge,
                            const std::optional<ChallengeV2> &challenge_v2,
                            const HardwareKeyFingerprint &receipt_key) -> Result<Bytes> {
    if (challenge_v2.has_value()) {
        const auto value = is_challenge_v4(*challenge_v2)
                               ? approval_record_for_onward_challenge(*challenge_v2, receipt_key)
                               : approval_record_v2_for_challenge(*challenge_v2);
        return value.has_value() ? encode_approval_record_v2(*value)
                                 : Result<Bytes>{std::unexpected{value.error()}};
    }
    const auto value = approval_record_for_challenge(challenge);
    return value.has_value() ? encode_approval_record(*value)
                             : Result<Bytes>{std::unexpected{value.error()}};
}

auto set_onward_challenge_keys(ChallengeV2 &challenge, const OnwardKeyChoice &keys)
    -> Result<void> {
    const bool v4 = !keys.allowed.empty();
    if (!job_key_is_usable(keys.hint) ||
        (v4 && (!valid_allowed_keys(keys.allowed) ||
                std::ranges::none_of(keys.allowed, [&keys](const HardwareKeyFingerprint &key) {
                    return key.value == keys.hint.value;
                })))) {
        return std::unexpected{Error::denied};
    }
    challenge.protocol_version = v4 ? 4U : 2U;
    challenge.purpose = v4 ? SignedPurpose::challenge_v4 : SignedPurpose::challenge_v2;
    challenge.selected_key = v4 ? HardwareKeyFingerprint{} : keys.hint;
    challenge.allowed_keys = keys.allowed;
    challenge.hint_key = v4 ? keys.hint : HardwareKeyFingerprint{};
    return {};
}

Launcher::Launcher(std::unique_ptr<Impl> impl) : impl_{std::move(impl)} {}
Launcher::~Launcher() = default;

auto Launcher::create(const AuthorityInstance &instance, const Route &route,
                      const MachineIdentity &requester_broker, OutcomeStore &outcomes,
                      const std::filesystem::path &administrator_enrollment,
                      const LauncherOptions options) -> Result<std::unique_ptr<Launcher>> {
    if (::geteuid() != 0 || !outside_logind_session() || !one_thread_only() ||
        route.profile.value != instance.profile.value || requester_broker.pinned_key.empty() ||
        route.policy_generation != instance.policy_generation || route.selected_key.value.empty() ||
        route.remaining_lifetime <= std::chrono::nanoseconds{0} ||
        route.remaining_lifetime > Limits::maximum_route_duration ||
        options.pending_approval_timeout <= std::chrono::nanoseconds{0} ||
        options.pending_approval_timeout > Limits::maximum_approval_duration ||
        (options.controller_requirement ==
             LauncherOptions::ControllerRequirement::disposable_guest_compatibility &&
         !disposable_guest_origin()) ||
        !verify_instance(instance).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto administrators = load_administrator_enrollment(administrator_enrollment);
    if (!administrators.has_value()) {
        return std::unexpected{administrators.error()};
    }
    return std::make_unique<Launcher>(std::make_unique<Impl>(
        instance, route, requester_broker, outcomes, std::move(*administrators), options));
}

auto Launcher::prepare_job(const Invocation &invocation, const Scope &scope) -> Result<OwnedJob> {
    RequestId job_request_id;
    if (::getrandom(job_request_id.value.data(), job_request_id.value.size(), 0U) !=
        static_cast<ssize_t>(job_request_id.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    return prepare_job(invocation, scope, job_request_id);
}

auto Launcher::prepare_job(const Invocation &invocation, const Scope &scope,
                           const RequestId &job_request_id) -> Result<OwnedJob> {
    // Production admission requires an owner proof made by Broker after authenticated origin
    // verification. The isolated guest still exercises the launcher state machine without an
    // RPC broker.
    if (impl_->options.controller_requirement !=
            LauncherOptions::ControllerRequirement::disposable_guest_compatibility ||
        !disposable_guest_origin()) {
        return std::unexpected{Error::unavailable};
    }
    const RequestOwner guest_owner{
        .route_id = impl_->route.id,
        .scope_id = scope.request_id,
        .scope_cgroup = scope.cgroup_identity,
        .requester_broker = impl_->requester_broker,
        .caller_uid = scope.launcher.uid,
        .original_caller = scope.launcher,
    };
    return prepare_job(invocation, scope, job_request_id, VerifiedRequestOwner{guest_owner},
                       impl_->route.selected_key);
}

auto Launcher::prepare_job(const Invocation &invocation, const Scope &scope,
                           const VerifiedRequestOwner &owner,
                           const HardwareKeyFingerprint &selected_key) -> Result<OwnedJob> {
    RequestId job_request_id;
    if (::getrandom(job_request_id.value.data(), job_request_id.value.size(), 0U) !=
        static_cast<ssize_t>(job_request_id.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    return prepare_job(invocation, scope, job_request_id, owner, selected_key);
}

auto Launcher::prepare_job(const Invocation &invocation, const Scope &scope,
                           const RequestId &job_request_id, const VerifiedRequestOwner &owner,
                           const HardwareKeyFingerprint &selected_key) -> Result<OwnedJob> {
    std::scoped_lock const guard{impl_->mutex};
    const auto now = std::chrono::steady_clock::now();
    auto deadline =
        derive_target_deadline(now, scope.deadline, impl_->options.pending_approval_timeout);
    if (::geteuid() != 0 || !one_thread_only() || !job_key_is_usable(selected_key) ||
        scope.route_id.value != impl_->route.id.value || scope.state != ScopeState::active ||
        scope.launcher.uid != managed_requester_uid ||
        owner.owner_.route_id.value != impl_->route.id.value ||
        owner.owner_.scope_id.value != scope.request_id.value ||
        owner.owner_.scope_cgroup != scope.cgroup_identity ||
        owner.owner_.requester_broker.pinned_key != impl_->requester_broker.pinned_key ||
        owner.owner_.caller_uid != scope.launcher.uid ||
        owner.owner_.original_caller.uid != scope.launcher.uid ||
        owner.owner_.original_caller.pid <= 0 ||
        owner.owner_.original_caller.start_identity == 0U || !deadline.has_value() ||
        !verify_scope(scope).has_value() || job_request_id.value == scope.request_id.value ||
        std::ranges::all_of(job_request_id.value,
                            [](const std::byte value) { return value == std::byte{}; }) ||
        !validate_invocation_form(invocation).has_value() ||
        !verify_instance(impl_->instance).has_value() ||
        impl_->jobs.contains(job_request_id.value)) {
        return std::unexpected{Error::denied};
    }
    auto measured = measure_executable_identity(invocation.executable.path, managed_requester_uid);
    if (!measured.has_value() || measured->file_identity != invocation.executable.file_identity) {
        return std::unexpected{Error::denied};
    }
    Descriptor executable{
        ::open(text_of(invocation.executable.path).c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (!executable.valid() || ::fstat(executable.get(), &metadata) != 0 ||
        identity_bytes(metadata) != measured->file_identity) {
        return std::unexpected{Error::denied};
    }
    auto record = std::make_shared<JobRecord>();
    record->request_id = job_request_id;
    record->invocation = invocation;
    auto wire_boot = canonical_v1_wire_boot_identity(impl_->instance.broker_boot_identity);
    if (!wire_boot.has_value()) {
        return std::unexpected{wire_boot.error()};
    }
    Nonce nonce;
    if (::getrandom(nonce.value.data(), nonce.value.size(), 0U) !=
        static_cast<ssize_t>(nonce.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    Bytes administrator_policy;
    administrator_policy.reserve(impl_->administrator_uids.size() * 11U);
    for (const UserId uid : impl_->administrator_uids) {
        if (!administrator_policy.empty()) {
            administrator_policy.push_back(std::byte{','});
        }
        for (const char digit : std::to_string(uid)) {
            administrator_policy.push_back(
                static_cast<std::byte>(static_cast<unsigned char>(digit)));
        }
    }
    record->challenge = {
        .protocol_version = 1U,
        .purpose = SignedPurpose::challenge,
        .request_id = job_request_id,
        .nonce = nonce,
        .broker_boot_identity = std::move(*wire_boot),
        .policy_generation = impl_->route.policy_generation,
        .route_id = impl_->route.id,
        .approval_deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(*deadline - now),
        .requester = impl_->route.requester,
        .target = impl_->route.target,
        .seat = impl_->route.seat,
        .caller = scope.launcher,
        .execution_uid = 0U,
        .selected_key = selected_key,
        .administrator_policy = {.digest = std::move(administrator_policy)},
        .invocation = invocation,
    };
    record->scope = scope;
    record->deadline = *deadline;
    record->executable = std::move(executable);
    const auto evidence =
        authentication_settlement_evidence(impl_->instance, impl_->route, scope, job_request_id,
                                           owner.owner_.caller_uid, owner.owner_.original_caller);
    if (!evidence.has_value()) {
        return std::unexpected{evidence.error()};
    }
    const auto prepared = impl_->outcomes.record_prepared(job_request_id, owner);
    if (!prepared.has_value()) {
        return std::unexpected{prepared.error()};
    }
    const auto durable_prepared = durable_before_continuation(
        [&evidence] { return AuthenticationSettlementLedger::write_prepared(*evidence); },
        [this, &job_request_id, &record] -> Result<void> {
            impl_->jobs.emplace(job_request_id.value, record);
            return {};
        });
    if (!durable_prepared.has_value()) {
        const auto cancelled = impl_->outcomes.cancel(job_request_id);
        return cancelled.has_value() ? Result<OwnedJob>{std::unexpected{durable_prepared.error()}}
                                     : Result<OwnedJob>{std::unexpected{cancelled.error()}};
    }
    const ProcessIdentity empty_process{};
    return OwnedJob{
        .request_id = job_request_id,
        .route_id = scope.route_id,
        .scope = scope,
        .parent = empty_process,
        .child = empty_process,
        .state = ExecutionState::not_started,
    };
}

auto Launcher::prepare_onward_job(const Invocation &invocation, const Scope &scope,
                                  const VerifiedOriginPreflight &preflight,
                                  const VerifiedRuntimeEligibility *const eligibility,
                                  const OnwardKeyChoice &keys) -> Result<OwnedJob> {
    std::scoped_lock const guard{impl_->mutex};
    const auto now = std::chrono::steady_clock::now();
    const auto deadline =
        derive_target_deadline(now, scope.deadline, impl_->options.pending_approval_timeout);
    const auto invocation_hash = invocation_digest(invocation);
    const auto &origin = preflight.preflight();
    const auto &attestation = preflight.attestation();
    const auto recomputed_origin_binding =
        origin_proof_binding_digest(preflight.origin_record(), attestation.signature);
    if (eligibility == nullptr || !job_key_is_usable(keys.hint) ||
        !eligibility->matches(impl_->instance) || !eligibility->allows(invocation) ||
        ::geteuid() != 0 || !one_thread_only() || !deadline.has_value() ||
        !invocation_hash.has_value() || scope.route_id.value != impl_->route.id.value ||
        scope.state != ScopeState::active || scope.launcher.uid != managed_requester_uid ||
        origin.route_id.value != impl_->route.id.value ||
        origin.target_boot_identity.value != impl_->instance.broker_boot_identity.value ||
        origin.policy_generation != impl_->route.policy_generation ||
        origin.request_id.value == scope.request_id.value ||
        std::ranges::all_of(origin.request_id.value,
                            [](const std::byte value) { return value == std::byte{}; }) ||
        std::ranges::all_of(origin.target_nonce.value,
                            [](const std::byte value) { return value == std::byte{}; }) ||
        origin.relay_cgroup == 0U || origin.relay_cgroup != scope.cgroup_identity ||
        origin.relay_peer.uid != managed_requester_uid || origin.relay_peer.pid <= 0 ||
        origin.relay_peer.start_identity == 0U ||
        origin.invocation_digest.value != invocation_hash->value ||
        preflight.requester_broker().pinned_key != impl_->requester_broker.pinned_key ||
        preflight.original_caller().uid != managed_requester_uid ||
        preflight.original_caller().pid <= 0 || preflight.original_caller().start_identity == 0U ||
        attestation.route_id.value != origin.route_id.value ||
        attestation.request_id.value != origin.request_id.value ||
        attestation.target_nonce.value != origin.target_nonce.value ||
        attestation.requester_caller.uid != preflight.original_caller().uid ||
        attestation.requester_caller.pid != preflight.original_caller().pid ||
        attestation.requester_caller.start_identity != preflight.original_caller().start_identity ||
        attestation.invocation_digest.value != origin.invocation_digest.value ||
        attestation.requester_broker.pinned_key != preflight.requester_broker().pinned_key ||
        attestation.signature.empty() || preflight.origin_record().empty() ||
        preflight.origin_proof_binding().value.size() != 32U ||
        !recomputed_origin_binding.has_value() ||
        recomputed_origin_binding->value != preflight.origin_proof_binding().value ||
        !validate_invocation_form(invocation).has_value() || !verify_scope(scope).has_value() ||
        !verify_instance(impl_->instance).has_value() ||
        impl_->jobs.contains(origin.request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const auto measured =
        measure_executable_identity(invocation.executable.path, managed_requester_uid);
    if (!measured.has_value() || measured->file_identity != invocation.executable.file_identity) {
        return std::unexpected{Error::denied};
    }
    Descriptor executable{
        ::open(text_of(invocation.executable.path).c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (!executable.valid() || ::fstat(executable.get(), &metadata) != 0 ||
        identity_bytes(metadata) != measured->file_identity) {
        return std::unexpected{Error::denied};
    }
    const auto wire_boot = canonical_wire_boot_identity(impl_->instance.broker_boot_identity);
    if (!wire_boot.has_value()) {
        return std::unexpected{wire_boot.error()};
    }
    Bytes administrator_policy;
    administrator_policy.reserve(impl_->administrator_uids.size() * 11U);
    for (const UserId uid : impl_->administrator_uids) {
        if (!administrator_policy.empty()) {
            administrator_policy.push_back(std::byte{','});
        }
        for (const char digit : std::to_string(uid)) {
            administrator_policy.push_back(
                static_cast<std::byte>(static_cast<unsigned char>(digit)));
        }
    }
    const VerifiedRequestOwner owner{
        RequestOwner{
            .route_id = impl_->route.id,
            .scope_id = scope.request_id,
            .scope_cgroup = scope.cgroup_identity,
            .requester_broker = impl_->requester_broker,
            .caller_uid = preflight.original_caller().uid,
            .original_caller = preflight.original_caller(),
        },
    };
    ChallengeV2 challenge_v2{
        .protocol_version = 2U,
        .purpose = SignedPurpose::challenge_v2,
        .request_id = origin.request_id,
        .target_nonce = origin.target_nonce,
        .broker_boot_identity = *wire_boot,
        .policy_generation = impl_->route.policy_generation,
        .route_id = impl_->route.id,
        .approval_deadline = std::chrono::duration_cast<std::chrono::nanoseconds>(*deadline - now),
        .requester = impl_->route.requester,
        .target = impl_->route.target,
        .seat = impl_->route.seat,
        .attested_original_caller = preflight.original_caller(),
        .execution_uid = 0U,
        .selected_key = keys.hint,
        .allowed_keys = {},
        .hint_key = {.value = {}},
        .administrator_policy = {.digest = std::move(administrator_policy)},
        .origin_proof_binding = *recomputed_origin_binding,
        .invocation = invocation,
    };
    // An empty list keeps the v2 challenge above exactly; a list makes it v4.
    if (!set_onward_challenge_keys(challenge_v2, keys).has_value() ||
        !encode_challenge_v2(challenge_v2).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto record = std::make_shared<JobRecord>();
    record->request_id = origin.request_id;
    record->invocation = invocation;
    record->challenge_v2 = std::move(challenge_v2);
    record->origin_proof = OriginProofSidecar{
        .record = preflight.origin_record(),
        .signature = attestation.signature,
    };
    record->scope = scope;
    record->deadline = *deadline;
    record->executable = std::move(executable);
    const auto evidence =
        authentication_settlement_evidence(impl_->instance, impl_->route, scope, origin.request_id,
                                           owner.owner_.caller_uid, owner.owner_.original_caller);
    if (!evidence.has_value()) {
        return std::unexpected{evidence.error()};
    }
    const auto prepared = impl_->outcomes.record_prepared(origin.request_id, owner);
    if (!prepared.has_value()) {
        return std::unexpected{prepared.error()};
    }
    const auto durable_prepared = durable_before_continuation(
        [&evidence] { return AuthenticationSettlementLedger::write_prepared(*evidence); },
        [this, &origin, &record] -> Result<void> {
            impl_->jobs.emplace(origin.request_id.value, record);
            return {};
        });
    if (!durable_prepared.has_value()) {
        const auto cancelled = impl_->outcomes.cancel(origin.request_id);
        return cancelled.has_value() ? Result<OwnedJob>{std::unexpected{durable_prepared.error()}}
                                     : Result<OwnedJob>{std::unexpected{cancelled.error()}};
    }
    const ProcessIdentity empty_process{};
    return OwnedJob{
        .request_id = origin.request_id,
        .route_id = scope.route_id,
        .scope = scope,
        .parent = empty_process,
        .child = empty_process,
        .state = ExecutionState::not_started,
    };
}

auto Launcher::matches_admission_context(const AuthorityInstance &instance, const Route &route,
                                         const MachineIdentity &requester_broker) const
    -> Result<void> {
    if (!verify_instance(instance).has_value() || !verify_instance(impl_->instance).has_value() ||
        !same_authority_instance(instance, impl_->instance) || !same_route(route, impl_->route) ||
        requester_broker.pinned_key != impl_->requester_broker.pinned_key) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto Launcher::attach_authentication_turn(const OwnedJob &job, KernelPeer &sender) -> Result<void> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(job.request_id.value);
    if (found == impl_->jobs.end()) {
        return std::unexpected{Error::denied};
    }
    const auto classification = classify_caller(sender);
    if (found->second->committed || found->second->authentication_turn.valid() ||
        job.route_id.value != found->second->scope.route_id.value ||
        job.scope.request_id.value != found->second->scope.request_id.value ||
        sender.transferred_descriptor_count() != 1U ||
        sender.process().uid != managed_requester_uid || !pidfd_alive(sender.pidfd()) ||
        !classification.has_value() || classification->disposition != ScopeDisposition::remote ||
        !classification->route_id.has_value() ||
        classification->route_id->value != found->second->scope.route_id.value ||
        sender.cgroup_identity() != found->second->scope.cgroup_identity ||
        std::chrono::steady_clock::now() >= found->second->deadline ||
        !verify_scope(found->second->scope).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto transferred = sender.take_transferred_descriptors();
    if (transferred.size() != 1U || !valid_target_turn(transferred.front().get())) {
        return std::unexpected{Error::denied};
    }
    found->second->authentication_turn.reset(transferred.front().release());
    return {};
}

auto Launcher::bind_precommit_sources(const OwnedJob &job, const PrecommitSources &sources)
    -> Result<void> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(job.request_id.value);
    if (found == impl_->jobs.end() || found->second->committed ||
        found->second->precommit_sources.has_value() ||
        job.scope.request_id.value != found->second->scope.request_id.value ||
        job.route_id.value != found->second->scope.route_id.value ||
        !verify_scope(found->second->scope).has_value()) {
        return std::unexpected{Error::denied};
    }
    auto pinned = sources.duplicate();
    if (!pinned.has_value()) {
        return std::unexpected{pinned.error()};
    }
    found->second->precommit_sources.emplace(std::move(*pinned));
    return {};
}

auto Launcher::bind_direct_output_writers(const OwnedJob &job, const OutputWriterPair &writers)
    -> Result<void> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(job.request_id.value);
    if (found == impl_->jobs.end() || found->second->committed ||
        found->second->stdout_writer.valid() || found->second->stderr_writer.valid() ||
        job.route_id.value != found->second->scope.route_id.value ||
        job.scope.request_id.value != found->second->scope.request_id.value ||
        !verify_scope(found->second->scope).has_value() || !writers.verify_live().has_value()) {
        return std::unexpected{Error::denied};
    }
    Descriptor stdout_writer{::fcntl(writers.stdout_descriptor(), F_DUPFD_CLOEXEC, 11)};
    Descriptor stderr_writer{::fcntl(writers.stderr_descriptor(), F_DUPFD_CLOEXEC, 11)};
    if (!stdout_writer.valid() || !stderr_writer.valid()) {
        return std::unexpected{Error::unavailable};
    }
    found->second->stdout_writer = std::move(stdout_writer);
    found->second->stderr_writer = std::move(stderr_writer);
    found->second->direct_output_writers_bound = true;
    return {};
}

auto Launcher::direct_queued_prepared_job(const SignedChallengeV2 &challenge, const Scope &scope)
    -> Result<OwnedJob> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(challenge.challenge.request_id.value);
    const auto canonical = encode_challenge_v2(challenge.challenge);
    const auto held_canonical =
        found != impl_->jobs.end() && found->second->challenge_v2.has_value()
            ? encode_challenge_v2(*found->second->challenge_v2)
            : Result<Bytes>{std::unexpected{Error::denied}};
    if (found == impl_->jobs.end() || found->second->committed || !canonical.has_value() ||
        *canonical != challenge.frame || !found->second->challenge_v2.has_value() ||
        found->second->challenge_v2->request_id.value != challenge.challenge.request_id.value ||
        found->second->challenge_v2->route_id.value != challenge.challenge.route_id.value ||
        found->second->challenge_v2->target_nonce.value != challenge.challenge.target_nonce.value ||
        !held_canonical.has_value() || *held_canonical != *canonical ||
        !found->second->origin_proof.has_value() ||
        found->second->origin_proof->record != challenge.origin_record ||
        found->second->origin_proof->signature != challenge.origin_signature ||
        found->second->scope.request_id.value != scope.request_id.value ||
        found->second->scope.route_id.value != scope.route_id.value ||
        found->second->scope.cgroup_identity != scope.cgroup_identity ||
        !verify_scope(found->second->scope).has_value()) {
        return std::unexpected{Error::denied};
    }
    return OwnedJob{
        .request_id = challenge.challenge.request_id,
        .route_id = challenge.challenge.route_id,
        .scope = found->second->scope,
        .parent = found->second->parent,
        .child = found->second->child,
        .state = ExecutionState::not_started,
    };
}

auto Launcher::begin_commit(OwnedJob &job, const ApprovalReceipt &receipt,
                            const ProcessHandoff *const handoff) -> Result<ExecutionResult> {
    std::shared_ptr<JobRecord> record;
    {
        std::scoped_lock const guard{impl_->mutex};
        const auto found = impl_->jobs.find(job.request_id.value);
        if (found == impl_->jobs.end()) {
            const auto outcome = impl_->outcomes.query(job.request_id);
            if (!outcome.has_value()) {
                report_launcher_commit_stage("outcome_lookup", outcome.error());
            }
            return outcome;
        }
        record = found->second;
        const auto refuse = [&](const Error reason) -> Result<ExecutionResult> {
            const auto cancelled = cancel_uncommitted_record(impl_->outcomes, *record);
            if (!cancelled.has_value()) {
                return std::unexpected{cancelled.error()};
            }
            impl_->jobs.erase(found);
            return std::unexpected{reason};
        };
        const auto approval_frame = held_approval_frame(*record, receipt.key_);
        const Nonce &expected_nonce = record->challenge_v2.has_value()
                                          ? record->challenge_v2->target_nonce
                                          : record->challenge.nonce;
        if (record->committed) {
            return std::unexpected{Error::denied};
        }
        if (job.route_id.value != impl_->route.id.value ||
            job.scope.request_id.value != record->scope.request_id.value ||
            receipt.request_id_.value != job.request_id.value ||
            receipt.nonce_.value != expected_nonce.value ||
            receipt.route_id_.value != impl_->route.id.value ||
            receipt.profile_.value != impl_->instance.profile.value ||
            !receipt_key_matches_job(receipt.key_, record->challenge, record->challenge_v2) ||
            !approval_frame.has_value() || receipt.approval_record_ != *approval_frame ||
            !same_invocation(receipt.invocation_, record->invocation) ||
            receipt.deadline_ != record->deadline ||
            std::chrono::steady_clock::now() >= receipt.deadline_ ||
            std::chrono::steady_clock::now() >= record->deadline || !record->executable.valid() ||
            !precommit_sources_live(*record, impl_->options) ||
            !verify_scope(record->scope).has_value() ||
            !verify_instance(impl_->instance).has_value()) {
            report_launcher_commit_stage("precommit_guard", Error::denied);
            return refuse(Error::denied);
        }
        if (!executable_and_held_pair_ready(*record)) {
            return refuse(Error::denied);
        }
        const HeldProcessPair pair{
            .parent = record->parent,
            .child = record->child,
            .parent_pidfd = record->parent_pidfd.get(),
            .child_pidfd = record->child_pidfd.get(),
        };
        if (handoff != nullptr && !handoff->send(job.request_id, pair)) {
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            report_launcher_commit_stage("handoff", Error::unavailable);
            return refuse(Error::unavailable);
        }
        const AgentBinding binding{
            .authority_bus_owner = text_of(impl_->instance.system_bus_owner),
            .action = "org.freedesktop.policykit.exec",
            .program = text_of(record->invocation.executable.path),
            .request_id = job.request_id,
            .subject_uid = managed_requester_uid,
            .permitted_administrator_uids = impl_->administrator_uids,
            .parent_pid = record->parent.pid,
            .parent_start = record->parent.start_identity,
            .child_pid = record->child.pid,
            .child_start = record->child.start_identity,
            .parent_pidfd = record->parent_pidfd.get(),
            .child_pidfd = record->child_pidfd.get(),
            .deadline = record->deadline,
            .coordinator_mutex = &impl_->mutex,
            .stop_authentication = &record->stop_authentication,
        };
        auto agent = durable_before_continuation(
            [&job, &record] {
                const auto started = AuthenticationSettlementLedger::transition(
                    job.request_id, AuthenticationSettlementState::authenticating);
                if (started.has_value()) {
                    record->authentication_started = true;
                }
                return started;
            },
            [this, &binding] { return PolkitAgent::register_parent(impl_->instance, binding); });
        if (!agent.has_value()) {
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            report_launcher_commit_stage("authentication_ledger_or_polkit", agent.error());
            return refuse(agent.error());
        }
        record->agent = std::move(*agent);
        if (std::chrono::steady_clock::now() >= record->deadline ||
            !precommit_sources_live(*record, impl_->options) ||
            !verify_scope(record->scope).has_value() ||
            !verify_instance(impl_->instance).has_value() ||
            !pidfd_alive(record->parent_pidfd.get()) || !pidfd_alive(record->child_pidfd.get())) {
            report_launcher_commit_stage("post_agent_liveness", Error::denied);
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            return refuse(Error::denied);
        }
        auto committed = impl_->outcomes.commit(job.request_id, record->child);
        if (!committed.has_value()) {
            report_launcher_commit_stage("outcome_commit", committed.error());
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            // The durable write may have reached disk before reporting failure.
            // Retain the owner and decide from its actual outcome on retry.
            return std::unexpected{committed.error()};
        }
        record->committed = true;
        job.parent = record->parent;
        job.child = record->child;
        job.state = ExecutionState::committed;
        if (handoff != nullptr && !handoff->send_committed(job.request_id)) {
            report_launcher_commit_stage("committed_handoff", Error::unavailable);
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            record->stop_authentication.store(true);
            record->start_barrier.reset();
            return impl_->outcomes.query(job.request_id);
        }
        const char release = 'G';
        if (!write_exact(record->start_barrier.get(), &release, 1U)) {
            report_launcher_commit_stage("start_release", Error::unavailable);
            kill_pidfd(record->child_pidfd.get());
            kill_pidfd(record->parent_pidfd.get());
            return impl_->outcomes.query(job.request_id);
        }
        record->start_barrier.reset();
    }
    return impl_->outcomes.query(job.request_id);
}

auto Launcher::poll_committed_job(OwnedJob &job) -> Result<std::optional<ExecutionResult>> {
    std::shared_ptr<JobRecord> record;
    {
        std::scoped_lock const guard{impl_->mutex};
        const auto found = impl_->jobs.find(job.request_id.value);
        if (found == impl_->jobs.end()) {
            const auto result = impl_->outcomes.query(job.request_id);
            return result.has_value()
                       ? Result<std::optional<ExecutionResult>>{std::optional{*result}}
                       : Result<std::optional<ExecutionResult>>{std::unexpected{result.error()}};
        }
        record = found->second;
        if (!record->committed || job.state != ExecutionState::committed ||
            job.route_id.value != impl_->route.id.value ||
            job.scope.request_id.value != record->scope.request_id.value) {
            return std::unexpected{Error::denied};
        }
    }

    const bool child_alive = pidfd_alive(record->child_pidfd.get());
    const auto active = drive_active_committed_job(*record, !child_alive);
    if (!active.has_value()) {
        return std::unexpected{active.error()};
    }
    if (child_alive) {
        return std::nullopt;
    }
    const auto outcome = resolve_stopped_committed_job(*record, impl_->outcomes, job.request_id);
    if (!outcome.has_value() || !outcome->has_value()) {
        return outcome;
    }
    job.state = std::holds_alternative<Finished>((*outcome)->outcome) ? ExecutionState::finished
                                                                      : ExecutionState::unknown;
    impl_->retain_authentication_and_erase(job.request_id, record);
    return outcome;
}

auto Launcher::commit_job(OwnedJob &job, const ApprovalReceipt &receipt,
                          const ProcessHandoff *const handoff) -> Result<ExecutionResult> {
    const auto committed = begin_commit(job, receipt, handoff);
    if (!committed.has_value()) {
        return std::unexpected{committed.error()};
    }
    for (;;) {
        const auto polled = poll_committed_job(job);
        if (!polled.has_value()) {
            return std::unexpected{polled.error()};
        }
        if (polled->has_value()) {
            return **polled;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{20});
    }
}

auto Launcher::cancel_job(const RequestId &request_id) -> Result<ExecutionResult> {
    std::scoped_lock const guard{impl_->mutex};
    auto result = impl_->outcomes.cancel(request_id);
    if (!result.has_value()) {
        // Keep the barrier and job state intact. A later cancel retries durable publication before
        // releasing a process that may otherwise still have a prepared outcome on disk.
        return std::unexpected{result.error()};
    }
    const auto found = impl_->jobs.find(request_id.value);
    if (found != impl_->jobs.end()) {
        if (found->second->committed) {
            found->second->stop_authentication.store(true);
        } else {
            const auto settled = cancel_uncommitted_record(impl_->outcomes, *found->second);
            if (!settled.has_value()) {
                return std::unexpected{settled.error()};
            }
            kill_pidfd(found->second->child_pidfd.get());
            kill_pidfd(found->second->parent_pidfd.get());
            found->second->start_barrier.reset();
            impl_->jobs.erase(found);
        }
    }
    return result;
}

auto Launcher::query_outcome(const RequestId &request_id) -> Result<ExecutionResult> {
    return impl_->outcomes.query(request_id);
}

auto Launcher::target_deadline(const RequestId &request_id)
    -> Result<std::chrono::steady_clock::time_point> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(request_id.value);
    if (found == impl_->jobs.end()) {
        return std::unexpected{Error::invalid_input};
    }
    return found->second->deadline;
}

auto Launcher::approval_challenge(const RequestId &request_id) -> Result<Challenge> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(request_id.value);
    if (found == impl_->jobs.end() || std::chrono::steady_clock::now() >= found->second->deadline) {
        return std::unexpected{Error::expired};
    }
    const auto &record = *found->second;
    if (record.committed || record.challenge_v2.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!precommit_sources_live(record, impl_->options)) {
        const auto refused = refuse_precommit(impl_->outcomes, request_id, Error::denied);
        impl_->jobs.erase(found);
        return std::unexpected{refused.error()};
    }
    const auto measured =
        measure_executable_identity(record.invocation.executable.path, managed_requester_uid);
    struct stat pinned{};
    if (::geteuid() != 0 || !verify_scope(record.scope).has_value() ||
        !verify_instance(impl_->instance).has_value() || !measured.has_value() ||
        measured->file_identity != record.invocation.executable.file_identity ||
        !record.executable.valid() || ::fstat(record.executable.get(), &pinned) != 0 ||
        identity_bytes(pinned) != measured->file_identity) {
        const auto refused = refuse_precommit(impl_->outcomes, request_id, Error::denied);
        impl_->jobs.erase(found);
        return std::unexpected{refused.error()};
    }
    return record.challenge;
}

auto Launcher::approval_challenge_v2(const RequestId &request_id) -> Result<ChallengeV2> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(request_id.value);
    if (found == impl_->jobs.end() || std::chrono::steady_clock::now() >= found->second->deadline) {
        return std::unexpected{Error::expired};
    }
    const auto &record = *found->second;
    if (record.committed || !record.challenge_v2.has_value() || !record.origin_proof.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!precommit_sources_live(record, impl_->options)) {
        const auto refused = refuse_precommit(impl_->outcomes, request_id, Error::denied);
        impl_->jobs.erase(found);
        return std::unexpected{refused.error()};
    }
    const auto measured =
        measure_executable_identity(record.invocation.executable.path, managed_requester_uid);
    struct stat pinned{};
    if (::geteuid() != 0 || !verify_scope(record.scope).has_value() ||
        !verify_instance(impl_->instance).has_value() || !measured.has_value() ||
        measured->file_identity != record.invocation.executable.file_identity ||
        !record.executable.valid() || ::fstat(record.executable.get(), &pinned) != 0 ||
        identity_bytes(pinned) != measured->file_identity) {
        const auto refused = refuse_precommit(impl_->outcomes, request_id, Error::denied);
        impl_->jobs.erase(found);
        return std::unexpected{refused.error()};
    }
    return *record.challenge_v2;
}

auto Launcher::origin_proof_sidecar(const RequestId &request_id) -> Result<OriginProofSidecar> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->jobs.find(request_id.value);
    const auto sidecar = found == impl_->jobs.end() ? std::nullopt : found->second->origin_proof;
    if (found == impl_->jobs.end() || std::chrono::steady_clock::now() >= found->second->deadline ||
        found->second->committed || !found->second->challenge_v2.has_value() ||
        !sidecar.has_value() || !precommit_sources_live(*found->second, impl_->options)) {
        return std::unexpected{Error::denied};
    }
    return *sidecar;
}

auto Launcher::authentication_observed(const RequestId &request_id) -> Result<bool> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->authentications.find(request_id.value);
    if (found == impl_->authentications.end()) {
        return std::unexpected{Error::invalid_input};
    }
    return found->second;
}

auto Launcher::authentication_callback_observed(const RequestId &request_id) -> Result<bool> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->authentication_callbacks.find(request_id.value);
    if (found == impl_->authentication_callbacks.end()) {
        return std::unexpected{Error::invalid_input};
    }
    return found->second;
}

auto Launcher::authentication_time(const RequestId &request_id)
    -> Result<std::chrono::steady_clock::time_point> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->authentication_times.find(request_id.value);
    if (found == impl_->authentication_times.end() ||
        found->second == std::chrono::steady_clock::time_point{}) {
        return std::unexpected{Error::invalid_input};
    }
    return found->second;
}

auto Launcher::identity_refusal_observed(const RequestId &request_id) -> Result<bool> {
    std::scoped_lock const guard{impl_->mutex};
    const auto found = impl_->identity_refusals.find(request_id.value);
    if (found == impl_->identity_refusals.end()) {
        return std::unexpected{Error::invalid_input};
    }
    return found->second;
}

#ifdef OMARCHY_PRIVILEGE_LAUNCHER_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
auto LauncherAuthenticationSettlementTestAccess::held_child_pid_timeout() -> bool {
    std::array<int, 2> descriptors{};
    if (::pipe2(descriptors.data(), O_CLOEXEC) != 0) {
        return false;
    }
    const Descriptor reader{descriptors[0]};
    Descriptor writer{descriptors[1]};
    const auto parent = ::fork();
    if (parent == 0) {
        writer.reset();
        char release{};
        (void)::read(reader.get(), &release, 1U);
        _exit(0);
    }
    if (parent < 0) {
        return false;
    }
    JobRecord record{};
    record.parent.pid = parent;
    record.parent_pidfd = open_pidfd(parent);
    ProcessId child{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{5};
    const bool timed_out =
        !read_held_child_pid(reader.get(), child, deadline) && errno == ETIMEDOUT;
    const bool reaped = stop_and_reap_failed_held_parent(record);
    writer.reset();
    int status{};
    const auto remaining = ::waitpid(parent, &status, reaped ? 1 : 0);
    return timed_out && reaped && remaining < 0 && errno == ECHILD;
}

auto LauncherAuthenticationSettlementTestAccess::write_prepared_before_exposure(
    const std::filesystem::path &directory, const AuthenticationSettlementEvidence &evidence)
    -> Result<bool> {
    FixtureAuthenticationSettlementLedger ledger{directory};
    return durable_before_continuation(
        [&ledger, &evidence] { return ledger.write_prepared(evidence); },
        [&evidence] -> Result<bool> {
            std::map<std::array<std::byte, 16>, bool> visible_jobs;
            const bool exposed = visible_jobs.emplace(evidence.request_id.value, true).second;
            return exposed && visible_jobs.contains(evidence.request_id.value);
        });
}

auto LauncherAuthenticationSettlementTestAccess::write_authenticating_before_registration(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    FixtureAuthenticationSettlementLedger ledger{directory};
    return durable_before_continuation(
        [&ledger, &request_id] {
            return ledger.transition(request_id, AuthenticationSettlementState::authenticating);
        },
        [] -> Result<bool> {
            bool registration_dispatched{};
            registration_dispatched = true;
            return registration_dispatched;
        });
}

namespace {
[[nodiscard]] auto dispatch_fixture_after_poll(const std::filesystem::path &directory,
                                               const RequestId &request_id,
                                               const Result<bool> &authentication,
                                               const bool authenticated,
                                               const bool identity_refused) -> Result<bool> {
    FixtureAuthenticationSettlementLedger ledger{directory};
    const auto observation = dispatch_authentication_poll(
        authentication, authenticated, identity_refused, [&ledger, &request_id] {
            return ledger.transition(request_id, AuthenticationSettlementState::settled);
        });
    if (!observation.has_value()) {
        return std::unexpected{observation.error()};
    }
    return settlement_proven(*observation);
}
} // namespace

auto LauncherAuthenticationSettlementTestAccess::settle_after_receipt(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id, Result<bool>{true}, true, false);
}

auto LauncherAuthenticationSettlementTestAccess::settle_after_identity_refusal(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id,
                                       Result<bool>{std::unexpected{Error::denied}}, false, true);
}

auto LauncherAuthenticationSettlementTestAccess::retain_unresolved_after_ambiguous_poll(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id,
                                       Result<bool>{std::unexpected{Error::denied}}, false, false);
}

auto LauncherAuthenticationSettlementTestAccess::retain_unresolved_after_unavailable_poll(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(
        directory, request_id, Result<bool>{std::unexpected{Error::unavailable}}, false, false);
}

auto LauncherAuthenticationSettlementTestAccess::retain_unresolved_after_idle_poll(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id, Result<bool>{false}, false, false);
}

auto LauncherAuthenticationSettlementTestAccess::retain_unresolved_after_unconfirmed_success(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id, Result<bool>{true}, false, false);
}

auto LauncherAuthenticationSettlementTestAccess::dispatch_terminal_receipt(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id, Result<bool>{true}, true, false);
}

auto LauncherAuthenticationSettlementTestAccess::dispatch_terminal_identity_refusal(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id,
                                       Result<bool>{std::unexpected{Error::denied}}, false, true);
}

auto LauncherAuthenticationSettlementTestAccess::dispatch_terminal_ambiguous_poll(
    const std::filesystem::path &directory, const RequestId &request_id) -> Result<bool> {
    return dispatch_fixture_after_poll(directory, request_id,
                                       Result<bool>{std::unexpected{Error::denied}}, false, false);
}
#endif

auto validate_invocation_form(const Invocation &invocation) -> Result<void> {
    if (invocation.argv.empty() || invocation.argv.size() > Limits::maximum_arguments ||
        !canonical_absolute_path(invocation.executable.path) ||
        invocation.argv.front() != invocation.executable.path ||
        invocation.working_directory != Bytes{std::byte{'/'}} ||
        invocation.stdin_policy != StdinPolicy::closed ||
        invocation.environment_policy.digest.size() != 32U ||
        invocation.output_recipient.machine.pinned_key.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t aggregate{};
    for (const Bytes &argument : invocation.argv) {
        if (argument.size() > Limits::maximum_argument_bytes ||
            argument.size() > Limits::maximum_aggregate_argument_bytes - aggregate ||
            !valid_utf8(argument)) {
            return std::unexpected{Error::invalid_input};
        }
        aggregate += argument.size();
    }
    return {};
}

auto derive_target_deadline(const std::chrono::steady_clock::time_point now,
                            const std::chrono::nanoseconds absolute_scope_deadline,
                            const std::chrono::nanoseconds approval_duration)
    -> Result<std::chrono::steady_clock::time_point> {
    const std::chrono::steady_clock::time_point scope_deadline{absolute_scope_deadline};
    if (scope_deadline <= now || approval_duration <= std::chrono::nanoseconds{0} ||
        approval_duration > Limits::maximum_approval_duration) {
        return std::unexpected{Error::expired};
    }
    return std::min(scope_deadline, now + approval_duration);
}

auto measure_executable_identity(const Bytes &path, const UserId requester_uid)
    -> Result<ExecutableIdentity> {
    if (!canonical_absolute_path(path) || requester_uid == 0U ||
        (::geteuid() != 0 && ::geteuid() != requester_uid)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string pathname = text_of(path);
    const auto parts = components(pathname);
    for (std::size_t index = 0U; index < parts.size(); ++index) {
        struct stat metadata{};
        if (::lstat(parts[index].c_str(), &metadata) != 0 || metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             static_cast<unsigned int>(S_IWGRP | S_IWOTH)) != 0U ||
            (metadata.st_mode & S_IXOTH) == 0 ||
            (index + 1U < parts.size() && !S_ISDIR(metadata.st_mode)) ||
            (index + 1U == parts.size() && !S_ISREG(metadata.st_mode))) {
            return std::unexpected{Error::denied};
        }
        // An ACL can grant write access outside the mode bits. Version 1
        // admits only the unambiguous no-ACL case.
        if (::getxattr(parts[index].c_str(), "system.posix_acl_access", nullptr, 0U) >= 0 ||
            errno != ENODATA) {
            return std::unexpected{Error::denied};
        }
    }
    const int descriptor = ::open(pathname.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat metadata{};
    const bool valid = ::fstat(descriptor, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
                       metadata.st_uid == 0 && (metadata.st_mode & S_IXUSR) != 0;
    (void)::close(descriptor);
    if (!valid) {
        return std::unexpected{Error::denied};
    }
    return ExecutableIdentity{.path = path, .file_identity = identity_bytes(metadata)};
}

} // namespace omarchy::privilege
