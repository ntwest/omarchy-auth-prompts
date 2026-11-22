#include "lifecycle_cold_runtime.hpp"

#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "broker.hpp"
#include "broker_server.hpp"
#include "lifecycle_lock.hpp"
#include "lifecycle_settlement_client.hpp"
#include "outcomes.hpp"
#include "policy_image.hpp"
#include "stale_socket_retirement.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

class CompletedMaintenanceLease {
  public:
    virtual ~CompletedMaintenanceLease() = default;
};

struct CompletedMaintenanceCapture final {
    LifecycleSettlementStatus status;
    std::unique_ptr<CompletedMaintenanceLease> lease;
};

class CompletedMaintenanceOperations {
  public:
    virtual ~CompletedMaintenanceOperations() = default;
    [[nodiscard]] virtual auto verify_authority() -> Result<void> = 0;
    [[nodiscard]] virtual auto capture_status() -> Result<CompletedMaintenanceCapture> = 0;
    [[nodiscard]] virtual auto retire(const LifecycleSettlementStatus &status) -> Result<void> = 0;
    [[nodiscard]] virtual auto prove_cold() -> Result<void> = 0;
};

[[nodiscard]] auto recover_completed_maintenance(CompletedMaintenanceOperations &operations)
    -> Result<void> {
    const auto authority = operations.verify_authority();
    if (!authority.has_value()) {
        return std::unexpected{authority.error()};
    }
    auto status = operations.capture_status();
    if (!status.has_value()) {
        return std::unexpected{status.error()};
    }
    if (status->lease == nullptr || status->status.active_committed_jobs != 0U ||
        status->status.policy_generation == 0U ||
        status->status.profile_epoch <= status->status.policy_generation) {
        return std::unexpected{Error::denied};
    }
    const auto retired = operations.retire(status->status);
    if (!retired.has_value()) {
        return std::unexpected{retired.error()};
    }
    return operations.prove_cold();
}

constexpr char policy_path[]{"/etc/omarchy-privilege/root-policy-v1.json"};
constexpr char outcome_path[]{"/var/lib/omarchy-privilege/outcomes"};
constexpr char broker_socket_path[]{"/run/omarchy-privilege-broker/broker.sock"};
constexpr char broker_executable_path[]{"/usr/libexec/omarchy-privilege/privilege-broker"};
constexpr char seat_executable_path[]{
    "/usr/libexec/omarchy-privilege/privilege-seat-popup-service",
};
constexpr char broker_unit[]{"omarchy-privilege-broker.service"};
constexpr char systemctl_path[]{"/usr/bin/systemctl"};
constexpr char runtime_mask_path[]{"/run/systemd/system/omarchy-privilege-broker.service"};
constexpr char runtime_mask_ownership_root[]{"/run/omarchy-privilege/runtime-masks"};
constexpr char historical_transition_name[]{"historical-transition-v1"};
constexpr char historical_release_name[]{"historical-release-v1"};
constexpr std::size_t historical_release_bytes{93U};
constexpr char seat_unit[]{"omarchy-privilege-seat.service"};
constexpr char runtime_mask_directory[]{"/run/systemd/system"};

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
    [[nodiscard]] auto release() noexcept -> int { return std::exchange(descriptor_, -1); }

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

[[nodiscard]] auto wait_for(const int child) -> bool {
    int status{};
    return ::waitpid(child, &status, 0) == child && status == 0;
}

[[nodiscard]] auto runs_systemctl(const std::vector<std::string_view> &arguments) -> bool {
    const int child = ::fork();
    if (child < 0) {
        return false;
    }
    if (child == 0) {
        std::vector<std::string> storage;
        storage.reserve(arguments.size() + 1U);
        storage.emplace_back(systemctl_path);
        for (const std::string_view argument : arguments) {
            storage.emplace_back(argument);
        }
        std::vector<char *> command;
        command.reserve(arguments.size() + 2U);
        for (std::string &argument : storage) {
            command.push_back(argument.data());
        }
        command.push_back(nullptr);
        ::execv(systemctl_path, command.data());
        _exit(127);
    }
    return wait_for(child);
}

// Runs the fixed `systemctl show --property=<property> --value <unit>` argv and returns the
// output with trailing line ends removed. An empty value is a valid answer; a failed run, a
// failed read or an oversized answer is nullopt.
[[nodiscard]] auto systemctl_show_value(const std::string_view property,
                                        const std::string_view unit) -> std::optional<std::string> {
    std::array<int, 2U> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return std::nullopt;
    }
    const int child = ::fork();
    if (child < 0) {
        (void)::close(pipe[0]);
        (void)::close(pipe[1]);
        return std::nullopt;
    }
    if (child == 0) {
        (void)::close(pipe[0]);
        if (::dup2(pipe[1], STDOUT_FILENO) != STDOUT_FILENO) {
            _exit(127);
        }
        (void)::close(pipe[1]);
        std::string executable{systemctl_path};
        std::string command{"show"};
        std::string selected{"--property=" + std::string{property}};
        std::string value{"--value"};
        std::string service{unit};
        std::array<char *, 6U> arguments{
            executable.data(), command.data(), selected.data(),
            value.data(),      service.data(), nullptr,
        };
        ::execv(executable.c_str(), arguments.data());
        _exit(127);
    }
    (void)::close(pipe[1]);
    std::array<char, 128U> output{};
    std::size_t used{};
    bool read_failed{};
    while (used < output.size()) {
        const ssize_t count = ::read(pipe[0], output.data() + used, output.size() - used);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            read_failed = true;
        }
        if (count <= 0) {
            break;
        }
        used += static_cast<std::size_t>(count);
    }
    (void)::close(pipe[0]);
    if (read_failed || used == output.size() || !wait_for(child)) {
        return std::nullopt;
    }
    std::string_view text{output.data(), used};
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
        text.remove_suffix(1U);
    }
    return std::string{text};
}

[[nodiscard]] auto systemctl_main_pid(const std::string_view unit) -> std::optional<ProcessId> {
    const auto text = systemctl_show_value("MainPID", unit);
    if (!text.has_value()) {
        return std::nullopt;
    }
    ProcessId pid{};
    const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), pid);
    return error == std::errc{} && end == text->data() + text->size() && pid >= 0
               ? std::optional<ProcessId>{pid}
               : std::nullopt;
}

[[nodiscard]] auto process_start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "stat";
    std::ifstream input{path};
    std::string contents;
    std::getline(input, contents);
    const std::size_t command_end = contents.rfind(')');
    if (contents.empty() || command_end == std::string::npos ||
        command_end + 2U >= contents.size()) {
        return std::unexpected{Error::denied};
    }
    std::string_view fields{contents.data() + command_end + 2U, contents.size() - command_end - 2U};
    for (unsigned int field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    const std::string_view value = fields.substr(0U, separator);
    ProcessStartIdentity start{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), start);
    return error == std::errc{} && end == value.data() + value.size() && start != 0U
               ? Result<ProcessStartIdentity>{start}
               : Result<ProcessStartIdentity>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto current_service_matches(const ProcessIdentity &service,
                                           const std::string_view executable_path) -> bool {
    if (service.uid != 0U || service.pid <= 0 || service.start_identity == 0U) {
        return false;
    }
    const auto start = process_start_identity(service.pid);
    struct stat expected{};
    struct stat observed{};
    return start.has_value() && *start == service.start_identity &&
           ::lstat(std::string{executable_path}.c_str(), &expected) == 0 &&
           S_ISREG(expected.st_mode) && expected.st_uid == 0U && (expected.st_mode & 0022U) == 0U &&
           ::stat((std::filesystem::path{"/proc"} / std::to_string(service.pid) / "exe").c_str(),
                  &observed) == 0 &&
           expected.st_dev == observed.st_dev && expected.st_ino == observed.st_ino;
}

[[nodiscard]] auto current_broker_matches(const ProcessIdentity &broker) -> bool {
    return current_service_matches(broker, broker_executable_path);
}

[[nodiscard]] auto cgroup_tree_contains_only(const std::filesystem::path &root,
                                             const ProcessId leader = 0) -> bool {
    std::error_code error;
    if (!std::filesystem::exists(root, error) || error) {
        return !error && leader == 0;
    }
    const auto cgroup_procs_matches = [](const std::filesystem::path &path,
                                         const ProcessId expected) -> bool {
        std::ifstream processes{path / "cgroup.procs"};
        std::string process;
        (void)std::getline(processes, process);
        if (expected == 0) {
            return processes.eof() && process.empty();
        }
        if (!processes || process != std::to_string(expected)) {
            return false;
        }
        std::string extra;
        return !std::getline(processes, extra) && processes.eof();
    };
    if (!cgroup_procs_matches(root, leader)) {
        return false;
    }
    for (std::filesystem::recursive_directory_iterator entry{root, error};
         !error && entry != std::filesystem::recursive_directory_iterator{};
         entry.increment(error)) {
        if (!entry->is_directory(error) || error) {
            continue;
        }
        if (!cgroup_procs_matches(entry->path(), 0)) {
            return false;
        }
    }
    return !error;
}

[[nodiscard]] auto managed_cgroups_are_empty() -> bool {
    return cgroup_tree_contains_only(
               "/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service") &&
           cgroup_tree_contains_only(
               "/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service") &&
           cgroup_tree_contains_only("/sys/fs/cgroup/omarchy-privilege");
}

[[nodiscard]] auto runtime_mask_path_for(const std::string_view unit)
    -> std::optional<std::string_view> {
    if (unit == broker_unit) {
        return runtime_mask_path;
    }
    if (unit == seat_unit) {
        return "/run/systemd/system/omarchy-privilege-seat.service";
    }
    return std::nullopt;
}

[[nodiscard]] auto runtime_mask_is_absent(const std::string_view unit) -> bool {
    const auto path = runtime_mask_path_for(unit);
    struct stat metadata{};
    return path.has_value() && ::lstat(std::string{*path}.c_str(), &metadata) != 0 &&
           errno == ENOENT;
}

[[nodiscard]] auto hex(const Bytes &value) -> std::string {
    constexpr std::array digits{
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned char>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto lower_hex(const std::string_view value, const std::size_t bytes) -> bool {
    return value.size() == bytes * 2U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto read_root_policy_contents() -> Result<std::string> {
    const Descriptor file{::open(policy_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != 0U || before.st_nlink != 1U || (before.st_mode & 0022U) != 0U ||
        before.st_size < 0 || std::cmp_greater(before.st_size, 1024U * 1024U)) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    struct stat after{};
    if (::fstat(file.get(), &after) != 0 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size) {
        return std::unexpected{Error::denied};
    }
    return contents;
}

[[nodiscard]] auto root_policy_sha256() -> Result<std::string> {
    const auto contents = read_root_policy_contents();
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    const auto digest = authority_record_digest(*contents);
    return digest.has_value() ? Result<std::string>{hex(*digest)}
                              : Result<std::string>{std::unexpected{Error::denied}};
}

// The same admission check privilege-policy-check performs, run on the installed document.
[[nodiscard]] auto root_policy_passes_check() -> bool {
    const auto contents = read_root_policy_contents();
    return contents.has_value() &&
           parse_root_policy_document(std::as_bytes(std::span{*contents})).has_value();
}

struct RuntimeMaskIdentity final {
    std::uint64_t device{};
    std::uint64_t inode{};
};

struct RuntimeMaskOwnership final {
    std::string unit;
    std::uint64_t device{};
    std::uint64_t inode{};
    std::string boot_sha256;
    PolicyGeneration epoch{};
    PolicyGeneration policy_generation{};
    std::string policy_sha256;
};

[[nodiscard]] auto ownership_contents(const RuntimeMaskOwnership &ownership) -> std::string {
    return "version=1\nunit=" + ownership.unit + "\ndevice=" + std::to_string(ownership.device) +
           "\ninode=" + std::to_string(ownership.inode) +
           "\nepoch=" + std::to_string(ownership.epoch) +
           "\npolicy_generation=" + std::to_string(ownership.policy_generation) +
           "\nboot_sha256=" + ownership.boot_sha256 + "\npolicy_sha256=" + ownership.policy_sha256 +
           "\n";
}

[[nodiscard]] auto read_ownership_value(const std::string_view contents, std::size_t &offset,
                                        const std::string_view name)
    -> std::optional<std::string_view> {
    const std::string prefix{std::string{name} + "="};
    if (!contents.substr(offset).starts_with(prefix)) {
        return std::nullopt;
    }
    offset += prefix.size();
    const std::size_t end = contents.find('\n', offset);
    if (end == std::string_view::npos) {
        return std::nullopt;
    }
    const std::string_view value = contents.substr(offset, end - offset);
    offset = end + 1U;
    return value.empty() ? std::nullopt : std::optional<std::string_view>{value};
}

[[nodiscard]] auto parse_u64(const std::string_view value) -> std::optional<std::uint64_t> {
    std::uint64_t parsed{};
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    return error == std::errc{} && end == value.data() + value.size() && parsed != 0U &&
                   (value.size() == 1U || value.front() != '0')
               ? std::optional<std::uint64_t>{parsed}
               : std::nullopt;
}

[[nodiscard]] auto read_runtime_mask_ownership(const int directory, const std::string_view name)
    -> Result<std::optional<RuntimeMaskOwnership>> {
    const Descriptor file{::openat(directory, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.get() < 0) {
        return errno == ENOENT ? Result<std::optional<RuntimeMaskOwnership>>{std::nullopt}
                               : Result<std::optional<RuntimeMaskOwnership>>{
                                     std::unexpected{Error::unavailable}};
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0777U) != 0600U ||
        metadata.st_size <= 0 || metadata.st_size > 1024) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    std::size_t cursor{};
    const auto version = read_ownership_value(contents, cursor, "version");
    const auto unit = read_ownership_value(contents, cursor, "unit");
    const auto device = read_ownership_value(contents, cursor, "device");
    const auto inode = read_ownership_value(contents, cursor, "inode");
    const auto epoch = read_ownership_value(contents, cursor, "epoch");
    const auto generation = read_ownership_value(contents, cursor, "policy_generation");
    const auto boot = read_ownership_value(contents, cursor, "boot_sha256");
    const auto policy = read_ownership_value(contents, cursor, "policy_sha256");
    const auto parsed_device = device.has_value() ? parse_u64(*device) : std::nullopt;
    const auto parsed_inode = inode.has_value() ? parse_u64(*inode) : std::nullopt;
    const auto parsed_epoch = epoch.has_value() ? parse_u64(*epoch) : std::nullopt;
    const auto parsed_generation = generation.has_value() ? parse_u64(*generation) : std::nullopt;
    if (!version.has_value() || *version != "1" || !unit.has_value() ||
        !parsed_device.has_value() || !parsed_inode.has_value() || !parsed_epoch.has_value() ||
        !parsed_generation.has_value() || !boot.has_value() || !policy.has_value() ||
        cursor != contents.size() || !lower_hex(*boot, 32U) || !lower_hex(*policy, 32U) ||
        *parsed_generation > *parsed_epoch) {
        return std::unexpected{Error::denied};
    }
    return RuntimeMaskOwnership{
        .unit = std::string{*unit},
        .device = *parsed_device,
        .inode = *parsed_inode,
        .boot_sha256 = std::string{*boot},
        .epoch = *parsed_epoch,
        .policy_generation = *parsed_generation,
        .policy_sha256 = std::string{*policy},
    };
}

[[nodiscard]] auto exact_runtime_mask(const std::string_view unit) -> Result<RuntimeMaskIdentity> {
    const auto path = runtime_mask_path_for(unit);
    if (!path.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    struct stat metadata{};
    std::array<char, 16U> target{};
    const ssize_t target_size =
        ::readlink(std::string{*path}.c_str(), target.data(), target.size());
    if (::lstat(std::string{*path}.c_str(), &metadata) != 0 || !S_ISLNK(metadata.st_mode) ||
        metadata.st_uid != 0U || target_size != 9 ||
        std::string_view{target.data(), static_cast<std::size_t>(target_size)} != "/dev/null") {
        return std::unexpected{Error::denied};
    }
    return RuntimeMaskIdentity{
        .device = static_cast<std::uint64_t>(metadata.st_dev),
        .inode = static_cast<std::uint64_t>(metadata.st_ino),
    };
}

[[nodiscard]] auto ownership_sha256(const RuntimeMaskOwnership &ownership) -> Result<std::string> {
    const auto digest = authority_record_digest(ownership_contents(ownership));
    return digest.has_value() ? Result<std::string>{hex(*digest)}
                              : Result<std::string>{std::unexpected{digest.error()}};
}

[[nodiscard]] auto transition_kind_name(const HistoricalRuntimeMaskTransitionKind kind)
    -> std::string_view {
    return kind == HistoricalRuntimeMaskTransitionKind::cold ? "cold" : "retire";
}

[[nodiscard]] auto parse_transition_kind(const std::string_view value)
    -> std::optional<HistoricalRuntimeMaskTransitionKind> {
    if (value == "cold") {
        return HistoricalRuntimeMaskTransitionKind::cold;
    }
    if (value == "retire") {
        return HistoricalRuntimeMaskTransitionKind::retire;
    }
    return std::nullopt;
}

[[nodiscard]] auto
transition_binding_is_valid(const HistoricalRuntimeMaskTransitionBinding &binding) -> bool {
    return (binding.machine == "main" || binding.machine == "laptop") &&
           lower_hex(binding.candidate_sha256, 32U) && lower_hex(binding.plan_sha256, 32U) &&
           lower_hex(binding.nonce, 32U) && lower_hex(binding.boot_sha256, 32U) &&
           binding.target_epoch != 0U && binding.target_policy_generation != 0U &&
           binding.target_policy_generation <= binding.target_epoch &&
           lower_hex(binding.old_policy_sha256, 32U) &&
           lower_hex(binding.target_policy_sha256, 32U) &&
           lower_hex(binding.completed_receipt_sha256, 32U) &&
           lower_hex(binding.completed_evidence_sha256, 32U);
}

[[nodiscard]] auto transition_contents(const HistoricalRuntimeMaskTransition &transition)
    -> std::string {
    const auto &binding = transition.binding;
    return "version=1\nkind=" + std::string{transition_kind_name(binding.kind)} +
           "\nmachine=" + binding.machine + "\ncandidate_sha256=" + binding.candidate_sha256 +
           "\nplan_sha256=" + binding.plan_sha256 + "\nnonce=" + binding.nonce +
           "\nboot_sha256=" + binding.boot_sha256 +
           "\ntarget_epoch=" + std::to_string(binding.target_epoch) +
           "\ntarget_policy_generation=" + std::to_string(binding.target_policy_generation) +
           "\nold_policy_sha256=" + binding.old_policy_sha256 +
           "\ntarget_policy_sha256=" + binding.target_policy_sha256 +
           "\ncompleted_receipt_sha256=" + binding.completed_receipt_sha256 +
           "\ncompleted_evidence_sha256=" + binding.completed_evidence_sha256 +
           "\nbroker_ownership_sha256=" + transition.broker_ownership_sha256 +
           "\nseat_ownership_sha256=" + transition.seat_ownership_sha256 +
           "\nbroker_mask_device=" + std::to_string(transition.broker_mask_device) +
           "\nbroker_mask_inode=" + std::to_string(transition.broker_mask_inode) +
           "\nseat_mask_device=" + std::to_string(transition.seat_mask_device) +
           "\nseat_mask_inode=" + std::to_string(transition.seat_mask_inode) + "\n";
}

[[nodiscard]] auto read_historical_transition(const int directory)
    -> Result<HistoricalRuntimeMaskTransition> {
    const Descriptor file{::openat(directory, historical_transition_name,
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0777U) != 0600U ||
        metadata.st_size <= 0 || metadata.st_size > 4096) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    std::size_t cursor{};
    const auto version = read_ownership_value(contents, cursor, "version");
    const auto kind = read_ownership_value(contents, cursor, "kind");
    const auto machine = read_ownership_value(contents, cursor, "machine");
    const auto candidate = read_ownership_value(contents, cursor, "candidate_sha256");
    const auto plan = read_ownership_value(contents, cursor, "plan_sha256");
    const auto nonce = read_ownership_value(contents, cursor, "nonce");
    const auto boot = read_ownership_value(contents, cursor, "boot_sha256");
    const auto epoch = read_ownership_value(contents, cursor, "target_epoch");
    const auto generation = read_ownership_value(contents, cursor, "target_policy_generation");
    const auto old_policy = read_ownership_value(contents, cursor, "old_policy_sha256");
    const auto target_policy = read_ownership_value(contents, cursor, "target_policy_sha256");
    const auto receipt = read_ownership_value(contents, cursor, "completed_receipt_sha256");
    const auto evidence = read_ownership_value(contents, cursor, "completed_evidence_sha256");
    const auto broker_record = read_ownership_value(contents, cursor, "broker_ownership_sha256");
    const auto seat_record = read_ownership_value(contents, cursor, "seat_ownership_sha256");
    const auto broker_device = read_ownership_value(contents, cursor, "broker_mask_device");
    const auto broker_inode = read_ownership_value(contents, cursor, "broker_mask_inode");
    const auto seat_device = read_ownership_value(contents, cursor, "seat_mask_device");
    const auto seat_inode = read_ownership_value(contents, cursor, "seat_mask_inode");
    const auto parsed_kind = kind.has_value() ? parse_transition_kind(*kind) : std::nullopt;
    const auto parsed_epoch = epoch.has_value() ? parse_u64(*epoch) : std::nullopt;
    const auto parsed_generation = generation.has_value() ? parse_u64(*generation) : std::nullopt;
    const auto parsed_broker_device =
        broker_device.has_value() ? parse_u64(*broker_device) : std::nullopt;
    const auto parsed_broker_inode =
        broker_inode.has_value() ? parse_u64(*broker_inode) : std::nullopt;
    const auto parsed_seat_device =
        seat_device.has_value() ? parse_u64(*seat_device) : std::nullopt;
    const auto parsed_seat_inode = seat_inode.has_value() ? parse_u64(*seat_inode) : std::nullopt;
    if (!version.has_value() || *version != "1" || !parsed_kind.has_value() ||
        !machine.has_value() || !candidate.has_value() || !plan.has_value() || !nonce.has_value() ||
        !boot.has_value() || !parsed_epoch.has_value() || !parsed_generation.has_value() ||
        !old_policy.has_value() || !target_policy.has_value() || !receipt.has_value() ||
        !evidence.has_value() || !broker_record.has_value() || !seat_record.has_value() ||
        !parsed_broker_device.has_value() || !parsed_broker_inode.has_value() ||
        !parsed_seat_device.has_value() || !parsed_seat_inode.has_value() ||
        cursor != contents.size()) {
        return std::unexpected{Error::denied};
    }
    HistoricalRuntimeMaskTransition transition{
        .binding =
            {
                .kind = *parsed_kind,
                .machine = std::string{*machine},
                .candidate_sha256 = std::string{*candidate},
                .plan_sha256 = std::string{*plan},
                .nonce = std::string{*nonce},
                .boot_sha256 = std::string{*boot},
                .target_epoch = *parsed_epoch,
                .target_policy_generation = *parsed_generation,
                .old_policy_sha256 = std::string{*old_policy},
                .target_policy_sha256 = std::string{*target_policy},
                .completed_receipt_sha256 = std::string{*receipt},
                .completed_evidence_sha256 = std::string{*evidence},
            },
        .broker_ownership_sha256 = std::string{*broker_record},
        .seat_ownership_sha256 = std::string{*seat_record},
        .broker_mask_device = *parsed_broker_device,
        .broker_mask_inode = *parsed_broker_inode,
        .seat_mask_device = *parsed_seat_device,
        .seat_mask_inode = *parsed_seat_inode,
    };
    return transition_binding_is_valid(transition.binding) &&
                   lower_hex(transition.broker_ownership_sha256, 32U) &&
                   lower_hex(transition.seat_ownership_sha256, 32U) &&
                   transition.broker_mask_device != 0U && transition.broker_mask_inode != 0U &&
                   transition.seat_mask_device != 0U && transition.seat_mask_inode != 0U &&
                   transition_contents(transition) == contents
               ? Result<HistoricalRuntimeMaskTransition>{std::move(transition)}
               : Result<HistoricalRuntimeMaskTransition>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto historical_transition_is_present(const int directory) -> Result<bool> {
    struct stat metadata{};
    if (::fstatat(directory, historical_transition_name, &metadata, AT_SYMLINK_NOFOLLOW) == 0) {
        return true;
    }
    return errno == ENOENT ? Result<bool>{false}
                           : Result<bool>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto lock_historical_transition_directory(const int directory,
                                                        const struct stat &expected)
    -> Result<void> {
    if (::flock(directory, LOCK_EX | LOCK_NB) != 0) {
        return std::unexpected{Error::denied};
    }
    struct stat current{};
    return ::fstat(directory, &current) == 0 && current.st_dev == expected.st_dev &&
                   current.st_ino == expected.st_ino && current.st_uid == expected.st_uid &&
                   current.st_mode == expected.st_mode
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto transition_sha256(const HistoricalRuntimeMaskTransition &transition)
    -> Result<std::string> {
    const auto digest = authority_record_digest(transition_contents(transition));
    return digest.has_value() ? Result<std::string>{hex(*digest)}
                              : Result<std::string>{std::unexpected{digest.error()}};
}

[[nodiscard]] auto
historical_release_transition_matches(const HistoricalRuntimeMaskTransition &verified,
                                      const HistoricalRuntimeMaskTransition &current)
    -> Result<void> {
    const auto verified_digest = transition_sha256(verified);
    const auto current_digest = transition_sha256(current);
    if (!verified_digest.has_value() || !current_digest.has_value()) {
        return std::unexpected{verified_digest.has_value() ? current_digest.error()
                                                           : verified_digest.error()};
    }
    return transition_contents(verified) == transition_contents(current) &&
                   *verified_digest == *current_digest
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto read_historical_release(const int directory)
    -> Result<std::optional<std::string>> {
    const Descriptor file{::openat(directory, historical_release_name,
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.get() < 0) {
        return errno == ENOENT
                   ? Result<std::optional<std::string>>{std::nullopt}
                   : Result<std::optional<std::string>>{std::unexpected{Error::unavailable}};
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0777U) != 0600U ||
        !std::cmp_equal(metadata.st_size, historical_release_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::array<char, historical_release_bytes> contents{};
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    const std::string_view value{contents.data(), contents.size()};
    constexpr std::string_view prefix{"version=1\ntransition_sha256="};
    if (!value.starts_with(prefix) || value.back() != '\n') {
        return std::unexpected{Error::denied};
    }
    const std::string_view digest = value.substr(prefix.size(), 64U);
    return value.size() == prefix.size() + digest.size() + 1U && lower_hex(digest, 32U)
               ? Result<std::optional<std::string>>{std::string{digest}}
               : Result<std::optional<std::string>>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto record_historical_release(const int directory,
                                             const HistoricalRuntimeMaskTransition &transition)
    -> Result<void> {
    const auto digest = transition_sha256(transition);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const std::string contents{"version=1\ntransition_sha256=" + *digest + "\n"};
    const int raw = ::openat(directory, historical_release_name,
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
    if (raw < 0) {
        if (errno != EEXIST) {
            return std::unexpected{Error::unavailable};
        }
        const auto existing = read_historical_release(directory);
        return existing.has_value() && existing->has_value() && **existing == *digest
                   ? Result<void>{}
                   : Result<void>{
                         std::unexpected{existing.has_value() ? Error::denied : existing.error()}};
    }
    const Descriptor file{raw};
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::write(file.get(), contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    return ::fsync(file.get()) == 0 && ::fsync(directory) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto historical_release_is_orphaned(const int directory) -> Result<bool> {
    const auto release = read_historical_release(directory);
    const auto broker = read_runtime_mask_ownership(directory, "broker.ownership");
    const auto seat = read_runtime_mask_ownership(directory, "seat.ownership");
    if (!release.has_value() || !broker.has_value() || !seat.has_value()) {
        return std::unexpected{!release.has_value()
                                   ? release.error()
                                   : (!broker.has_value() ? broker.error() : seat.error())};
    }
    return release->has_value() && !broker->has_value() && !seat->has_value() &&
           runtime_mask_is_absent(broker_unit) && runtime_mask_is_absent(seat_unit);
}

[[nodiscard]] auto
transition_matches_current_target(const HistoricalRuntimeMaskTransition &transition)
    -> Result<void> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    const auto policy_sha256 = root_policy_sha256();
    return policy.has_value() && epoch.has_value() && *epoch != 0U && policy_sha256.has_value() &&
                   policy->boot_identity().value.size() == 32U &&
                   hex(policy->boot_identity().value) == transition.binding.boot_sha256 &&
                   *epoch == transition.binding.target_epoch &&
                   policy->policy_generation() == transition.binding.target_policy_generation &&
                   *policy_sha256 == transition.binding.target_policy_sha256
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto pidfd_is_dead(const int pidfd) -> bool {
    pollfd pending{.fd = pidfd, .events = POLLIN, .revents = 0};
    return ::poll(&pending, 1U, 0) == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
}

[[nodiscard]] auto listener_is_absent() -> Result<void> {
    struct stat metadata{};
    if (::lstat(std::string{broker_socket_path}.c_str(), &metadata) == 0 || errno != ENOENT) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto audited_terminal_outcomes() -> Result<std::unique_ptr<OutcomeStore>> {
    auto outcomes = OutcomeStore::open_audit_for_lifecycle(std::filesystem::path{outcome_path});
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    const auto terminal = (*outcomes)->validate_terminal_for_lifecycle();
    if (!terminal.has_value() || terminal->active_committed_jobs != 0U) {
        return std::unexpected{terminal.has_value() ? Error::denied : terminal.error()};
    }
    return std::move(*outcomes);
}

[[nodiscard]] auto matching_modern_fence(const LifecycleSettlementStatus &status) -> Result<void> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    if (!policy.has_value() || !epoch.has_value() || status.profile_epoch == 0U ||
        status.policy_generation == 0U || policy->boot_identity().value != status.boot.value ||
        *epoch != status.profile_epoch || policy->policy_generation() != status.policy_generation) {
        return std::unexpected{Error::denied};
    }
    const auto ledger = AuthenticationSettlementLedger::verify_settled(
        status.boot, status.profile_epoch, status.policy_generation);
    return ledger.has_value() ? Result<void>{} : Result<void>{std::unexpected{ledger.error()}};
}

auto emit_cold_diagnostic(const std::string_view message) -> void {
    (void)::write(STDERR_FILENO, message.data(), message.size());
}

struct PinnedModernServices final {
    Descriptor broker;
    std::optional<Descriptor> seat;
    ProcessId seat_pid{};
    PinnedStaleSocket socket;
};

[[nodiscard]] auto open_pidfd(const ProcessId pid) -> Result<Descriptor> {
    const long raw = ::syscall(SYS_pidfd_open, pid, 0U);
    if (raw < 0 || raw > std::numeric_limits<int>::max()) {
        return std::unexpected{Error::denied};
    }
    return Descriptor{static_cast<int>(raw)};
}

[[nodiscard]] auto pin_modern_services(const LifecycleSettlementStatus &status)
    -> Result<PinnedModernServices> {
    if (!current_broker_matches(status.broker) ||
        systemctl_main_pid(broker_unit) != status.broker.pid) {
        return std::unexpected{Error::denied};
    }
    auto socket = PinnedStaleSocket::pin(broker_socket_path);
    auto broker = open_pidfd(status.broker.pid);
    const auto seat_pid = systemctl_main_pid(seat_unit);
    if (!socket.has_value() || !broker.has_value() || !seat_pid.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (*seat_pid == 0) {
        if (!cgroup_tree_contains_only(
                "/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service")) {
            return std::unexpected{Error::denied};
        }
        return PinnedModernServices{
            .broker = std::move(*broker),
            .seat = std::nullopt,
            .socket = std::move(*socket),
        };
    }
    const auto seat_start = process_start_identity(*seat_pid);
    const ProcessIdentity seat{
        .uid = 0U,
        .pid = *seat_pid,
        .start_identity = seat_start.value_or(0U),
    };
    auto seat_pidfd = open_pidfd(*seat_pid);
    if (!seat_pidfd.has_value() || !current_service_matches(seat, seat_executable_path)) {
        return std::unexpected{Error::denied};
    }
    return PinnedModernServices{
        .broker = std::move(*broker),
        .seat = std::move(*seat_pidfd),
        .seat_pid = *seat_pid,
        .socket = std::move(*socket),
    };
}

[[nodiscard]] auto record_runtime_mask(const std::string_view unit,
                                       const LifecycleSettlementStatus &status,
                                       const std::string_view policy_sha256) -> Result<void> {
    const auto mask = exact_runtime_mask(unit);
    return mask.has_value() ? record_runtime_mask_ownership(unit, mask->device, mask->inode,
                                                            status.boot, status.profile_epoch,
                                                            status.policy_generation, policy_sha256)
                            : Result<void>{std::unexpected{mask.error()}};
}

[[nodiscard]] auto establish_paired_runtime_masks(const LifecycleSettlementStatus &status,
                                                  const std::string_view policy_sha256)
    -> Result<void> {
    if (!runtime_mask_is_absent(broker_unit) || !runtime_mask_is_absent(seat_unit) ||
        !runs_systemctl({"mask", "--runtime", broker_unit})) {
        return std::unexpected{Error::denied};
    }
    const auto broker = record_runtime_mask(broker_unit, status, policy_sha256);
    if (!broker.has_value() || !runs_systemctl({"mask", "--runtime", seat_unit})) {
        return std::unexpected{broker.has_value() ? Error::denied : broker.error()};
    }
    return record_runtime_mask(seat_unit, status, policy_sha256);
}

[[nodiscard]] auto recovery_mask_already_owned(const std::string_view unit,
                                               const std::string_view role,
                                               const LifecycleSettlementStatus &status,
                                               const std::string_view policy_sha256)
    -> Result<bool> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (directory.get() < 0) {
        return errno == ENOENT && runtime_mask_is_absent(unit)
                   ? Result<bool>{false}
                   : Result<bool>{std::unexpected{Error::denied}};
    }
    struct stat metadata{};
    if (::fstat(directory.get(), &metadata) != 0 || metadata.st_uid != 0U ||
        (metadata.st_mode & 07777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const auto ownership = read_runtime_mask_ownership(directory.get(), role);
    if (!ownership.has_value()) {
        return std::unexpected{ownership.error()};
    }
    if (!ownership->has_value()) {
        return runtime_mask_is_absent(unit) ? Result<bool>{false}
                                            : Result<bool>{std::unexpected{Error::denied}};
    }
    const auto mask = exact_runtime_mask(unit);
    const auto &record = **ownership;
    if (!mask.has_value() || record.unit != unit || record.device != mask->device ||
        record.inode != mask->inode || record.boot_sha256 != hex(status.boot.value) ||
        record.epoch != status.profile_epoch ||
        record.policy_generation != status.policy_generation ||
        record.policy_sha256 != policy_sha256) {
        return std::unexpected{Error::denied};
    }
    return true;
}

[[nodiscard]] auto establish_or_resume_recovery_masks(const LifecycleSettlementStatus &status,
                                                      const std::string_view policy_sha256)
    -> Result<void> {
    const auto broker =
        recovery_mask_already_owned(broker_unit, "broker.ownership", status, policy_sha256);
    const auto seat =
        recovery_mask_already_owned(seat_unit, "seat.ownership", status, policy_sha256);
    if (!broker.has_value() || !seat.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!*broker && (!runs_systemctl({"mask", "--runtime", broker_unit}) ||
                     !record_runtime_mask(broker_unit, status, policy_sha256).has_value())) {
        return std::unexpected{Error::denied};
    }
    if (!*seat && (!runs_systemctl({"mask", "--runtime", seat_unit}) ||
                   !record_runtime_mask(seat_unit, status, policy_sha256).has_value())) {
        return std::unexpected{Error::denied};
    }
    return verify_owned_runtime_masks(status.boot, status.profile_epoch, status.policy_generation,
                                      policy_sha256);
}

[[nodiscard]] auto services_remain_pinned(const LifecycleSettlementStatus &status,
                                          const PinnedModernServices &services) -> bool {
    const bool broker_matches = current_broker_matches(status.broker) &&
                                systemctl_main_pid(broker_unit) == status.broker.pid;
    return broker_matches &&
           (services.seat_pid == 0 || systemctl_main_pid(seat_unit) == services.seat_pid);
}

[[nodiscard]] auto process_has_no_children(const ProcessId pid) -> bool {
    if (pid == 0) {
        return true;
    }
    const auto task = std::filesystem::path{"/proc"} / std::to_string(pid) / "task";
    std::error_code error;
    bool saw_thread{};
    for (std::filesystem::directory_iterator entry{task, error};
         !error && entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
        std::ifstream list{entry->path() / "children"};
        if (!list || list.peek() != std::ifstream::traits_type::eof() || !list.eof()) {
            return false;
        }
        saw_thread = true;
    }
    return !error && saw_thread;
}

[[nodiscard]] auto child_is_exited_zombie(const ProcessId parent_pid, const ProcessId child_pid)
    -> bool {
    std::ifstream status{std::filesystem::path{"/proc"} / std::to_string(child_pid) / "status"};
    std::string line;
    bool zombie{};
    bool parent_matches{};
    while (std::getline(status, line)) {
        if (line.starts_with("State:")) {
            zombie = line.contains("Z (zombie)");
        } else if (line.starts_with("PPid:")) {
            const std::string_view value{line.data() + 5, line.size() - 5U};
            const auto first = value.find_first_not_of(" \t");
            if (first == std::string_view::npos) {
                return false;
            }
            const auto digits = value.substr(first);
            ProcessId recorded_parent{};
            const auto parsed =
                std::from_chars(digits.data(), digits.data() + digits.size(), recorded_parent);
            parent_matches = parsed.ec == std::errc{} &&
                             parsed.ptr == digits.data() + digits.size() &&
                             recorded_parent == parent_pid;
        }
    }
    return status.eof() && zombie && parent_matches;
}

[[nodiscard]] auto process_has_no_live_children(const ProcessId pid) -> bool {
    if (pid == 0) {
        return true;
    }
    const auto task = std::filesystem::path{"/proc"} / std::to_string(pid) / "task";
    std::error_code error;
    bool saw_thread{};
    for (std::filesystem::directory_iterator entry{task, error};
         !error && entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
        std::ifstream children{entry->path() / "children"};
        if (!children) {
            return false;
        }
        ProcessId child{};
        while (children >> child) {
            if (!child_is_exited_zombie(pid, child)) {
                return false;
            }
        }
        if (!children.eof()) {
            return false;
        }
        saw_thread = true;
    }
    return !error && saw_thread;
}

[[nodiscard]] auto recovery_service_trees_are_idle(const ProcessId broker, const ProcessId seat)
    -> bool {
    return broker > 0 && process_has_no_live_children(broker) &&
           process_has_no_live_children(seat) &&
           cgroup_tree_contains_only("/sys/fs/cgroup/system.slice/omarchy-privilege-broker.service",
                                     broker) &&
           cgroup_tree_contains_only("/sys/fs/cgroup/system.slice/omarchy-privilege-seat.service",
                                     seat) &&
           cgroup_tree_contains_only("/sys/fs/cgroup/omarchy-privilege");
}

[[nodiscard]] auto retire_pinned_modern_services(const PinnedModernServices &services)
    -> Result<void> {
    if (!runs_systemctl({"stop", seat_unit}) || !runs_systemctl({"stop", broker_unit}) ||
        !pidfd_is_dead(services.broker.get()) ||
        (services.seat.has_value() && !pidfd_is_dead(services.seat->get())) ||
        systemctl_main_pid(broker_unit) != 0 || systemctl_main_pid(seat_unit) != 0 ||
        !managed_cgroups_are_empty()) {
        return std::unexpected{Error::denied};
    }
    auto outcomes = audited_terminal_outcomes();
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    const auto listener = services.socket.remove_if_stale();
    return listener.has_value() ? Result<void>{} : Result<void>{std::unexpected{listener.error()}};
}

[[nodiscard]] auto reproves_paired_retirement(const LifecycleSettlementStatus &status,
                                              const std::string_view policy_sha256)
    -> Result<void> {
    const auto masks = verify_owned_runtime_masks(status.boot, status.profile_epoch,
                                                  status.policy_generation, policy_sha256);
    return masks.has_value() && prove_already_cold_modern_runtime().has_value()
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto load_current_fence_status() -> Result<LifecycleSettlementStatus> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    const auto boot = current_boot_identity();
    if (!policy.has_value() || !epoch.has_value() || !boot.has_value() ||
        boot->value.size() != 32U || policy->boot_identity().value != boot->value ||
        policy->policy_generation() == 0U || policy->policy_generation() > *epoch) {
        return std::unexpected{Error::denied};
    }
    LifecycleSettlementStatus status{};
    status.boot = *boot;
    status.profile_epoch = *epoch;
    status.policy_generation = policy->policy_generation();
    return status;
}

// A fresh boot has no ownership records because no Broker ran and retired this boot. Each
// question below is a separate operation so the harness can script it and the production
// implementation can answer it from live state. The caller holds the lifecycle write lock for
// the whole establishment and the proof that follows it.
class FreshBootOperations {
  public:
    virtual ~FreshBootOperations() = default;
    [[nodiscard]] virtual auto is_root() -> bool = 0;
    [[nodiscard]] virtual auto lock_is_held() -> bool = 0;
    [[nodiscard]] virtual auto load_status() -> Result<LifecycleSettlementStatus> = 0;
    [[nodiscard]] virtual auto maintenance_authority_matches() -> bool = 0;
    [[nodiscard]] virtual auto listener_is_absent() -> bool = 0;
    [[nodiscard]] virtual auto unit_is_stopped(std::string_view unit) -> bool = 0;
    // An empty InvocationID means no invocation is loaded. It does not prove the unit never ran
    // this boot: a unit that ran, stopped and was garbage-collected also reads empty.
    [[nodiscard]] virtual auto unit_has_no_loaded_invocation(std::string_view unit) -> bool = 0;
    [[nodiscard]] virtual auto mask_is_absent(std::string_view unit) -> bool = 0;
    [[nodiscard]] virtual auto ownership_records_are_absent() -> bool = 0;
    [[nodiscard]] virtual auto cgroups_are_empty() -> bool = 0;
    [[nodiscard]] virtual auto outcomes_are_terminal() -> bool = 0;
    // The independent proof that nothing privileged ran this boot: neither outcome store nor
    // authentication ledger holds any record under the current boot identity.
    [[nodiscard]] virtual auto no_current_boot_outcome_record() -> bool = 0;
    [[nodiscard]] virtual auto
    no_current_boot_ledger_record(const LifecycleSettlementStatus &status) -> bool = 0;
    [[nodiscard]] virtual auto policy_digest() -> Result<std::string> = 0;
    // The first activation after enrollment precedes the prepared authority that normally
    // creates the ledger, so the empty ledger and its marker are created here (idempotent).
    [[nodiscard]] virtual auto initialize_ledger() -> Result<void> = 0;
    // Masks both units and records ownership, remembering exactly what this call did so that
    // rollback_masks() can undo only that, also after a partial failure.
    [[nodiscard]] virtual auto establish_masks(const LifecycleSettlementStatus &status,
                                               std::string_view policy_sha256) -> Result<void> = 0;
    [[nodiscard]] virtual auto rollback_masks() -> Result<void> = 0;
    [[nodiscard]] virtual auto retire_historical(const LifecycleSettlementStatus &status)
        -> Result<void> = 0;
};

[[nodiscard]] auto fresh_boot_denied(const std::string_view reason) -> Result<void> {
    emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=fresh-boot-");
    emit_cold_diagnostic(reason);
    emit_cold_diagnostic("\n");
    return std::unexpected{Error::denied};
}

// Returns the reason runtime state is not quiet, or an empty view when it is. Used before and
// after masking: `mask --runtime` does not stop a running unit, so the first answer can go stale.
[[nodiscard]] auto fresh_boot_runtime_is_not_quiet(FreshBootOperations &operations)
    -> std::string_view {
    if (!operations.listener_is_absent()) {
        return "listener";
    }
    for (const std::string_view unit :
         {std::string_view{broker_unit}, std::string_view{seat_unit}}) {
        if (!operations.unit_is_stopped(unit)) {
            return "unit-running";
        }
        if (!operations.unit_has_no_loaded_invocation(unit)) {
            return "unit-invocation-loaded";
        }
    }
    if (!operations.cgroups_are_empty()) {
        return "cgroups";
    }
    if (!operations.outcomes_are_terminal()) {
        return "outcomes";
    }
    if (!operations.no_current_boot_outcome_record()) {
        return "boot-outcome-record";
    }
    return {};
}

[[nodiscard]] auto fresh_boot_undo(FreshBootOperations &operations, const std::string_view reason,
                                   const Error error) -> Result<void> {
    const auto rolled_back = operations.rollback_masks();
    if (!rolled_back.has_value()) {
        // Masks may remain; that is closed, not open, but a retry will refuse until the owner
        // inspects them.
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=fresh-boot-rollback\n");
    }
    emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=fresh-boot-");
    emit_cold_diagnostic(reason);
    emit_cold_diagnostic("\n");
    return std::unexpected{error};
}

[[nodiscard]] auto fresh_boot_cheap_precondition_failure(FreshBootOperations &operations)
    -> std::string_view {
    if (!operations.is_root()) {
        return "uid";
    }
    if (!operations.lock_is_held()) {
        return "lock";
    }
    if (!operations.maintenance_authority_matches()) {
        return "maintenance";
    }
    if (!operations.mask_is_absent(broker_unit) || !operations.mask_is_absent(seat_unit)) {
        return "mask-present";
    }
    return operations.ownership_records_are_absent() ? std::string_view{}
                                                     : std::string_view{"records-present"};
}

[[nodiscard]] auto fresh_boot_masked_recheck_failure(FreshBootOperations &operations,
                                                     const LifecycleSettlementStatus &status)
    -> std::string {
    const auto quiet = fresh_boot_runtime_is_not_quiet(operations);
    if (!quiet.empty()) {
        return std::string{"after-mask-"}.append(quiet);
    }
    return operations.no_current_boot_ledger_record(status)
               ? std::string{}
               : std::string{"after-mask-boot-ledger-record"};
}

// Cheap preconditions run first, then both masks are created, then every runtime precondition is
// proven again: a mask does not stop a unit that started in between. Any failure after masking
// began undoes exactly this call's masks and records. The caller holds the lifecycle write lock
// from before the first check until after the cold proof.
[[nodiscard]] auto establish_fresh_boot(FreshBootOperations &operations) -> Result<void> {
    const auto cheap = fresh_boot_cheap_precondition_failure(operations);
    if (!cheap.empty()) {
        return fresh_boot_denied(cheap);
    }
    const auto status = operations.load_status();
    if (!status.has_value()) {
        return fresh_boot_denied("policy");
    }
    const auto before = fresh_boot_runtime_is_not_quiet(operations);
    if (!before.empty()) {
        return fresh_boot_denied(before);
    }
    const auto digest = operations.policy_digest();
    if (!digest.has_value()) {
        return fresh_boot_denied("policy-digest");
    }
    if (!operations.initialize_ledger().has_value()) {
        return fresh_boot_denied("ledger-init");
    }
    if (!operations.no_current_boot_ledger_record(*status)) {
        return fresh_boot_denied("boot-ledger-record");
    }
    const auto masked = operations.establish_masks(*status, *digest);
    if (!masked.has_value()) {
        return fresh_boot_undo(operations, "masks", masked.error());
    }
    const auto after = fresh_boot_masked_recheck_failure(operations, *status);
    if (!after.empty()) {
        return fresh_boot_undo(operations, after, Error::denied);
    }
    // Refuses any record that is not settled, before it removes anything.
    const auto retired = operations.retire_historical(*status);
    return retired.has_value() ? Result<void>{}
                               : fresh_boot_undo(operations, "ledger", retired.error());
}

[[nodiscard]] auto ownership_entry_is_absent(const int directory, const std::string_view name)
    -> bool {
    struct stat metadata{};
    return ::fstatat(directory, std::string{name}.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) != 0 &&
           errno == ENOENT;
}

[[nodiscard]] auto runtime_mask_records_are_absent(const int directory) -> bool {
    return ownership_entry_is_absent(directory, "broker.ownership") &&
           ownership_entry_is_absent(directory, "seat.ownership");
}

// The directory must be a real directory (no symlink) and hold none of the four records.
[[nodiscard]] auto fresh_boot_ownership_directory_is_clean(const char *const path) -> bool {
    const Descriptor directory{::open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    return directory.get() >= 0 && runtime_mask_records_are_absent(directory.get()) &&
           ownership_entry_is_absent(directory.get(), historical_release_name) &&
           ownership_entry_is_absent(directory.get(), historical_transition_name);
}

[[nodiscard]] auto remove_runtime_mask_record(const std::string_view unit) -> Result<void> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const char *const name = unit == broker_unit ? "broker.ownership" : "seat.ownership";
    if (directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const bool removed = ::unlinkat(directory.get(), name, 0) == 0 || errno == ENOENT;
    return removed && ::fsync(directory.get()) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

class ProductionFreshBootOperations final : public FreshBootOperations {
  public:
    explicit ProductionFreshBootOperations(const LifecycleWriteLock &lock) noexcept : lock_{lock} {}

    auto is_root() -> bool override { return ::getuid() == 0U && ::geteuid() == 0U; }
    auto lock_is_held() -> bool override { return lock_.valid(); }
    auto load_status() -> Result<LifecycleSettlementStatus> override {
        return load_current_fence_status();
    }
    // observe_maintenance_authority() also requires the root-owned mode file to read exactly
    // "maintenance\n", stock polkit and no managed mounts.
    auto maintenance_authority_matches() -> bool override {
        return observe_maintenance_authority().has_value();
    }
    auto listener_is_absent() -> bool override {
        return ::omarchy::privilege::listener_is_absent().has_value();
    }
    auto unit_is_stopped(const std::string_view unit) -> bool override {
        const auto pid = systemctl_main_pid(unit);
        return pid.has_value() && *pid == 0;
    }
    auto unit_has_no_loaded_invocation(const std::string_view unit) -> bool override {
        const auto invocation = systemctl_show_value("InvocationID", unit);
        return invocation.has_value() && invocation->empty();
    }
    auto mask_is_absent(const std::string_view unit) -> bool override {
        return runtime_mask_is_absent(unit);
    }
    auto ownership_records_are_absent() -> bool override {
        return fresh_boot_ownership_directory_is_clean(runtime_mask_ownership_root);
    }
    auto cgroups_are_empty() -> bool override { return managed_cgroups_are_empty(); }
    auto outcomes_are_terminal() -> bool override {
        return audited_terminal_outcomes().has_value();
    }
    auto no_current_boot_outcome_record() -> bool override {
        auto outcomes = OutcomeStore::open_audit_for_lifecycle(std::filesystem::path{outcome_path});
        if (!outcomes.has_value()) {
            return false;
        }
        const auto count = (*outcomes)->count_current_boot_records_for_lifecycle();
        return count.has_value() && *count == 0U;
    }
    auto no_current_boot_ledger_record(const LifecycleSettlementStatus &status) -> bool override {
        const auto present = AuthenticationSettlementLedger::has_records_for_boot(status.boot);
        return present.has_value() && !*present;
    }
    auto policy_digest() -> Result<std::string> override { return root_policy_sha256(); }
    auto initialize_ledger() -> Result<void> override {
        return AuthenticationSettlementLedger::initialize_root_owned();
    }
    auto establish_masks(const LifecycleSettlementStatus &status,
                         const std::string_view policy_sha256) -> Result<void> override {
        constexpr std::array<std::string_view, 2U> units{broker_unit, seat_unit};
        for (std::size_t index{}; index < units.size(); ++index) {
            // Recorded before the call: a failed `mask` may still have left its link behind.
            masked_.at(index) = true;
            if (!runs_systemctl({"mask", "--runtime", units.at(index)})) {
                return std::unexpected{Error::denied};
            }
            recorded_.at(index) = true;
            const auto record = record_runtime_mask(units.at(index), status, policy_sha256);
            if (!record.has_value()) {
                return std::unexpected{record.error()};
            }
        }
        return {};
    }
    auto rollback_masks() -> Result<void> override {
        constexpr std::array<std::string_view, 2U> units{broker_unit, seat_unit};
        bool complete = true;
        for (std::size_t index{}; index < units.size(); ++index) {
            bool unit_clean = true;
            if (masked_.at(index)) {
                unit_clean = runs_systemctl({"unmask", "--runtime", units.at(index)}) &&
                             runtime_mask_is_absent(units.at(index));
            }
            // Keep the record while its mask remains, so the mask is never left unowned.
            if (unit_clean && recorded_.at(index)) {
                unit_clean = remove_runtime_mask_record(units.at(index)).has_value();
            }
            if (unit_clean) {
                masked_.at(index) = false;
                recorded_.at(index) = false;
            }
            complete = complete && unit_clean;
        }
        return complete ? Result<void>{} : Result<void>{std::unexpected{Error::unavailable}};
    }
    auto retire_historical(const LifecycleSettlementStatus &status) -> Result<void> override {
        const auto retired = AuthenticationSettlementLedger::retire_historical_settled(
            lock_, status.boot, status.profile_epoch, status.policy_generation);
        return retired.has_value() ? Result<void>{}
                                   : Result<void>{std::unexpected{retired.error()}};
    }

  private:
    const LifecycleWriteLock &lock_;
    std::array<bool, 2U> masked_{};
    std::array<bool, 2U> recorded_{};
};

[[nodiscard]] auto establish_fresh_boot_cold_runtime(const LifecycleWriteLock &lock)
    -> Result<void> {
    ProductionFreshBootOperations operations{lock};
    return establish_fresh_boot(operations);
}

// A policy refresh rewrites the root policy after a lifecycle step has already masked both units
// and recorded their ownership against the old policy digest. The masks themselves still prove
// the units were retired by this lifecycle, so only the recorded policy binding is stale.
enum class RecordedBinding {
    // Both records already bind the current policy; nothing to do.
    current,
    // Unit, boot, mask identity, epoch and generation all match; only the policy digest differs.
    rebindable,
    // Anything else: another boot, another mask, a missing record or mask, or a record that
    // runs ahead of the current policy.
    foreign,
};

struct RecordedBindingExpectation final {
    std::string_view unit;
    std::string_view boot_sha256;
    PolicyGeneration epoch{};
    PolicyGeneration policy_generation{};
    std::string_view policy_sha256;
};

[[nodiscard]] auto classify_recorded_mask(const RecordedBindingExpectation &expected,
                                          const std::optional<RuntimeMaskOwnership> &record,
                                          const Result<RuntimeMaskIdentity> &mask)
    -> RecordedBinding {
    if (!record.has_value() || !mask.has_value() || record->unit != expected.unit ||
        record->boot_sha256 != expected.boot_sha256 || record->device != mask->device ||
        record->inode != mask->inode) {
        return RecordedBinding::foreign;
    }
    if (record->policy_sha256 == expected.policy_sha256) {
        return RecordedBinding::current;
    }
    // A refresh rewrites the policy but never its epoch or generation, so any difference there
    // means a different lifecycle step produced this record.
    return record->epoch == expected.epoch &&
                   record->policy_generation == expected.policy_generation
               ? RecordedBinding::rebindable
               : RecordedBinding::foreign;
}

[[nodiscard]] auto combine_recorded_bindings(const RecordedBinding broker,
                                             const RecordedBinding seat) -> RecordedBinding {
    if (broker == RecordedBinding::foreign || seat == RecordedBinding::foreign) {
        return RecordedBinding::foreign;
    }
    return broker == RecordedBinding::current && seat == RecordedBinding::current
               ? RecordedBinding::current
               : RecordedBinding::rebindable;
}

// The authority condition the cold proof accepts: either a verified prepared authority for this
// policy generation (the managed snapshot polkit still runs until reprepare tears it down), or
// maintenance mode on stock polkit. Shared so the repair path can never accept less or more.
[[nodiscard]] auto cold_authority_matches(const PolicyGeneration policy_generation) -> bool {
    const auto prepared = load_prepared_instance();
    const bool prepared_matches = prepared.has_value() &&
                                  verify_prepared_instance(*prepared).has_value() &&
                                  prepared->policy_generation() == policy_generation;
    return prepared_matches || observe_maintenance_authority().has_value();
}

// The mask identities verified while classifying the records. The rewrite uses exactly these,
// after proving the masks have not changed since.
struct VerifiedMasks final {
    RuntimeMaskIdentity broker;
    RuntimeMaskIdentity seat;
};

class RerecordOperations {
  public:
    virtual ~RerecordOperations() = default;
    [[nodiscard]] virtual auto is_root() -> bool = 0;
    [[nodiscard]] virtual auto lock_is_held() -> bool = 0;
    [[nodiscard]] virtual auto load_status() -> Result<LifecycleSettlementStatus> = 0;
    [[nodiscard]] virtual auto authority_matches(const LifecycleSettlementStatus &status)
        -> bool = 0;
    [[nodiscard]] virtual auto policy_digest() -> Result<std::string> = 0;
    // The installed root policy must pass the same admission check as privilege-policy-check.
    [[nodiscard]] virtual auto policy_passes_check() -> bool = 0;
    [[nodiscard]] virtual auto recorded_binding(const LifecycleSettlementStatus &status,
                                                std::string_view policy_sha256,
                                                VerifiedMasks &masks) -> RecordedBinding = 0;
    [[nodiscard]] virtual auto masks_still_match(const VerifiedMasks &masks) -> bool = 0;
    [[nodiscard]] virtual auto listener_is_absent() -> bool = 0;
    [[nodiscard]] virtual auto unit_is_stopped(std::string_view unit) -> bool = 0;
    [[nodiscard]] virtual auto cgroups_are_empty() -> bool = 0;
    [[nodiscard]] virtual auto outcomes_are_terminal() -> bool = 0;
    [[nodiscard]] virtual auto no_unsettled_ledger_record() -> bool = 0;
    // Rewrites both records for the current policy, epoch and generation. Masks are untouched.
    [[nodiscard]] virtual auto rewrite_records(const LifecycleSettlementStatus &status,
                                               std::string_view policy_sha256,
                                               const VerifiedMasks &masks) -> Result<void> = 0;
};

[[nodiscard]] auto rerecord_denied(const std::string_view reason) -> Result<void> {
    emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=rerecord-");
    emit_cold_diagnostic(reason);
    emit_cold_diagnostic("\n");
    return std::unexpected{Error::denied};
}

[[nodiscard]] auto rerecord_runtime_not_quiet(RerecordOperations &operations) -> std::string_view {
    if (!operations.listener_is_absent()) {
        return "listener";
    }
    if (!operations.unit_is_stopped(broker_unit) || !operations.unit_is_stopped(seat_unit)) {
        return "unit-running";
    }
    if (!operations.cgroups_are_empty()) {
        return "cgroups";
    }
    if (!operations.outcomes_are_terminal()) {
        return "outcomes";
    }
    return operations.no_unsettled_ledger_record() ? std::string_view{}
                                                   : std::string_view{"ledger-unsettled"};
}

// Every proof precedes the first rewrite. The caller holds the lifecycle write lock through the
// ordinary cold proof that follows, so no other lifecycle step can interleave.
[[nodiscard]] auto rerecord_ownership_for_current_policy(RerecordOperations &operations)
    -> Result<void> {
    if (!operations.is_root()) {
        return rerecord_denied("uid");
    }
    if (!operations.lock_is_held()) {
        return rerecord_denied("lock");
    }
    const auto status = operations.load_status();
    if (!status.has_value()) {
        return rerecord_denied("policy");
    }
    if (!operations.authority_matches(*status)) {
        return rerecord_denied("maintenance");
    }
    const auto digest = operations.policy_digest();
    if (!digest.has_value()) {
        return rerecord_denied("policy-digest");
    }
    if (!operations.policy_passes_check()) {
        return rerecord_denied("policy-check");
    }
    VerifiedMasks masks{};
    const auto binding = operations.recorded_binding(*status, *digest, masks);
    if (binding == RecordedBinding::foreign) {
        return rerecord_denied("binding");
    }
    if (binding == RecordedBinding::current) {
        return {};
    }
    const auto quiet = rerecord_runtime_not_quiet(operations);
    if (!quiet.empty()) {
        return rerecord_denied(quiet);
    }
    if (!operations.masks_still_match(masks)) {
        return rerecord_denied("binding");
    }
    const auto rewritten = operations.rewrite_records(*status, *digest, masks);
    if (!rewritten.has_value()) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=rerecord-rewrite\n");
        return std::unexpected{rewritten.error()};
    }
    return {};
}

[[nodiscard]] auto read_exact_record(const int directory, const std::string_view unit,
                                     const std::string_view role)
    -> std::pair<std::optional<RuntimeMaskOwnership>, Result<RuntimeMaskIdentity>> {
    auto record = read_runtime_mask_ownership(directory, role);
    return {record.has_value() ? std::move(*record) : std::nullopt, exact_runtime_mask(unit)};
}

// Replaces one record atomically: a complete temporary file is synced, renamed over the old
// record, and the directory is synced. The caller holds the lifecycle lock, so a leftover
// temporary from a crash is the only possible occupant of the temporary name.
[[nodiscard]] auto rewrite_runtime_mask_record(const int directory, const std::string_view role,
                                               const RuntimeMaskOwnership &ownership)
    -> Result<void> {
    const std::string temporary{"." + std::string{role} + ".rerecord"};
    const std::string contents{ownership_contents(ownership)};
    (void)::unlinkat(directory, temporary.c_str(), 0);
    const Descriptor file{::openat(directory, temporary.c_str(),
                                   O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::write(file.get(), contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            (void)::unlinkat(directory, temporary.c_str(), 0);
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    if (::fsync(file.get()) != 0 || ::syscall(SYS_renameat2, directory, temporary.c_str(),
                                              directory, std::string{role}.c_str(), 0U) != 0) {
        (void)::unlinkat(directory, temporary.c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    return ::fsync(directory) == 0 ? Result<void>{}
                                   : Result<void>{std::unexpected{Error::unavailable}};
}

// Rewrites both records for the verified masks. A failure after the first leaves that record
// current and the second stale, which classifies as rebindable, so a retry finishes the pair.
[[nodiscard]] auto rewrite_both_runtime_mask_records(const int directory,
                                                     const LifecycleSettlementStatus &status,
                                                     const std::string_view policy_sha256,
                                                     const VerifiedMasks &masks) -> Result<void> {
    const auto rewrite = [&](const std::string_view unit, const std::string_view role,
                             const RuntimeMaskIdentity &mask) {
        return rewrite_runtime_mask_record(directory, role,
                                           RuntimeMaskOwnership{
                                               .unit = std::string{unit},
                                               .device = mask.device,
                                               .inode = mask.inode,
                                               .boot_sha256 = hex(status.boot.value),
                                               .epoch = status.profile_epoch,
                                               .policy_generation = status.policy_generation,
                                               .policy_sha256 = std::string{policy_sha256},
                                           });
    };
    const auto first = rewrite(broker_unit, "broker.ownership", masks.broker);
    return first.has_value() ? rewrite(seat_unit, "seat.ownership", masks.seat) : first;
}

class ProductionRerecordOperations final : public RerecordOperations {
  public:
    explicit ProductionRerecordOperations(const LifecycleWriteLock &lock) noexcept : lock_{lock} {}

    auto is_root() -> bool override { return ::getuid() == 0U && ::geteuid() == 0U; }
    auto lock_is_held() -> bool override { return lock_.valid(); }
    auto load_status() -> Result<LifecycleSettlementStatus> override {
        return load_current_fence_status();
    }
    auto authority_matches(const LifecycleSettlementStatus &status) -> bool override {
        return cold_authority_matches(status.policy_generation);
    }
    auto policy_digest() -> Result<std::string> override { return root_policy_sha256(); }
    auto policy_passes_check() -> bool override { return root_policy_passes_check(); }
    auto recorded_binding(const LifecycleSettlementStatus &status,
                          const std::string_view policy_sha256, VerifiedMasks &masks)
        -> RecordedBinding override {
        const Descriptor directory{
            ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (directory.get() < 0) {
            return RecordedBinding::foreign;
        }
        const std::string boot = hex(status.boot.value);
        const auto classify = [&](const std::string_view unit, const std::string_view role,
                                  RuntimeMaskIdentity &verified) {
            const auto [record, mask] = read_exact_record(directory.get(), unit, role);
            if (mask.has_value()) {
                verified = *mask;
            }
            return classify_recorded_mask(
                {
                    .unit = unit,
                    .boot_sha256 = boot,
                    .epoch = status.profile_epoch,
                    .policy_generation = status.policy_generation,
                    .policy_sha256 = policy_sha256,
                },
                record, mask);
        };
        const auto broker = classify(broker_unit, "broker.ownership", masks.broker);
        return combine_recorded_bindings(broker, classify(seat_unit, "seat.ownership", masks.seat));
    }
    auto masks_still_match(const VerifiedMasks &masks) -> bool override {
        const auto broker = exact_runtime_mask(broker_unit);
        const auto seat = exact_runtime_mask(seat_unit);
        return broker.has_value() && seat.has_value() && broker->device == masks.broker.device &&
               broker->inode == masks.broker.inode && seat->device == masks.seat.device &&
               seat->inode == masks.seat.inode;
    }
    auto listener_is_absent() -> bool override {
        return ::omarchy::privilege::listener_is_absent().has_value();
    }
    auto unit_is_stopped(const std::string_view unit) -> bool override {
        const auto pid = systemctl_main_pid(unit);
        return pid.has_value() && *pid == 0;
    }
    auto cgroups_are_empty() -> bool override { return managed_cgroups_are_empty(); }
    auto outcomes_are_terminal() -> bool override {
        return audited_terminal_outcomes().has_value();
    }
    auto no_unsettled_ledger_record() -> bool override {
        const auto unsettled = AuthenticationSettlementLedger::has_unsettled_records();
        return unsettled.has_value() && !*unsettled;
    }
    auto rewrite_records(const LifecycleSettlementStatus &status,
                         const std::string_view policy_sha256, const VerifiedMasks &masks)
        -> Result<void> override {
        if (::geteuid() != 0U || status.boot.value.size() != 32U || status.profile_epoch == 0U ||
            status.policy_generation == 0U || status.policy_generation > status.profile_epoch ||
            !lower_hex(policy_sha256, 32U)) {
            return std::unexpected{Error::denied};
        }
        const Descriptor directory{
            ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
            !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
            (metadata.st_mode & 0777U) != 0700U) {
            return std::unexpected{Error::denied};
        }
        return rewrite_both_runtime_mask_records(directory.get(), status, policy_sha256, masks);
    }

  private:
    const LifecycleWriteLock &lock_;
};

[[nodiscard]] auto rerecord_runtime_mask_ownership(const LifecycleWriteLock &lock) -> Result<void> {
    ProductionRerecordOperations operations{lock};
    return rerecord_ownership_for_current_policy(operations);
}

// With no historical transition, the ownership directory decides the route. No records means no
// Broker retired this boot, so a proven fresh boot establishes the cold state. Both records means
// a lifecycle step already masked the units; only a stale policy binding is repaired. One record
// is never repaired or established: the ordinary proof refuses it.
[[nodiscard]] auto prepare_ownership_for_reactivation(const int directory,
                                                      std::optional<LifecycleWriteLock> &lock)
    -> Result<void> {
    const bool fresh = runtime_mask_records_are_absent(directory);
    const bool recorded = !ownership_entry_is_absent(directory, "broker.ownership") &&
                          !ownership_entry_is_absent(directory, "seat.ownership");
    if (!fresh && !recorded) {
        return {};
    }
    auto acquired = acquire_lifecycle_write_lock();
    if (!acquired.has_value()) {
        emit_cold_diagnostic(fresh ? "OMARCHY_LIFECYCLE_COLD stage=fresh-boot-lock\n"
                                   : "OMARCHY_LIFECYCLE_COLD stage=rerecord-lock\n");
        return std::unexpected{acquired.error()};
    }
    lock.emplace(std::move(*acquired));
    return fresh ? establish_fresh_boot_cold_runtime(*lock)
                 : rerecord_runtime_mask_ownership(*lock);
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_COLD_RUNTIME_TEST_HARNESS
[[nodiscard]] auto retire_with_backend(const LifecycleSettlementStatus &status,
                                       LifecycleColdRuntimeTestBackend &backend) -> Result<void> {
    if (status.active_committed_jobs != 0U || status.broker.uid != 0U || status.broker.pid <= 0 ||
        status.broker.start_identity == 0U || !backend.broker_matches || !backend.seat_matches) {
        return std::unexpected{Error::denied};
    }
    if (!backend.fence_matches) {
        return std::unexpected{Error::denied};
    }
    backend.mask_calls += 2U;
    if (!backend.broker_mask_succeeds || !backend.seat_mask_succeeds) {
        return std::unexpected{Error::denied};
    }
    backend.ownership_records += 2U;
    if (!backend.mask_ownership_recorded) {
        return std::unexpected{Error::denied};
    }
    backend.stop_calls += 2U;
    const bool stopped = backend.broker_stop_succeeds && backend.seat_stop_succeeds;
    backend.pidfd_dead_checks += 2U;
    const bool dead = backend.broker_pidfd_dead && backend.seat_pidfd_dead;
    ++backend.cgroup_checks;
    const bool cgroups_empty = backend.cgroups_empty;
    ++backend.listener_checks;
    const bool listener_absent = backend.listener_absent;
    ++backend.outcome_checks;
    const bool outcomes_terminal = backend.outcomes_terminal;
    if (!stopped || !dead || !cgroups_empty || !listener_absent || !outcomes_terminal) {
        return std::unexpected{Error::denied};
    }
    return {};
}

class ScriptedFreshBootOperations final : public FreshBootOperations {
  public:
    ScriptedFreshBootOperations(const LifecycleSettlementStatus &value,
                                LifecycleColdRuntimeTestBackend &script)
        : status_{value}, backend_{script} {}

    auto is_root() -> bool override { return backend_.fresh_boot_is_root; }
    auto lock_is_held() -> bool override { return backend_.recovery_lock_held; }
    auto load_status() -> Result<LifecycleSettlementStatus> override {
        return backend_.policy_boot_matches
                   ? Result<LifecycleSettlementStatus>{status_}
                   : Result<LifecycleSettlementStatus>{std::unexpected{Error::denied}};
    }
    auto maintenance_authority_matches() -> bool override {
        return backend_.maintenance_authority_matches;
    }
    auto listener_is_absent() -> bool override {
        return backend_.listener_absent && !(masked() && backend_.listener_after_masking);
    }
    auto unit_is_stopped(const std::string_view unit) -> bool override {
        const bool running = unit == broker_unit ? backend_.broker_running : backend_.seat_running;
        return !running && !(masked() && backend_.unit_starts_after_masking);
    }
    auto unit_has_no_loaded_invocation(const std::string_view unit) -> bool override {
        const bool loaded = unit == broker_unit ? backend_.broker_has_loaded_invocation
                                                : backend_.seat_has_loaded_invocation;
        return !loaded && !(masked() && backend_.invocation_after_masking);
    }
    auto mask_is_absent(const std::string_view unit) -> bool override {
        return !(unit == broker_unit ? backend_.broker_mask_present : backend_.seat_mask_present);
    }
    auto ownership_records_are_absent() -> bool override {
        return !backend_.ownership_record_present && backend_.ownership_records_live == 0U;
    }
    auto cgroups_are_empty() -> bool override {
        return backend_.cgroups_empty && !(masked() && backend_.cgroups_nonempty_after_masking);
    }
    auto outcomes_are_terminal() -> bool override {
        return backend_.outcomes_terminal &&
               !(masked() && backend_.outcomes_nonterminal_after_masking);
    }
    auto no_current_boot_outcome_record() -> bool override {
        return !backend_.outcome_boot_record_present;
    }
    auto no_current_boot_ledger_record(const LifecycleSettlementStatus &) -> bool override {
        return !backend_.ledger_boot_record_present &&
               !(masked() && backend_.ledger_record_after_masking);
    }
    auto policy_digest() -> Result<std::string> override { return std::string(64U, 'a'); }
    auto initialize_ledger() -> Result<void> override {
        backend_.fresh_boot_calls += 'I';
        return backend_.ledger_initializable ? Result<void>{}
                                             : Result<void>{std::unexpected{Error::denied}};
    }
    auto establish_masks(const LifecycleSettlementStatus &, const std::string_view)
        -> Result<void> override {
        backend_.fresh_boot_calls += 'M';
        const auto broker = mask_one(broker_masked_, backend_.broker_mask_succeeds,
                                     backend_.broker_mask_present, backend_.broker_record_succeeds);
        return broker.has_value()
                   ? mask_one(seat_masked_, backend_.seat_mask_succeeds, backend_.seat_mask_present,
                              backend_.seat_record_succeeds)
                   : broker;
    }
    auto rollback_masks() -> Result<void> override {
        backend_.fresh_boot_calls += 'U';
        if (broker_masked_) {
            ++backend_.unmask_calls;
            backend_.broker_mask_present = false;
        }
        if (seat_masked_) {
            ++backend_.unmask_calls;
            backend_.seat_mask_present = false;
        }
        backend_.ownership_records_live -= written_;
        written_ = 0U;
        return {};
    }
    auto retire_historical(const LifecycleSettlementStatus &) -> Result<void> override {
        backend_.fresh_boot_calls += 'R';
        if (!backend_.ledger_settled) {
            return std::unexpected{Error::denied};
        }
        ++backend_.historical_retirements;
        return {};
    }

  private:
    [[nodiscard]] auto masked() const -> bool {
        return backend_.broker_mask_present || backend_.seat_mask_present;
    }
    // The mask attempt is remembered before it can fail, as production does, so rollback
    // covers a mask that may have left its link behind.
    [[nodiscard]] auto mask_one(bool &attempted, const bool mask_succeeds, bool &present,
                                const bool record_succeeds) -> Result<void> {
        attempted = true;
        ++backend_.mask_calls;
        if (!mask_succeeds) {
            return std::unexpected{Error::denied};
        }
        present = true;
        if (!record_succeeds) {
            return std::unexpected{Error::unavailable};
        }
        ++written_;
        ++backend_.ownership_records_live;
        ++backend_.ownership_records;
        return {};
    }

    const LifecycleSettlementStatus &status_;
    LifecycleColdRuntimeTestBackend &backend_;
    bool broker_masked_{};
    bool seat_masked_{};
    unsigned int written_{};
};

class ScriptedRerecordOperations final : public RerecordOperations {
  public:
    ScriptedRerecordOperations(const LifecycleSettlementStatus &value,
                               LifecycleColdRuntimeTestBackend &script)
        : status_{value}, backend_{script} {}

    auto is_root() -> bool override { return backend_.fresh_boot_is_root; }
    auto lock_is_held() -> bool override { return backend_.recovery_lock_held; }
    auto load_status() -> Result<LifecycleSettlementStatus> override {
        return backend_.policy_boot_matches
                   ? Result<LifecycleSettlementStatus>{status_}
                   : Result<LifecycleSettlementStatus>{std::unexpected{Error::denied}};
    }
    auto authority_matches(const LifecycleSettlementStatus &) -> bool override {
        return backend_.prepared_authority_matches || backend_.maintenance_authority_matches;
    }
    auto policy_digest() -> Result<std::string> override { return std::string(64U, 'b'); }
    auto policy_passes_check() -> bool override { return backend_.policy_check_passes; }
    auto masks_still_match(const VerifiedMasks &) -> bool override {
        return !backend_.masks_change_before_rewrite;
    }
    auto recorded_binding(const LifecycleSettlementStatus &, const std::string_view,
                          VerifiedMasks &) -> RecordedBinding override {
        switch (backend_.recorded_binding) {
        case LifecycleRecordedBindingForTest::current:
            return RecordedBinding::current;
        case LifecycleRecordedBindingForTest::rebindable:
            return RecordedBinding::rebindable;
        case LifecycleRecordedBindingForTest::foreign:
            break;
        }
        return RecordedBinding::foreign;
    }
    auto listener_is_absent() -> bool override { return backend_.listener_absent; }
    auto unit_is_stopped(const std::string_view unit) -> bool override {
        return !(unit == broker_unit ? backend_.broker_running : backend_.seat_running);
    }
    auto cgroups_are_empty() -> bool override { return backend_.cgroups_empty; }
    auto outcomes_are_terminal() -> bool override { return backend_.outcomes_terminal; }
    auto no_unsettled_ledger_record() -> bool override {
        return !backend_.unsettled_ledger_record_present;
    }
    auto rewrite_records(const LifecycleSettlementStatus &, const std::string_view,
                         const VerifiedMasks &) -> Result<void> override {
        if (!backend_.rerecord_rewrite_succeeds) {
            return std::unexpected{Error::unavailable};
        }
        ++backend_.rerecord_rewrites;
        return {};
    }

  private:
    const LifecycleSettlementStatus &status_;
    LifecycleColdRuntimeTestBackend &backend_;
};

#endif

} // namespace

auto verify_interrupted_outcome_binding(const AuthenticationSettlementEvidence &entry,
                                        const FinishedOutcomeAudit &outcome) -> Result<void> {
    const auto &owner = outcome.owner;
    if (entry.request_id.value != outcome.request_id.value ||
        entry.route_id.value != owner.route_id.value ||
        entry.scope_id.value != owner.scope_id.value || entry.caller_uid != owner.caller_uid ||
        entry.caller_uid != owner.original_caller.uid ||
        entry.caller_pid != owner.original_caller.pid ||
        entry.caller_start_identity != owner.original_caller.start_identity ||
        entry.caller_cgroup != owner.scope_cgroup) {
        return std::unexpected{Error::denied};
    }
    // OAPR stores the UUID as bytes. The ledger hashes the kernel's lowercase UUID plus newline.
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string boot_text;
    for (std::size_t index = 0; index < outcome.boot_identity.size(); ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) {
            boot_text.push_back('-');
        }
        const auto value = std::to_integer<unsigned int>(outcome.boot_identity[index]);
        boot_text.push_back(digits[value >> 4U]);
        boot_text.push_back(digits[value & 0x0fU]);
    }
    boot_text.push_back('\n');
    const auto digest = authority_record_digest(boot_text);
    if (!digest.has_value() || *digest != entry.boot.value) {
        return std::unexpected{Error::denied};
    }
    return {};
}

namespace {

[[nodiscard]] auto read_existing_recovery_record(const int directory, const std::string &name,
                                                 const std::size_t maximum_bytes)
    -> Result<std::string> {
    const Descriptor file{
        ::openat(directory, name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 07777U) != 0600U ||
        metadata.st_nlink != 1U || metadata.st_size <= 0 ||
        std::cmp_greater(metadata.st_size, maximum_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::string existing(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t offset{};
    while (offset < existing.size()) {
        const ssize_t count =
            ::read(file.get(), existing.data() + offset, existing.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    if (::fsync(file.get()) != 0 || ::fsync(directory) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return existing;
}

[[nodiscard]] auto verify_existing_recovery_record(const int directory, const std::string &name,
                                                   const std::string_view contents)
    -> Result<void> {
    const auto existing = read_existing_recovery_record(directory, name, contents.size());
    if (!existing.has_value()) {
        return std::unexpected{existing.error()};
    }
    return *existing == contents ? Result<void>{} : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto publish_recovery_record(const int directory, const std::string &name,
                                           const std::string_view contents) -> Result<void> {
    struct stat metadata{};
    if (::fstatat(directory, name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) == 0) {
        return verify_existing_recovery_record(directory, name, contents);
    }
    if (errno != ENOENT) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor file{::openat(directory, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600U)};
    if (file.get() < 0 || ::fchmod(file.get(), 0600U) != 0) {
        return std::unexpected{Error::unavailable};
    }
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::write(file.get(), contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    const auto descriptor_path = "/proc/self/fd/" + std::to_string(file.get());
    if (::fsync(file.get()) != 0 || ::linkat(AT_FDCWD, descriptor_path.c_str(), directory,
                                             name.c_str(), AT_SYMLINK_FOLLOW) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return ::fsync(directory) == 0 ? Result<void>{}
                                   : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto publish_archive(const int directory, const RequestId &id,
                                   const std::string_view contents) -> Result<void> {
    struct stat metadata{};
    if (::fstat(directory, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 07777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const std::string name = hex(Bytes{id.value.begin(), id.value.end()});
    return publish_recovery_record(directory, name, contents);
}

[[nodiscard]] auto pending_recovery_contents(const InterruptedAuthenticationAudit &ledger,
                                             const ClosingManagedAuthorityObservation &authority)
    -> Result<std::string> {
    const auto &entry = ledger.evidence;
    if (authority.boot.value.size() != 32U || authority.boot.value != entry.boot.value ||
        authority.generation == 0U || authority.generation != entry.profile_epoch ||
        authority.generation != entry.policy_generation || authority.process.pid <= 0 ||
        authority.process.uid != 0U || authority.process.start_identity == 0U ||
        authority.mount_namespace == 0U || authority.system_bus_owner.empty() ||
        authority.record_digest.size() != 32U) {
        return std::unexpected{Error::denied};
    }
    const auto digest = authority_record_digest(ledger.bytes);
    if (!digest.has_value()) {
        return std::unexpected{digest.error()};
    }
    const auto &id = entry.request_id;
    return std::string{
        "OMARCHY-INTERRUPTED-AUTHENTICATION-RECOVERY-V1\nstate=pending\nrequest_id=" +
            hex(Bytes{id.value.begin(), id.value.end()}) + "\nledger_sha256=" + hex(*digest) +
            "\nboot_sha256=" + hex(authority.boot.value) +
            "\ngeneration=" + std::to_string(authority.generation) +
            "\nauthority_uid=" + std::to_string(authority.process.uid) +
            "\nauthority_pid=" + std::to_string(authority.process.pid) +
            "\nauthority_start=" + std::to_string(authority.process.start_identity) +
            "\nauthority_mount_namespace=" + std::to_string(authority.mount_namespace) +
            "\nauthority_bus_owner_hex=" + hex(authority.system_bus_owner) +
            "\nauthority_record_sha256=" + hex(authority.record_digest) + '\n',
    };
}

[[nodiscard]] auto
checked_pending_recovery_contents(const int directory, const InterruptedAuthenticationAudit &ledger,
                                  const ClosingManagedAuthorityObservation &authority)
    -> Result<std::string> {
    struct stat metadata{};
    if (::fstat(directory, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    return pending_recovery_contents(ledger, authority);
}

[[nodiscard]] auto publish_pending_recovery(const int directory,
                                            const InterruptedAuthenticationAudit &ledger,
                                            const ClosingManagedAuthorityObservation &authority)
    -> Result<void> {
    const auto contents = checked_pending_recovery_contents(directory, ledger, authority);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    return publish_recovery_record(directory, interrupted_recovery_name, *contents);
}

[[nodiscard]] auto verify_pending_recovery(const int directory,
                                           const InterruptedAuthenticationAudit &ledger,
                                           const ClosingManagedAuthorityObservation &authority)
    -> Result<void> {
    const auto contents = checked_pending_recovery_contents(directory, ledger, authority);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    return verify_existing_recovery_record(directory, interrupted_recovery_name, *contents);
}

[[nodiscard]] auto interrupted_archive_contents(const InterruptedAuthenticationAudit &ledger,
                                                const FinishedOutcomeAudit &outcome)
    -> Result<std::string> {
    const std::string outcome_bytes{outcome.bytes.begin(), outcome.bytes.end()};
    const auto ledger_digest = authority_record_digest(ledger.bytes);
    const auto outcome_digest = authority_record_digest(outcome_bytes);
    if (!ledger_digest.has_value() || !outcome_digest.has_value()) {
        return std::unexpected{Error::denied};
    }
    return "OMARCHY-INTERRUPTED-AUTHENTICATION-ARCHIVE-V1\nledger_size=" +
           std::to_string(ledger.bytes.size()) +
           "\noutcome_size=" + std::to_string(outcome_bytes.size()) +
           "\nledger_sha256=" + hex(*ledger_digest) + "\noutcome_sha256=" + hex(*outcome_digest) +
           "\n\n" + ledger.bytes + outcome_bytes;
}

[[nodiscard]] auto verify_pending_service_retirement(const RequestId &id)
    -> Result<InterruptedAuthenticationAudit> {
    auto ledger = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto authority = PinnedClosingManagedAuthority::capture();
    if (!authority.has_value()) {
        return std::unexpected{authority.error()};
    }
    const Descriptor state{
        ::open("/var/lib/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const auto pending = verify_pending_recovery(state.get(), *ledger, authority->observation());
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    return ledger;
}

constexpr char interrupted_archive_directory[]{"interrupted-authentication-archive-v1"};

[[nodiscard]] auto audit_interrupted_archive_bytes(OutcomeStore &outcomes, const RequestId &id,
                                                   const InterruptedAuthenticationAudit &ledger)
    -> Result<std::string> {
    const auto outcome = outcomes.audit_finished_for_lifecycle(id);
    if (!outcome.has_value() ||
        !verify_interrupted_outcome_binding(ledger.evidence, *outcome).has_value()) {
        return std::unexpected{Error::denied};
    }
    return interrupted_archive_contents(ledger, *outcome);
}

} // namespace

auto verify_idle_interrupted_recovery_services(const ProcessIdentity &broker) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U || !current_broker_matches(broker) ||
        systemctl_main_pid(broker_unit) != broker.pid) {
        return std::unexpected{Error::denied};
    }
    const auto seat = systemctl_main_pid(seat_unit);
    if (!seat.has_value() || !recovery_service_trees_are_idle(broker.pid, *seat) ||
        !current_broker_matches(broker) || systemctl_main_pid(seat_unit) != *seat) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto retire_interrupted_recovery_services(const RequestId &id) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    {
        const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
        if (!lock.has_value() || !verify_pending_service_retirement(id).has_value()) {
            emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=pending-binding\n");
            return std::unexpected{Error::denied};
        }
    }
    // The broker may need the lifecycle lock to close its scopes. Take the authenticated
    // closure response outside that lock, then revalidate the durable binding before any stops.
    const auto closure = request_root_maintenance_status();
    if (!closure.has_value() || closure->second.active_committed_jobs != 0U) {
        emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=broker-closure\n");
        return std::unexpected{Error::denied};
    }
    const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto ledger = verify_pending_service_retirement(id);
    auto status = load_current_fence_status();
    const auto digest = root_policy_sha256();
    if (!ledger.has_value() || !status.has_value() || !digest.has_value() ||
        status->boot.value != ledger->evidence.boot.value ||
        status->profile_epoch != ledger->evidence.profile_epoch ||
        status->policy_generation != ledger->evidence.policy_generation ||
        closure->first.pid != ledger->evidence.broker_pid ||
        closure->first.start_identity != ledger->evidence.broker_start_identity) {
        emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=broker-binding\n");
        return std::unexpected{Error::denied};
    }
    status->broker = closure->first;
    const auto services = pin_modern_services(*status);
    if (!services.has_value() ||
        !recovery_service_trees_are_idle(status->broker.pid, services->seat_pid) ||
        !services_remain_pinned(*status, *services)) {
        emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=service-idleness\n");
        return std::unexpected{Error::denied};
    }
    if (!persist_maintenance_for_upgrade_closure().has_value() ||
        !establish_or_resume_recovery_masks(*status, *digest).has_value() ||
        !services_remain_pinned(*status, *services) ||
        !recovery_service_trees_are_idle(status->broker.pid, services->seat_pid)) {
        emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=service-masks\n");
        return std::unexpected{Error::denied};
    }
    const auto retired = retire_pinned_modern_services(*services);
    if (!retired.has_value()) {
        emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=service-retirement\n");
    }
    return retired;
}

auto publish_pending_interrupted_authentication(const LifecycleWriteLock &lock, const RequestId &id)
    -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U || !lock.valid()) {
        return std::unexpected{Error::denied};
    }
    const auto ledger = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const Descriptor parent{
        ::open("/var/lib/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const auto authority = PinnedClosingManagedAuthority::capture();
    if (!authority.has_value()) {
        return std::unexpected{authority.error()};
    }
    return publish_pending_recovery(parent.get(), *ledger, authority->observation());
}

auto archive_interrupted_authentication(const RequestId &id) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    auto outcomes = audited_terminal_outcomes();
    if (!outcomes.has_value()) {
        return std::unexpected{outcomes.error()};
    }
    const auto ledger = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto contents = audit_interrupted_archive_bytes(**outcomes, id, *ledger);
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    const Descriptor parent{
        ::open("/var/lib/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (parent.get() < 0 || ::fstat(parent.get(), &metadata) != 0 || metadata.st_uid != 0U ||
        (metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto authority = PinnedClosingManagedAuthority::capture();
    if (!authority.has_value()) {
        return std::unexpected{authority.error()};
    }
    const auto pending = verify_pending_recovery(parent.get(), *ledger, authority->observation());
    if (!pending.has_value()) {
        return std::unexpected{pending.error()};
    }
    if ((::mkdirat(parent.get(), interrupted_archive_directory, 0700U) != 0 && errno != EEXIST) ||
        ::fsync(parent.get()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor directory{::openat(parent.get(), interrupted_archive_directory,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    return publish_archive(directory.get(), id, *contents);
}

namespace {

struct InterruptedRetirementEvidence final {
    std::unique_ptr<OutcomeStore> outcome_lock;
    Descriptor state;
    Descriptor directory;
    InterruptedAuthenticationAudit ledger;
    MaintenanceAuthorityObservation replacement;
    std::string journal;
    std::string archive_sha256;
    std::string name;
    std::string contents;
};

[[nodiscard]] auto
capture_interrupted_retirement_evidence(const RequestId &id,
                                        const PinnedClosingManagedAuthority *const authority)
    -> Result<InterruptedRetirementEvidence> {
    auto replacement = authority == nullptr ? observe_maintenance_authority()
                                            : authority->observe_stock_replacement();
    auto outcomes = audited_terminal_outcomes();
    if (!replacement.has_value() || !outcomes.has_value()) {
        return std::unexpected{Error::denied};
    }
    Descriptor state{
        ::open("/var/lib/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat state_metadata{};
    if (state.get() < 0 || ::fstat(state.get(), &state_metadata) != 0 ||
        state_metadata.st_uid != 0U || (state_metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    Descriptor directory{::openat(state.get(), interrupted_archive_directory,
                                  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 || metadata.st_uid != 0U ||
        (metadata.st_mode & 07777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const std::string name = hex(Bytes{id.value.begin(), id.value.end()});
    constexpr std::size_t maximum_archive_bytes{1'048'576U};
    const auto archive =
        read_existing_recovery_record(directory.get(), name, maximum_archive_bytes);
    const auto outcome = (*outcomes)->audit_finished_for_lifecycle(id);
    if (!archive.has_value() || !outcome.has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto header = archive->find("\n\n");
    if (header == std::string::npos || archive->size() - (header + 2U) <= outcome->bytes.size()) {
        return std::unexpected{Error::denied};
    }
    const std::string_view payload = std::string_view{*archive}.substr(header + 2U);
    auto ledger = AuthenticationSettlementLedger::decode_archived_interrupted(
        id, payload.substr(0, payload.size() - outcome->bytes.size()));
    if (!ledger.has_value() ||
        !verify_interrupted_outcome_binding(ledger->evidence, *outcome).has_value() ||
        interrupted_archive_contents(*ledger, *outcome) != *archive) {
        return std::unexpected{Error::denied};
    }
    const auto boot = current_boot_identity();
    const auto epoch = current_profile_epoch();
    if (!boot.has_value() || boot->value != ledger->evidence.boot.value || !epoch.has_value() ||
        *epoch != ledger->evidence.profile_epoch || *epoch != ledger->evidence.policy_generation) {
        return std::unexpected{Error::denied};
    }
    constexpr std::size_t maximum_pending_bytes{4'096U};
    auto journal = read_existing_recovery_record(state.get(), interrupted_recovery_name,
                                                 maximum_pending_bytes);
    if (!journal.has_value()) {
        return std::unexpected{journal.error()};
    }
    if (authority != nullptr && checked_pending_recovery_contents(
                                    state.get(), *ledger, authority->observation()) != *journal) {
        return std::unexpected{Error::denied};
    }
    const auto journal_digest = authority_record_digest(*journal);
    const auto archive_digest = authority_record_digest(*archive);
    if (!journal_digest.has_value() || !archive_digest.has_value()) {
        return std::unexpected{Error::denied};
    }
    std::string contents =
        "OMARCHY-INTERRUPTED-AUTHORITY-RETIREMENT-V1\nrequest_id=" + name +
        "\npending_sha256=" + hex(*journal_digest) + "\narchive_sha256=" + hex(*archive_digest) +
        "\nreplacement_uid=" + std::to_string(replacement->process.uid) +
        "\nreplacement_pid=" + std::to_string(replacement->process.pid) +
        "\nreplacement_start=" + std::to_string(replacement->process.start_identity) +
        "\nreplacement_mount_namespace=" + std::to_string(replacement->mount_namespace) +
        "\nreplacement_bus_owner_hex=" + hex(replacement->system_bus_owner) + '\n';
    return InterruptedRetirementEvidence{
        .outcome_lock = std::move(*outcomes),
        .state = std::move(state),
        .directory = std::move(directory),
        .ledger = std::move(*ledger),
        .replacement = std::move(*replacement),
        .journal = std::move(*journal),
        .archive_sha256 = hex(*archive_digest),
        .name = "retired-" + name,
        .contents = std::move(contents),
    };
}

} // namespace

auto publish_interrupted_authority_retirement(const RequestId &id,
                                              const PinnedClosingManagedAuthority &authority)
    -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    auto proof = capture_interrupted_retirement_evidence(id, &authority);
    if (!proof.has_value()) {
        return std::unexpected{proof.error()};
    }
    const auto active = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    if (!active.has_value() || active->bytes != proof->ledger.bytes) {
        return std::unexpected{Error::denied};
    }
    return publish_recovery_record(proof->directory.get(), proof->name, proof->contents);
}

auto reconcile_interrupted_authentication(const RequestId &id) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto proof = capture_interrupted_retirement_evidence(id, nullptr);
    if (!proof.has_value() || !listener_is_absent().has_value() || !managed_cgroups_are_empty()) {
        return std::unexpected{Error::denied};
    }
    const auto receipt =
        verify_existing_recovery_record(proof->directory.get(), proof->name, proof->contents);
    if (!receipt.has_value()) {
        return std::unexpected{receipt.error()};
    }
    const std::string name = "journal-" + hex(Bytes{id.value.begin(), id.value.end()});
    const auto archived_journal =
        publish_recovery_record(proof->directory.get(), name, proof->journal);
    if (!archived_journal.has_value()) {
        return std::unexpected{archived_journal.error()};
    }
    const auto retired =
        AuthenticationSettlementLedger::retire_verified_interrupted(*lock, proof->ledger);
    if (!retired.has_value()) {
        return std::unexpected{retired.error()};
    }
    const auto &entry = proof->ledger.evidence;
    const auto settled = AuthenticationSettlementLedger::verify_settled(
        entry.boot, entry.profile_epoch, entry.policy_generation);
    const auto current = observe_maintenance_authority();
    const auto &replacement = proof->replacement;
    if (!settled.has_value() || !current.has_value() ||
        current->process.uid != replacement.process.uid ||
        current->process.pid != replacement.process.pid ||
        current->process.start_identity != replacement.process.start_identity ||
        current->mount_namespace != replacement.mount_namespace ||
        current->system_bus_owner != replacement.system_bus_owner ||
        !verify_existing_recovery_record(proof->state.get(), interrupted_recovery_name,
                                         proof->journal)
             .has_value()) {
        return std::unexpected{Error::denied};
    }
    if (::unlinkat(proof->state.get(), interrupted_recovery_name, 0) != 0 ||
        ::fsync(proof->state.get()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

namespace {

[[nodiscard]] auto recovery_transaction_guard() -> Result<Descriptor> {
    const auto directory = Descriptor{
        ::open("/run/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 || metadata.st_uid != 0U ||
        (metadata.st_mode & 07777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    Descriptor lock{::openat(directory.get(), "interrupted-recovery.lock",
                             O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600U)};
    if (lock.get() < 0 || ::fstat(lock.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 07777U) != 0600U ||
        ::flock(lock.get(), LOCK_EX | LOCK_NB) != 0) {
        return std::unexpected{Error::denied};
    }
    return lock;
}

[[nodiscard]] auto interrupted_services_are_cold(const ClosingManagedAuthorityObservation &old)
    -> bool {
    const auto digest = root_policy_sha256();
    return digest.has_value() && listener_is_absent().has_value() &&
           systemctl_main_pid(broker_unit) == 0 && systemctl_main_pid(seat_unit) == 0 &&
           managed_cgroups_are_empty() &&
           verify_owned_runtime_masks(old.boot, old.generation, old.generation, *digest)
               .has_value();
}

[[nodiscard]] auto teardown_intent_prefix(const RequestId &id, const std::string_view journal,
                                          const std::string_view archive_sha256)
    -> Result<std::string> {
    const auto digest = authority_record_digest(journal);
    if (!digest.has_value() || !lower_hex(archive_sha256, 32U)) {
        return std::unexpected{Error::denied};
    }
    return "OMARCHY-INTERRUPTED-AUTHORITY-TEARDOWN-V1\nrequest_id=" +
           hex(Bytes{id.value.begin(), id.value.end()}) + "\npending_sha256=" + hex(*digest) +
           "\narchive_sha256=" + std::string{archive_sha256} + '\n';
}

[[nodiscard]] auto
publish_interrupted_teardown_intent(const RequestId &id,
                                    const ClosingManagedAuthorityObservation &old) -> Result<void> {
    const auto ledger = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    auto outcomes = audited_terminal_outcomes();
    if (!ledger.has_value() || !outcomes.has_value()) {
        return std::unexpected{Error::denied};
    }
    const Descriptor state{
        ::open("/var/lib/omarchy-privilege", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const auto journal = checked_pending_recovery_contents(state.get(), *ledger, old);
    const auto archive = audit_interrupted_archive_bytes(**outcomes, id, *ledger);
    if (!journal.has_value() || !archive.has_value() ||
        !verify_existing_recovery_record(state.get(), interrupted_recovery_name, *journal)
             .has_value()) {
        return std::unexpected{Error::denied};
    }
    const Descriptor directory{::openat(state.get(), interrupted_archive_directory,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    const std::string name = hex(Bytes{id.value.begin(), id.value.end()});
    const auto hash = authority_record_digest(*archive);
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 || metadata.st_uid != 0U ||
        (metadata.st_mode & 07777U) != 0700U || !hash.has_value() ||
        !verify_existing_recovery_record(directory.get(), name, *archive).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto prefix = teardown_intent_prefix(id, *journal, hex(*hash));
    if (!prefix.has_value()) {
        return std::unexpected{prefix.error()};
    }
    const std::string contents = *prefix + "old_pid=" + std::to_string(old.process.pid) +
                                 "\nold_start=" + std::to_string(old.process.start_identity) +
                                 "\nold_bus_owner_hex=" + hex(old.system_bus_owner) + '\n';
    return publish_recovery_record(directory.get(), "teardown-" + name, contents);
}

[[nodiscard]] auto old_process_has_exited(const ProcessId pid, const ProcessStartIdentity start)
    -> bool {
    const long raw = ::syscall(SYS_pidfd_open, pid, 0U);
    if (raw < 0) {
        return errno == ESRCH;
    }
    if (raw > std::numeric_limits<int>::max()) {
        return false;
    }
    const Descriptor process{static_cast<int>(raw)};
    if (pidfd_is_dead(process.get())) {
        return true;
    }
    const auto current_start = process_start_identity(pid);
    return current_start.has_value() && *current_start != start;
}

[[nodiscard]] auto resume_interrupted_teardown(const RequestId &id) -> Result<void> {
    const auto proof = capture_interrupted_retirement_evidence(id, nullptr);
    if (!proof.has_value() || !listener_is_absent().has_value() || !managed_cgroups_are_empty() ||
        systemctl_main_pid(broker_unit) != 0 || systemctl_main_pid(seat_unit) != 0) {
        return std::unexpected{Error::denied};
    }
    const auto &entry = proof->ledger.evidence;
    const auto digest = root_policy_sha256();
    if (!digest.has_value() || !verify_owned_runtime_masks(entry.boot, entry.profile_epoch,
                                                           entry.policy_generation, *digest)
                                    .has_value()) {
        return std::unexpected{Error::denied};
    }
    const std::string name = hex(Bytes{id.value.begin(), id.value.end()});
    constexpr std::size_t maximum_intent_bytes{4'096U};
    const auto intent = read_existing_recovery_record(proof->directory.get(), "teardown-" + name,
                                                      maximum_intent_bytes);
    const auto prefix = teardown_intent_prefix(id, proof->journal, proof->archive_sha256);
    if (!intent.has_value() || !prefix.has_value() || !intent->starts_with(*prefix)) {
        return std::unexpected{Error::denied};
    }
    std::size_t cursor = prefix->size();
    const auto pid_text = read_ownership_value(*intent, cursor, "old_pid");
    const auto start_text = read_ownership_value(*intent, cursor, "old_start");
    const auto bus = read_ownership_value(*intent, cursor, "old_bus_owner_hex");
    const auto pid = pid_text.has_value() ? parse_u64(*pid_text) : std::nullopt;
    const auto start = start_text.has_value() ? parse_u64(*start_text) : std::nullopt;
    if (!pid.has_value() || std::cmp_greater(*pid, std::numeric_limits<ProcessId>::max()) ||
        !start.has_value() || !bus.has_value() || cursor != intent->size() ||
        bus->size() % 2U != 0U || !lower_hex(*bus, bus->size() / 2U) ||
        *bus == hex(proof->replacement.system_bus_owner) ||
        !old_process_has_exited(static_cast<ProcessId>(*pid), *start)) {
        return std::unexpected{Error::denied};
    }
    const auto active = AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(id);
    if (!active.has_value() || active->bytes != proof->ledger.bytes) {
        return std::unexpected{Error::denied};
    }
    return publish_recovery_record(proof->directory.get(), proof->name, proof->contents);
}

[[nodiscard]] auto interrupted_recovery_stage_failure(const std::string_view stage,
                                                      const Error error) -> Result<void> {
    emit_cold_diagnostic("OMARCHY_INTERRUPTED_RECOVERY stage=");
    emit_cold_diagnostic(stage);
    emit_cold_diagnostic("\n");
    return std::unexpected{error};
}

} // namespace

auto recover_interrupted_authentication(const RequestId &id) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto transaction = recovery_transaction_guard();
    if (!transaction.has_value()) {
        return interrupted_recovery_stage_failure("transaction-lock", transaction.error());
    }
    const auto resumed = reconcile_interrupted_authentication(id);
    if (resumed.has_value()) {
        return {};
    }
    const auto authority = PinnedClosingManagedAuthority::capture();
    if (!authority.has_value()) {
        {
            const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
            if (!lock.has_value() || !resume_interrupted_teardown(id).has_value()) {
                return interrupted_recovery_stage_failure("resume-teardown", Error::denied);
            }
        }
        const auto finished = reconcile_interrupted_authentication(id);
        return finished.has_value()
                   ? Result<void>{}
                   : interrupted_recovery_stage_failure("ledger-reconciliation", finished.error());
    }
    {
        const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
        if (!lock.has_value()) {
            return interrupted_recovery_stage_failure("lifecycle-lock", lock.error());
        }
        const auto pending = publish_pending_interrupted_authentication(*lock, id);
        if (!pending.has_value()) {
            return interrupted_recovery_stage_failure("pending-record", pending.error());
        }
    }
    const auto &old = authority->observation();
    if (!interrupted_services_are_cold(old)) {
        const auto retired = retire_interrupted_recovery_services(id);
        if (!retired.has_value()) {
            return interrupted_recovery_stage_failure("services", retired.error());
        }
    }
    if (!interrupted_services_are_cold(old)) {
        return interrupted_recovery_stage_failure("cold-runtime", Error::denied);
    }
    const auto archived = archive_interrupted_authentication(id);
    if (!archived.has_value()) {
        return interrupted_recovery_stage_failure("archive", archived.error());
    }
    if (!process_has_no_children(old.process.pid)) {
        return interrupted_recovery_stage_failure("authority-children", Error::denied);
    }
    {
        const auto lock = LifecycleWriteLock::acquire_for_interrupted_recovery();
        if (!lock.has_value() || !publish_interrupted_teardown_intent(id, old).has_value()) {
            return interrupted_recovery_stage_failure("teardown-intent", Error::denied);
        }
    }
    const auto teardown = authority->teardown_for_interrupted_recovery();
    if (!teardown.has_value()) {
        return interrupted_recovery_stage_failure("authority-teardown", teardown.error());
    }
    const auto proof = publish_interrupted_authority_retirement(id, *authority);
    if (!proof.has_value()) {
        return interrupted_recovery_stage_failure("retirement-receipt", proof.error());
    }
    const auto reconciled = reconcile_interrupted_authentication(id);
    return reconciled.has_value()
               ? Result<void>{}
               : interrupted_recovery_stage_failure("ledger-reconciliation", reconciled.error());
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_COLD_RUNTIME_TEST_HARNESS
auto LifecycleColdRuntimeTestAccess::cgroup_tree_contains_only(const std::filesystem::path &root,
                                                               const ProcessId leader) -> bool {
    return ::omarchy::privilege::cgroup_tree_contains_only(root, leader);
}

auto LifecycleColdRuntimeTestAccess::publish_pending_interrupted_authentication(
    const int directory, const InterruptedAuthenticationAudit &ledger,
    const ClosingManagedAuthorityObservation &authority) -> Result<void> {
    return publish_pending_recovery(directory, ledger, authority);
}

auto LifecycleColdRuntimeTestAccess::verify_pending_interrupted_authentication(
    const int directory, const InterruptedAuthenticationAudit &ledger,
    const ClosingManagedAuthorityObservation &authority) -> Result<void> {
    return verify_pending_recovery(directory, ledger, authority);
}

auto LifecycleColdRuntimeTestAccess::publish_interrupted_archive(const int directory,
                                                                 const RequestId &id,
                                                                 const std::string_view contents)
    -> Result<void> {
    return publish_archive(directory, id, contents);
}
#endif

HistoricalRuntimeMaskTransitionLock::HistoricalRuntimeMaskTransitionLock(
    const int descriptor) noexcept
    : descriptor_{descriptor} {}

HistoricalRuntimeMaskTransitionLock::HistoricalRuntimeMaskTransitionLock(
    HistoricalRuntimeMaskTransitionLock &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

auto HistoricalRuntimeMaskTransitionLock::operator=(
    HistoricalRuntimeMaskTransitionLock &&other) noexcept -> HistoricalRuntimeMaskTransitionLock & {
    if (this != &other) {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
}

HistoricalRuntimeMaskTransitionLock::~HistoricalRuntimeMaskTransitionLock() {
    if (descriptor_ >= 0) {
        (void)::close(descriptor_);
    }
}

auto acquire_historical_runtime_mask_transition_lock()
    -> Result<HistoricalRuntimeMaskTransitionLock> {
    if (::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const auto locked = lock_historical_transition_directory(directory.get(), metadata);
    return locked.has_value()
               ? Result<HistoricalRuntimeMaskTransitionLock>{HistoricalRuntimeMaskTransitionLock{
                     directory.release()}}
               : Result<HistoricalRuntimeMaskTransitionLock>{std::unexpected{locked.error()}};
}

auto retire_idle_lifecycle_broker(const LifecycleSettlementStatus &status) -> Result<void> {
    if (status.active_committed_jobs != 0U || !matching_modern_fence(status).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto policy_sha256 = root_policy_sha256();
    if (!policy_sha256.has_value()) {
        return std::unexpected{policy_sha256.error()};
    }
    if (!runtime_mask_is_absent(broker_unit) || !runtime_mask_is_absent(seat_unit)) {
        return reproves_paired_retirement(status, *policy_sha256);
    }
    const auto services = pin_modern_services(status);
    if (!services.has_value() ||
        !establish_paired_runtime_masks(status, *policy_sha256).has_value() ||
        !services_remain_pinned(status, *services)) {
        return std::unexpected{Error::denied};
    }
    return retire_pinned_modern_services(*services);
}

static auto emit_already_cold_runtime_diagnostics(const bool matching, const bool absent,
                                                  const bool outcomes_are_terminal,
                                                  const bool policy_digest_is_valid,
                                                  const bool masks, const bool cgroups_empty)
    -> void {
    if (!matching) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-fence\n");
    }
    if (!absent) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-listener\n");
    }
    if (!outcomes_are_terminal) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-outcomes\n");
    }
    if (!policy_digest_is_valid) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-policy-digest\n");
    }
    if (policy_digest_is_valid && !masks) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-masks\n");
    }
    if (!cgroups_empty) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-cgroups\n");
    }
}

auto prove_already_cold_modern_runtime() -> Result<void> {
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    if (!policy.has_value() || !epoch.has_value() || *epoch == 0U) {
        if (!policy.has_value()) {
            emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-policy\n");
        }
        if (!epoch.has_value() || (epoch.has_value() && *epoch == 0U)) {
            emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-epoch\n");
        }
        return std::unexpected{Error::denied};
    }
    const bool authority_is_valid = cold_authority_matches(policy->policy_generation());
    const bool policy_generation_is_valid =
        policy->policy_generation() != 0U && policy->policy_generation() <= *epoch;
    if (!authority_is_valid || !policy_generation_is_valid) {
        if (!authority_is_valid) {
            emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-maintenance\n");
        }
        if (!policy_generation_is_valid) {
            emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=cold-policy-generation\n");
        }
        return std::unexpected{Error::denied};
    }
    LifecycleSettlementStatus fence{};
    fence.boot = policy->boot_identity();
    fence.profile_epoch = *epoch;
    fence.policy_generation = policy->policy_generation();
    const bool matching = matching_modern_fence(fence).has_value();
    const bool absent = listener_is_absent().has_value();
    const auto outcomes = audited_terminal_outcomes();
    const bool outcomes_are_terminal = outcomes.has_value();
    const auto policy_sha256 = root_policy_sha256();
    const bool policy_digest_is_valid = policy_sha256.has_value();
    const bool masks = policy_digest_is_valid &&
                       verify_owned_runtime_masks(policy->boot_identity(), *epoch,
                                                  policy->policy_generation(), *policy_sha256)
                           .has_value();
    const bool cgroups_empty = managed_cgroups_are_empty();
    emit_already_cold_runtime_diagnostics(matching, absent, outcomes_are_terminal,
                                          policy_digest_is_valid, masks, cgroups_empty);
    return matching && absent && outcomes_are_terminal && masks && cgroups_empty
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto recover_completed_maintenance_runtime() -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U || !observe_maintenance_authority().has_value()) {
        return std::unexpected{Error::denied};
    }
    if (listener_is_absent().has_value()) {
        const auto lock = acquire_lifecycle_write_lock();
        if (!lock.has_value() || !observe_maintenance_authority().has_value()) {
            return std::unexpected{Error::denied};
        }
        return prove_already_cold_modern_runtime();
    }
    class ProductionOperations final : public CompletedMaintenanceOperations {
      public:
        auto verify_authority() -> Result<void> override {
            const auto observation = observe_maintenance_authority();
            return observation.has_value() ? Result<void>{}
                                           : Result<void>{std::unexpected{observation.error()}};
        }
        auto capture_status() -> Result<CompletedMaintenanceCapture> override {
            // The Broker may need the lifecycle lock while closing its scopes.
            // Capture closure first, then retain the lock through the final cold proof.
            const auto maintenance = request_root_maintenance_status();
            if (!maintenance.has_value()) {
                return std::unexpected{maintenance.error()};
            }
            if (maintenance->second.active_committed_jobs != 0U) {
                return std::unexpected{Error::denied};
            }
            auto lock = acquire_lifecycle_write_lock();
            if (!lock.has_value()) {
                return std::unexpected{lock.error()};
            }
            const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
            const auto epoch = current_profile_epoch();
            const auto boot = current_boot_identity();
            if (!policy.has_value() || !epoch.has_value() || !boot.has_value() ||
                policy->boot_identity().value != boot->value || policy->policy_generation() == 0U ||
                *epoch <= policy->policy_generation() ||
                !observe_maintenance_authority().has_value()) {
                return std::unexpected{Error::denied};
            }
            // Retirement is limited to already-settled historical authentication records.
            // Command outcomes remain under the original Broker's lock until pidfd retirement.
            const auto historical = AuthenticationSettlementLedger::retire_historical_settled(
                *lock, *boot, *epoch, policy->policy_generation());
            if (!historical.has_value()) {
                return std::unexpected{historical.error()};
            }
            const LifecycleSettlementStatus status{
                .boot = *boot,
                .profile_epoch = *epoch,
                .policy_generation = policy->policy_generation(),
                .active_committed_jobs = 0U,
                .broker = maintenance->first,
            };
            class RetainedLifecycleLock final : public CompletedMaintenanceLease {
              public:
                explicit RetainedLifecycleLock(LifecycleWriteLock value)
                    : lock_{std::move(value)} {}

              private:
                LifecycleWriteLock lock_;
            };
            return CompletedMaintenanceCapture{
                status,
                std::make_unique<RetainedLifecycleLock>(std::move(*lock)),
            };
        }
        auto retire(const LifecycleSettlementStatus &status) -> Result<void> override {
            return retire_idle_lifecycle_broker(status);
        }
        auto prove_cold() -> Result<void> override { return prove_already_cold_modern_runtime(); }
    } operations;
    return recover_completed_maintenance(operations);
}

auto record_runtime_mask_ownership(const std::string_view unit, const std::uint64_t device,
                                   const std::uint64_t inode, const BootIdentity &boot,
                                   const PolicyGeneration epoch,
                                   const PolicyGeneration policy_generation,
                                   const std::string_view policy_sha256) -> Result<void> {
    if (::geteuid() != 0U || (unit != broker_unit && unit != seat_unit) || device == 0U ||
        inode == 0U || boot.value.size() != 32U || epoch == 0U || policy_generation == 0U ||
        policy_generation > epoch || !lower_hex(policy_sha256, 32U)) {
        return std::unexpected{Error::denied};
    }
    const std::string role = unit == broker_unit ? "broker.ownership" : "seat.ownership";
    const std::filesystem::path ownership_directory{runtime_mask_ownership_root};
    const int root = ::open(ownership_directory.parent_path().c_str(),
                            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const int created =
        root >= 0 ? ::mkdirat(root, ownership_directory.filename().c_str(), 0700U) : -1;
    if (root < 0 || (created != 0 && errno != EEXIST) || (created == 0 && ::fsync(root) != 0)) {
        if (root >= 0) {
            (void)::close(root);
        }
        return std::unexpected{Error::unavailable};
    }
    const Descriptor parent{root};
    const int directory = ::openat(parent.get(), ownership_directory.filename().c_str(),
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    const Descriptor records{directory};
    struct stat metadata{};
    if (directory < 0 || ::fstat(directory, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0U || (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    std::string contents{
        "version=1\nunit=" + std::string{unit} + "\ndevice=" + std::to_string(device) +
            "\ninode=" + std::to_string(inode) + "\nepoch=" + std::to_string(epoch) +
            "\npolicy_generation=" + std::to_string(policy_generation) + "\nboot_sha256=" +
            hex(boot.value) + "\npolicy_sha256=" + std::string{policy_sha256} + "\n",
    };
    const int file = ::openat(directory, role.c_str(),
                              O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
    if (file < 0) {
        return std::unexpected{Error::denied};
    }
    const Descriptor output{file};
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count = ::write(file, contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    return ::fsync(file) == 0 && ::fsync(directory) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

namespace {

struct PreparedReleaseFence final {
    BootIdentity boot;
    PolicyGeneration epoch{};
};

struct ValidatedRuntimeMask final {
    std::string_view unit;
    std::string_view role;
};

enum class HistoricalReleaseAction {
    complete,
    remove_record,
    remove_mask_then_record,
};

[[nodiscard]] auto historical_release_action(const bool ownership_present, const bool mask_present)
    -> Result<HistoricalReleaseAction> {
    if (!ownership_present && mask_present) {
        return std::unexpected{Error::denied};
    }
    if (!ownership_present) {
        return HistoricalReleaseAction::complete;
    }
    return mask_present ? HistoricalReleaseAction::remove_mask_then_record
                        : HistoricalReleaseAction::remove_record;
}

[[nodiscard]] auto prepared_release_fence() -> Result<PreparedReleaseFence> {
    const auto prepared = load_prepared_instance();
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    const auto boot = current_boot_identity();
    if (!prepared.has_value() || !policy.has_value() || !epoch.has_value() || !boot.has_value() ||
        !verify_prepared_instance(*prepared).has_value() || *epoch == 0U ||
        policy->policy_generation() != *epoch || prepared->policy_generation() != *epoch ||
        policy->boot_identity().value != boot->value) {
        return std::unexpected{Error::denied};
    }
    return PreparedReleaseFence{.boot = *boot, .epoch = *epoch};
}

[[nodiscard]] auto no_owned_masks_are_present() -> bool {
    return runtime_mask_is_absent(broker_unit) && runtime_mask_is_absent(seat_unit);
}

[[nodiscard]] auto validate_owned_runtime_masks(const int ownership_directory,
                                                const PreparedReleaseFence &fence)
    -> Result<std::vector<ValidatedRuntimeMask>> {
    const std::array<ValidatedRuntimeMask, 2U> candidates{
        {
            {.unit = broker_unit, .role = "broker.ownership"},
            {.unit = seat_unit, .role = "seat.ownership"},
        },
    };
    std::vector<ValidatedRuntimeMask> validated;
    validated.reserve(candidates.size());
    for (const ValidatedRuntimeMask &candidate : candidates) {
        const auto ownership = read_runtime_mask_ownership(ownership_directory, candidate.role);
        if (!ownership.has_value()) {
            return std::unexpected{ownership.error()};
        }
        if (!ownership->has_value()) {
            if (!runtime_mask_is_absent(candidate.unit)) {
                return std::unexpected{Error::denied};
            }
            continue;
        }
        const auto mask = exact_runtime_mask(candidate.unit);
        if (!mask.has_value() || (*ownership)->unit != candidate.unit ||
            (*ownership)->boot_sha256 != hex(fence.boot.value) ||
            (*ownership)->epoch > fence.epoch || (*ownership)->policy_generation > fence.epoch ||
            mask->device != (*ownership)->device || mask->inode != (*ownership)->inode) {
            return std::unexpected{Error::denied};
        }
        validated.push_back(candidate);
    }
    return validated;
}

[[nodiscard]] auto
unlink_validated_runtime_masks(const int mask_directory, const int ownership_directory,
                               const std::vector<ValidatedRuntimeMask> &validated) -> Result<void> {
    for (const ValidatedRuntimeMask &candidate : validated) {
        if (::unlinkat(mask_directory, std::string{candidate.unit}.c_str(), 0) != 0 ||
            ::fsync(mask_directory) != 0 ||
            ::unlinkat(ownership_directory, std::string{candidate.role}.c_str(), 0) != 0 ||
            ::fsync(ownership_directory) != 0) {
            return std::unexpected{Error::unavailable};
        }
    }
    return {};
}

[[nodiscard]] auto release_historical_runtime_mask(
    const int mask_directory, const int ownership_directory, const std::string_view unit,
    const std::string_view role, const std::string_view ownership_sha256_value,
    const std::uint64_t expected_device, const std::uint64_t expected_inode) -> Result<void> {
    const auto ownership = read_runtime_mask_ownership(ownership_directory, role);
    const bool mask_absent = runtime_mask_is_absent(unit);
    if (!ownership.has_value()) {
        return std::unexpected{ownership.error()};
    }
    const auto action = historical_release_action(ownership->has_value(), !mask_absent);
    if (!action.has_value()) {
        return std::unexpected{action.error()};
    }
    if (*action == HistoricalReleaseAction::complete) {
        return {};
    }
    if (!ownership->has_value()) {
        return std::unexpected{Error::denied};
    }
    const RuntimeMaskOwnership &owned{**ownership};
    const auto record_digest = ownership_sha256(owned);
    if (!record_digest.has_value() || *record_digest != ownership_sha256_value ||
        owned.unit != unit) {
        return std::unexpected{Error::denied};
    }
    if (*action == HistoricalReleaseAction::remove_mask_then_record) {
        const auto mask = exact_runtime_mask(unit);
        if (!mask.has_value()) {
            return std::unexpected{mask.error()};
        }
        if (mask->device != expected_device || mask->inode != expected_inode) {
            return std::unexpected{Error::denied};
        }
        if (::unlinkat(mask_directory, std::string{unit}.c_str(), 0) != 0 ||
            ::fsync(mask_directory) != 0) {
            return std::unexpected{Error::unavailable};
        }
    }
    return ::unlinkat(ownership_directory, std::string{role}.c_str(), 0) == 0 &&
                   ::fsync(ownership_directory) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto
release_historical_runtime_masks(const int mask_directory, const int ownership_directory,
                                 const HistoricalRuntimeMaskTransition &transition)
    -> Result<void> {
    const auto broker = release_historical_runtime_mask(
        mask_directory, ownership_directory, broker_unit, "broker.ownership",
        transition.broker_ownership_sha256, transition.broker_mask_device,
        transition.broker_mask_inode);
    if (!broker.has_value()) {
        return std::unexpected{broker.error()};
    }
    return release_historical_runtime_mask(mask_directory, ownership_directory, seat_unit,
                                           "seat.ownership", transition.seat_ownership_sha256,
                                           transition.seat_mask_device, transition.seat_mask_inode);
}

} // namespace

auto verify_owned_runtime_masks(const BootIdentity &boot, const PolicyGeneration epoch,
                                const PolicyGeneration policy_generation,
                                const std::string_view policy_sha256) -> Result<void> {
    if (::geteuid() != 0U || boot.value.size() != 32U || epoch == 0U || policy_generation == 0U ||
        policy_generation > epoch || !lower_hex(policy_sha256, 32U)) {
        return std::unexpected{Error::denied};
    }
    const Descriptor ownership_directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    const Descriptor mask_directory{
        ::open(runtime_mask_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (ownership_directory.get() < 0 || mask_directory.get() < 0 ||
        ::fstat(ownership_directory.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0U || (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const std::array<ValidatedRuntimeMask, 2U> candidates{
        {
            {.unit = broker_unit, .role = "broker.ownership"},
            {.unit = seat_unit, .role = "seat.ownership"},
        },
    };
    for (const ValidatedRuntimeMask &candidate : candidates) {
        const auto ownership =
            read_runtime_mask_ownership(ownership_directory.get(), candidate.role);
        const auto mask = exact_runtime_mask(candidate.unit);
        if (!ownership.has_value() || !ownership->has_value() || !mask.has_value() ||
            (*ownership)->unit != candidate.unit || (*ownership)->boot_sha256 != hex(boot.value) ||
            (*ownership)->epoch > epoch || (*ownership)->policy_generation > policy_generation ||
            (*ownership)->policy_sha256 != policy_sha256 || mask->device != (*ownership)->device ||
            mask->inode != (*ownership)->inode) {
            return std::unexpected{Error::denied};
        }
    }
    return {};
}

static auto write_historical_runtime_mask_transition(const int directory,
                                                     const std::string_view contents)
    -> Result<void> {
    const int raw = ::openat(directory, historical_transition_name,
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
    if (raw < 0) {
        if (errno != EEXIST) {
            return std::unexpected{Error::unavailable};
        }
        const auto existing = read_historical_transition(directory);
        return existing.has_value() && transition_contents(*existing) == contents
                   ? Result<void>{}
                   : Result<void>{
                         std::unexpected{existing.has_value() ? Error::denied : existing.error()}};
    }
    const Descriptor file{raw};
    std::size_t offset{};
    while (offset < contents.size()) {
        const ssize_t count =
            ::write(file.get(), contents.data() + offset, contents.size() - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    return ::fsync(file.get()) == 0 && ::fsync(directory) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

auto publish_historical_runtime_mask_transition(
    const HistoricalRuntimeMaskTransitionBinding &binding,
    const HistoricalRuntimeMaskTransitionLock &lock) -> Result<void> {
    if (::geteuid() != 0U || lock.descriptor_ < 0 || !transition_binding_is_valid(binding)) {
        return std::unexpected{Error::denied};
    }
    struct stat metadata{};
    if (::fstat(lock.descriptor_, &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0U || (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const auto broker = read_runtime_mask_ownership(lock.descriptor_, "broker.ownership");
    const auto seat = read_runtime_mask_ownership(lock.descriptor_, "seat.ownership");
    const auto broker_mask = exact_runtime_mask(broker_unit);
    const auto seat_mask = exact_runtime_mask(seat_unit);
    if (!broker.has_value() || !broker->has_value() || !seat.has_value() || !seat->has_value() ||
        !broker_mask.has_value() || !seat_mask.has_value() || (*broker)->unit != broker_unit ||
        (*seat)->unit != seat_unit || (*broker)->boot_sha256 != binding.boot_sha256 ||
        (*seat)->boot_sha256 != binding.boot_sha256 ||
        (*broker)->policy_sha256 != binding.old_policy_sha256 ||
        (*seat)->policy_sha256 != binding.old_policy_sha256 ||
        (*broker)->epoch > binding.target_epoch || (*seat)->epoch > binding.target_epoch ||
        (*broker)->policy_generation > binding.target_policy_generation ||
        (*seat)->policy_generation > binding.target_policy_generation) {
        return std::unexpected{Error::denied};
    }
    const auto broker_record = ownership_sha256(**broker);
    const auto seat_record = ownership_sha256(**seat);
    if (!broker_record.has_value() || !seat_record.has_value()) {
        return std::unexpected{broker_record.has_value() ? seat_record.error()
                                                         : broker_record.error()};
    }
    const HistoricalRuntimeMaskTransition transition{
        .binding = binding,
        .broker_ownership_sha256 = *broker_record,
        .seat_ownership_sha256 = *seat_record,
        .broker_mask_device = broker_mask->device,
        .broker_mask_inode = broker_mask->inode,
        .seat_mask_device = seat_mask->device,
        .seat_mask_inode = seat_mask->inode,
    };
    return write_historical_runtime_mask_transition(lock.descriptor_,
                                                    transition_contents(transition));
}

auto publish_historical_runtime_mask_transition(
    const HistoricalRuntimeMaskTransitionBinding &binding) -> Result<void> {
    const auto lock = acquire_historical_runtime_mask_transition_lock();
    return lock.has_value() ? publish_historical_runtime_mask_transition(binding, *lock)
                            : Result<void>{std::unexpected{lock.error()}};
}

static auto historical_runtime_mask_records_match(const int directory,
                                                  const HistoricalRuntimeMaskTransition &transition,
                                                  const RootPolicy &policy,
                                                  const PolicyGeneration epoch) -> bool {
    const auto broker = read_runtime_mask_ownership(directory, "broker.ownership");
    const auto seat = read_runtime_mask_ownership(directory, "seat.ownership");
    const auto broker_mask = exact_runtime_mask(broker_unit);
    const auto seat_mask = exact_runtime_mask(seat_unit);
    const auto broker_record = broker.has_value() && broker->has_value()
                                   ? ownership_sha256(**broker)
                                   : Result<std::string>{std::unexpected{Error::denied}};
    const auto seat_record = seat.has_value() && seat->has_value()
                                 ? ownership_sha256(**seat)
                                 : Result<std::string>{std::unexpected{Error::denied}};
    const bool ownership_matches =
        broker.has_value() && broker->has_value() && seat.has_value() && seat->has_value() &&
        (*broker)->unit == broker_unit && (*seat)->unit == seat_unit &&
        (*broker)->boot_sha256 == transition.binding.boot_sha256 &&
        (*seat)->boot_sha256 == transition.binding.boot_sha256 &&
        (*broker)->policy_sha256 == transition.binding.old_policy_sha256 &&
        (*seat)->policy_sha256 == transition.binding.old_policy_sha256 &&
        (*broker)->epoch <= epoch && (*seat)->epoch <= epoch &&
        (*broker)->policy_generation <= policy.policy_generation() &&
        (*seat)->policy_generation <= policy.policy_generation();
    const bool records_match = broker_record.has_value() && seat_record.has_value() &&
                               *broker_record == transition.broker_ownership_sha256 &&
                               *seat_record == transition.seat_ownership_sha256;
    const bool masks_match = broker_mask.has_value() && seat_mask.has_value() &&
                             broker_mask->device == transition.broker_mask_device &&
                             broker_mask->inode == transition.broker_mask_inode &&
                             seat_mask->device == transition.seat_mask_device &&
                             seat_mask->inode == transition.seat_mask_inode;
    return ownership_matches && records_match && masks_match;
}

static auto make_lifecycle_settlement_fence(const RootPolicy &policy, const PolicyGeneration epoch)
    -> LifecycleSettlementStatus {
    LifecycleSettlementStatus fence{};
    fence.boot = policy.boot_identity();
    fence.profile_epoch = epoch;
    fence.policy_generation = policy.policy_generation();
    return fence;
}

static auto
emit_historical_target_diagnostics(const bool transition_is_present, const bool policy_is_present,
                                   const bool epoch_is_valid, const bool policy_sha256_is_present,
                                   const bool target_boot_matches, const bool target_epoch_matches,
                                   const bool target_generation_matches,
                                   const bool target_policy_matches) -> void {
    if (!transition_is_present) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-transition\n");
    }
    if (!policy_is_present) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-policy\n");
    }
    if (!epoch_is_valid) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-epoch\n");
    }
    if (!policy_sha256_is_present) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-policy-digest\n");
    }
    if (transition_is_present && !target_boot_matches) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-target-boot\n");
    }
    if (transition_is_present && !target_epoch_matches) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-target-epoch\n");
    }
    if (transition_is_present && !target_generation_matches) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-target-generation\n");
    }
    if (transition_is_present && !target_policy_matches) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-target-policy\n");
    }
}

static auto historical_transition_matches_current_target(
    const Result<HistoricalRuntimeMaskTransition> &transition, const Result<RootPolicy> &policy,
    const Result<PolicyGeneration> &epoch, const Result<std::string> &policy_sha256) -> bool {
    const bool epoch_is_valid = epoch.has_value() && *epoch != 0U;
    const bool target_boot_matches =
        transition.has_value() && policy.has_value() &&
        policy->boot_identity().value.size() == 32U &&
        hex(policy->boot_identity().value) == transition->binding.boot_sha256;
    const bool target_epoch_matches =
        transition.has_value() && epoch.has_value() && *epoch == transition->binding.target_epoch;
    const bool target_generation_matches =
        transition.has_value() && policy.has_value() &&
        policy->policy_generation() == transition->binding.target_policy_generation;
    const bool target_policy_matches = transition.has_value() && policy_sha256.has_value() &&
                                       *policy_sha256 == transition->binding.target_policy_sha256;
    emit_historical_target_diagnostics(transition.has_value(), policy.has_value(), epoch_is_valid,
                                       policy_sha256.has_value(), target_boot_matches,
                                       target_epoch_matches, target_generation_matches,
                                       target_policy_matches);
    return transition.has_value() && policy.has_value() && epoch_is_valid &&
           policy_sha256.has_value() && target_boot_matches && target_epoch_matches &&
           target_generation_matches && target_policy_matches;
}

auto prove_historical_runtime_mask_transition() -> Result<HistoricalRuntimeMaskTransition> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (::geteuid() != 0U || directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    auto transition = read_historical_transition(directory.get());
    const auto policy = RootPolicy::load_root_owned(std::filesystem::path{policy_path});
    const auto epoch = current_profile_epoch();
    const auto policy_sha256 = root_policy_sha256();
    if (!historical_transition_matches_current_target(transition, policy, epoch, policy_sha256)) {
        return std::unexpected{Error::denied};
    }
    const auto prepared = load_prepared_instance();
    const bool prepared_matches = prepared.has_value() &&
                                  verify_prepared_instance(*prepared).has_value() &&
                                  prepared->policy_generation() == policy->policy_generation();
    const auto maintenance =
        prepared_matches ? Result<MaintenanceAuthorityObservation>{std::unexpected{Error::denied}}
                         : observe_maintenance_authority();
    const bool authority_is_valid = prepared_matches || maintenance.has_value();
    const bool policy_generation_is_valid =
        policy->policy_generation() != 0U && policy->policy_generation() <= *epoch;
    if (!authority_is_valid) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-authority\n");
    }
    if (!policy_generation_is_valid) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-policy-generation\n");
    }
    if (!authority_is_valid || !policy_generation_is_valid) {
        return std::unexpected{Error::denied};
    }
    const LifecycleSettlementStatus fence = make_lifecycle_settlement_fence(*policy, *epoch);
    const bool records_match =
        historical_runtime_mask_records_match(directory.get(), *transition, *policy, *epoch);
    const auto outcomes = audited_terminal_outcomes();
    const bool matching = matching_modern_fence(fence).has_value();
    const bool listener_absent = listener_is_absent().has_value();
    const bool outcomes_are_terminal = outcomes.has_value();
    const bool cgroups_empty = managed_cgroups_are_empty();
    if (!matching) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-fence\n");
    }
    if (!listener_absent) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-listener\n");
    }
    if (!outcomes_are_terminal) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-outcomes\n");
    }
    if (!records_match) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-masks\n");
    }
    if (!cgroups_empty) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-cgroups\n");
    }
    return matching && listener_absent && outcomes_are_terminal && records_match && cgroups_empty
               ? Result<HistoricalRuntimeMaskTransition>{std::move(*transition)}
               : Result<HistoricalRuntimeMaskTransition>{std::unexpected{Error::denied}};
}

auto historical_runtime_mask_transition_is_present() -> Result<bool> {
    const auto lock = acquire_historical_runtime_mask_transition_lock();
    return lock.has_value() ? historical_runtime_mask_transition_is_present(*lock)
                            : Result<bool>{std::unexpected{lock.error()}};
}

auto historical_runtime_mask_transition_is_present(const HistoricalRuntimeMaskTransitionLock &lock)
    -> Result<bool> {
    struct stat metadata{};
    if (::geteuid() != 0U || lock.descriptor_ < 0 || ::fstat(lock.descriptor_, &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    return historical_transition_is_present(lock.descriptor_);
}

auto prove_reactivation_cold_runtime() -> Result<std::optional<HistoricalRuntimeMaskTransition>> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (::geteuid() != 0U || directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-directory\n");
        return std::unexpected{Error::denied};
    }
    const auto transition_present = historical_transition_is_present(directory.get());
    if (!transition_present.has_value()) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-presence\n");
        return std::unexpected{transition_present.error()};
    }
    if (*transition_present) {
        auto transition = prove_historical_runtime_mask_transition();
        return transition.has_value()
                   ? Result<std::optional<HistoricalRuntimeMaskTransition>>{std::optional{
                         std::move(*transition)}}
                   : Result<std::optional<HistoricalRuntimeMaskTransition>>{
                         std::unexpected{transition.error()}};
    }
    // The lifecycle lock is kept through the cold proof and the final race check. Nothing on
    // these paths acquires it again: the completed-maintenance recovery already runs the same
    // proof under it.
    std::optional<LifecycleWriteLock> reactivation_lock;
    const auto prepared = prepare_ownership_for_reactivation(directory.get(), reactivation_lock);
    if (!prepared.has_value()) {
        return std::unexpected{prepared.error()};
    }
    const auto current = prove_already_cold_modern_runtime();
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const auto remained_absent = historical_transition_is_present(directory.get());
    if (!remained_absent.has_value() || *remained_absent) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=historical-raced\n");
        return std::unexpected{remained_absent.has_value() ? Error::denied
                                                           : remained_absent.error()};
    }
    return std::optional<HistoricalRuntimeMaskTransition>{};
}

auto prove_reactivation_release_runtime()
    -> Result<std::optional<HistoricalRuntimeMaskTransition>> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (::geteuid() != 0U || directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=release-directory\n");
        return std::unexpected{Error::denied};
    }
    const auto transition_present = historical_transition_is_present(directory.get());
    if (!transition_present.has_value()) {
        emit_cold_diagnostic("OMARCHY_LIFECYCLE_COLD stage=release-presence\n");
        return std::unexpected{transition_present.error()};
    }
    if (!*transition_present) {
        return std::optional<HistoricalRuntimeMaskTransition>{};
    }
    auto transition = prove_historical_runtime_mask_transition_for_release();
    return transition.has_value()
               ? Result<std::optional<HistoricalRuntimeMaskTransition>>{std::optional{
                     std::move(*transition)}}
               : Result<std::optional<HistoricalRuntimeMaskTransition>>{
                     std::unexpected{transition.error()}};
}

auto prove_historical_runtime_mask_transition_for_release()
    -> Result<HistoricalRuntimeMaskTransition> {
    const Descriptor directory{
        ::open(runtime_mask_ownership_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (::geteuid() != 0U || directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
        (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    auto transition = read_historical_transition(directory.get());
    const auto fence = prepared_release_fence();
    if (!transition.has_value() || !fence.has_value() ||
        !transition_matches_current_target(*transition).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto release = read_historical_release(directory.get());
    const auto digest = transition_sha256(*transition);
    if (!release.has_value() || !digest.has_value()) {
        return std::unexpected{release.has_value() ? digest.error() : release.error()};
    }
    if (release->has_value()) {
        return **release == *digest
                   ? Result<HistoricalRuntimeMaskTransition>{std::move(*transition)}
                   : Result<HistoricalRuntimeMaskTransition>{std::unexpected{Error::denied}};
    }
    const auto cold = prove_historical_runtime_mask_transition();
    return cold.has_value() && transition_contents(*cold) == transition_contents(*transition)
               ? Result<HistoricalRuntimeMaskTransition>{std::move(*transition)}
               : Result<HistoricalRuntimeMaskTransition>{
                     std::unexpected{cold.has_value() ? Error::denied : cold.error()}};
}

static auto release_current_runtime_masks(const int mask_directory, const int ownership_directory,
                                          const PreparedReleaseFence &fence) -> Result<void> {
    const auto release = read_historical_release(ownership_directory);
    if (!release.has_value()) {
        return std::unexpected{release.error()};
    }
    if (release->has_value()) {
        const auto orphaned = historical_release_is_orphaned(ownership_directory);
        if (!orphaned.has_value()) {
            return std::unexpected{orphaned.error()};
        }
        if (!*orphaned) {
            return std::unexpected{Error::denied};
        }
        return ::unlinkat(ownership_directory, historical_release_name, 0) == 0 &&
                       ::fsync(ownership_directory) == 0
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }
    const auto validated = validate_owned_runtime_masks(ownership_directory, fence);
    const auto remained_absent = historical_transition_is_present(ownership_directory);
    if (!validated.has_value() || !remained_absent.has_value() || *remained_absent) {
        return std::unexpected{
            !validated.has_value()
                ? validated.error()
                : (!remained_absent.has_value() ? remained_absent.error() : Error::denied)};
    }
    return unlink_validated_runtime_masks(mask_directory, ownership_directory, *validated);
}

static auto release_historical_runtime_masks_after_proof(
    const int mask_directory, const int ownership_directory,
    const HistoricalRuntimeMaskTransition &historical_transition) -> Result<void> {
    const auto transition = prove_historical_runtime_mask_transition_for_release();
    if (!transition.has_value()) {
        return std::unexpected{transition.error()};
    }
    const auto verified = historical_release_transition_matches(historical_transition, *transition);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto current = read_historical_transition(ownership_directory);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const auto current_verified =
        historical_release_transition_matches(historical_transition, *current);
    if (!current_verified.has_value()) {
        return std::unexpected{current_verified.error()};
    }
    const auto journal = record_historical_release(ownership_directory, *current);
    if (!journal.has_value()) {
        return std::unexpected{journal.error()};
    }
    const auto released =
        release_historical_runtime_masks(mask_directory, ownership_directory, *current);
    if (!released.has_value()) {
        return std::unexpected{released.error()};
    }
    if (::unlinkat(ownership_directory, historical_transition_name, 0) != 0 ||
        ::fsync(ownership_directory) != 0 ||
        ::unlinkat(ownership_directory, historical_release_name, 0) != 0 ||
        ::fsync(ownership_directory) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

auto release_owned_runtime_masks(
    const std::optional<HistoricalRuntimeMaskTransition> &historical_transition) -> Result<void> {
    if (::getuid() != 0U || ::geteuid() != 0U) {
        return std::unexpected{Error::denied};
    }
    const auto fence = prepared_release_fence();
    if (!fence.has_value()) {
        return std::unexpected{fence.error()};
    }
    const std::filesystem::path ownership_path{runtime_mask_ownership_root};
    const Descriptor ownership_directory{
        ::open(ownership_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat directory_metadata{};
    if (ownership_directory.get() < 0 && errno == ENOENT) {
        return !historical_transition.has_value() && no_owned_masks_are_present()
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
    }
    if (ownership_directory.get() < 0 ||
        ::fstat(ownership_directory.get(), &directory_metadata) != 0 ||
        !S_ISDIR(directory_metadata.st_mode) || directory_metadata.st_uid != 0U ||
        (directory_metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    const auto locked =
        lock_historical_transition_directory(ownership_directory.get(), directory_metadata);
    if (!locked.has_value()) {
        return std::unexpected{locked.error()};
    }
    const Descriptor mask_directory{
        ::open(runtime_mask_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (mask_directory.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto transition_present = historical_transition_is_present(ownership_directory.get());
    if (!transition_present.has_value()) {
        return std::unexpected{transition_present.error()};
    }
    if (*transition_present != historical_transition.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!*transition_present) {
        return release_current_runtime_masks(mask_directory.get(), ownership_directory.get(),
                                             *fence);
    }
    if (!historical_transition.has_value()) {
        return std::unexpected{Error::denied};
    }
    return release_historical_runtime_masks_after_proof(
        mask_directory.get(), ownership_directory.get(), *historical_transition);
}

#ifdef OMARCHY_PRIVILEGE_LIFECYCLE_COLD_RUNTIME_TEST_HARNESS
auto LifecycleColdRuntimeTestAccess::retire(const LifecycleSettlementStatus &status,
                                            LifecycleColdRuntimeTestBackend &backend)
    -> Result<void> {
    return retire_with_backend(status, backend);
}

auto LifecycleColdRuntimeTestAccess::recover_completed(const LifecycleSettlementStatus &status,
                                                       LifecycleColdRuntimeTestBackend &backend)
    -> Result<void> {
    class ScriptedOperations final : public CompletedMaintenanceOperations {
      public:
        ScriptedOperations(const LifecycleSettlementStatus &value,
                           LifecycleColdRuntimeTestBackend &script)
            : status_{value}, backend_{script} {}
        auto verify_authority() -> Result<void> override {
            return backend_.maintenance_authority_matches
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::denied}};
        }
        auto capture_status() -> Result<CompletedMaintenanceCapture> override {
            ++backend_.maintenance_status_calls;
            if (!backend_.maintenance_status_matches) {
                return std::unexpected{Error::denied};
            }
            class ScriptedLease final : public CompletedMaintenanceLease {
              public:
                explicit ScriptedLease(LifecycleColdRuntimeTestBackend &script) : backend_{script} {
                    backend_.recovery_lock_held = true;
                }
                ~ScriptedLease() override { backend_.recovery_lock_held = false; }
                ScriptedLease(const ScriptedLease &) = delete;
                auto operator=(const ScriptedLease &) -> ScriptedLease & = delete;
                ScriptedLease(ScriptedLease &&) = delete;
                auto operator=(ScriptedLease &&) -> ScriptedLease & = delete;

              private:
                LifecycleColdRuntimeTestBackend &backend_;
            };
            return CompletedMaintenanceCapture{status_, std::make_unique<ScriptedLease>(backend_)};
        }
        auto retire(const LifecycleSettlementStatus &value) -> Result<void> override {
            ++backend_.retirement_lock_checks;
            if (!backend_.recovery_lock_held) {
                return std::unexpected{Error::denied};
            }
            return retire_with_backend(value, backend_);
        }
        auto prove_cold() -> Result<void> override {
            ++backend_.cold_proof_calls;
            ++backend_.cold_lock_checks;
            return backend_.recovery_lock_held && backend_.listener_absent && backend_.cgroups_empty
                       ? Result<void>{}
                       : Result<void>{std::unexpected{Error::denied}};
        }

      private:
        const LifecycleSettlementStatus &status_;
        LifecycleColdRuntimeTestBackend &backend_;
    } operations{status, backend};
    return recover_completed_maintenance(operations);
}

auto LifecycleColdRuntimeTestAccess::establish_fresh_boot(const LifecycleSettlementStatus &status,
                                                          LifecycleColdRuntimeTestBackend &backend)
    -> Result<void> {
    ScriptedFreshBootOperations operations{status, backend};
    return omarchy::privilege::establish_fresh_boot(operations);
}

auto LifecycleColdRuntimeTestAccess::rerecord_ownership(const LifecycleSettlementStatus &status,
                                                        LifecycleColdRuntimeTestBackend &backend)
    -> Result<void> {
    ScriptedRerecordOperations operations{status, backend};
    return rerecord_ownership_for_current_policy(operations);
}

auto LifecycleColdRuntimeTestAccess::classify_recorded_binding(
    const LifecycleRecordedBindingProbe &probe) -> LifecycleRecordedBindingForTest {
    const std::optional<RuntimeMaskOwnership> record =
        probe.record_present ? std::optional<RuntimeMaskOwnership>{RuntimeMaskOwnership{
                                   .unit = probe.record_unit,
                                   .device = probe.record_device,
                                   .inode = probe.record_inode,
                                   .boot_sha256 = probe.record_boot_sha256,
                                   .epoch = probe.record_epoch,
                                   .policy_generation = probe.record_generation,
                                   .policy_sha256 = probe.record_policy_sha256,
                               }}
                             : std::nullopt;
    const Result<RuntimeMaskIdentity> mask =
        probe.mask_present ? Result<RuntimeMaskIdentity>{RuntimeMaskIdentity{
                                 .device = probe.mask_device,
                                 .inode = probe.mask_inode,
                             }}
                           : Result<RuntimeMaskIdentity>{std::unexpected{Error::denied}};
    switch (classify_recorded_mask(
        {
            .unit = probe.unit,
            .boot_sha256 = probe.current_boot_sha256,
            .epoch = probe.epoch,
            .policy_generation = probe.generation,
            .policy_sha256 = probe.current_policy_sha256,
        },
        record, mask)) {
    case RecordedBinding::current:
        return LifecycleRecordedBindingForTest::current;
    case RecordedBinding::rebindable:
        return LifecycleRecordedBindingForTest::rebindable;
    case RecordedBinding::foreign:
        break;
    }
    return LifecycleRecordedBindingForTest::foreign;
}

auto LifecycleColdRuntimeTestAccess::rewrite_runtime_mask_record(
    const std::string_view directory_path, const std::string_view role,
    const LifecycleRecordedBindingProbe &record) -> Result<void> {
    const Descriptor directory{::open(std::string{directory_path}.c_str(),
                                      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    return directory.get() < 0 ? Result<void>{std::unexpected{Error::unavailable}}
                               : omarchy::privilege::rewrite_runtime_mask_record(
                                     directory.get(), role,
                                     RuntimeMaskOwnership{
                                         .unit = record.record_unit,
                                         .device = record.record_device,
                                         .inode = record.record_inode,
                                         .boot_sha256 = record.record_boot_sha256,
                                         .epoch = record.record_epoch,
                                         .policy_generation = record.record_generation,
                                         .policy_sha256 = record.record_policy_sha256,
                                     });
}

auto LifecycleColdRuntimeTestAccess::combine_recorded_bindings(
    const LifecycleRecordedBindingForTest broker, const LifecycleRecordedBindingForTest seat)
    -> LifecycleRecordedBindingForTest {
    const auto convert = [](const LifecycleRecordedBindingForTest value) {
        switch (value) {
        case LifecycleRecordedBindingForTest::current:
            return RecordedBinding::current;
        case LifecycleRecordedBindingForTest::rebindable:
            return RecordedBinding::rebindable;
        case LifecycleRecordedBindingForTest::foreign:
            break;
        }
        return RecordedBinding::foreign;
    };
    switch (omarchy::privilege::combine_recorded_bindings(convert(broker), convert(seat))) {
    case RecordedBinding::current:
        return LifecycleRecordedBindingForTest::current;
    case RecordedBinding::rebindable:
        return LifecycleRecordedBindingForTest::rebindable;
    case RecordedBinding::foreign:
        break;
    }
    return LifecycleRecordedBindingForTest::foreign;
}

auto LifecycleColdRuntimeTestAccess::fresh_boot_ownership_directory_is_clean(
    const std::string_view path) -> bool {
    return omarchy::privilege::fresh_boot_ownership_directory_is_clean(std::string{path}.c_str());
}

auto LifecycleColdRuntimeTestAccess::historical_release_state_is_safe(const bool ownership_present,
                                                                      const bool mask_present)
    -> bool {
    return historical_release_action(ownership_present, mask_present).has_value();
}

auto LifecycleColdRuntimeTestAccess::historical_transition_is_present(const int directory)
    -> Result<bool> {
    return omarchy::privilege::historical_transition_is_present(directory);
}

auto LifecycleColdRuntimeTestAccess::historical_release_transition_matches(
    const HistoricalRuntimeMaskTransition &verified, const HistoricalRuntimeMaskTransition &current)
    -> bool {
    return omarchy::privilege::historical_release_transition_matches(verified, current).has_value();
}

auto LifecycleColdRuntimeTestAccess::lock_historical_transition_directory(
    const int directory, const struct stat &expected) -> Result<void> {
    return omarchy::privilege::lock_historical_transition_directory(directory, expected);
}

#endif

} // namespace omarchy::privilege
