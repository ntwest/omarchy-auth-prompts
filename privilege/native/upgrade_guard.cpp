#include "upgrade_guard.hpp"
#include "activation_transaction.hpp"
#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "broker.hpp"
#include "closed_status_client.hpp"
#include "current_policy_witness.hpp"
#include "lifecycle_cold_runtime.hpp"
#include "lifecycle_lock.hpp"
#include "lifecycle_settlement_client.hpp"
#include "lifecycle_settlement_wire.hpp"
#include "policy_image.hpp"
#include "types.hpp"
#include "upgrade_legacy_runtime.hpp"
#include "upgrade_publication.hpp"
#include "upgrade_records.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <optional>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

#include <linux/magic.h>

namespace omarchy::privilege {
namespace {

constexpr std::string_view staging_root{"/var/lib/omarchy-privilege-staging/upgrades"};
constexpr std::string_view plan_name{"plan"};
constexpr std::string_view inventory_name{"inventory"};
constexpr std::string_view compatibility_root{"/var/lib/omarchy-privilege/upgrades/compatibility"};
constexpr std::size_t maximum_compatibility_companion_bytes{std::size_t{1024U} * 1024U};
constexpr std::size_t maximum_live_artifact_bytes{std::size_t{128U} * 1024U * 1024U};

// Diagnostics are fixed labels only; they never include policy or key data.
auto emit_close_diagnostic(const std::string_view message) noexcept -> void {
    static_cast<void>(std::fwrite(message.data(), sizeof(char), message.size(), stderr));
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

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = replacement;
    }

    int descriptor_;
};

struct RetainedAuthority final {
    ProcessIdentity process;
    Bytes system_bus_owner;
    Descriptor pidfd;
    Descriptor mount_namespace;
};

[[nodiscard]] auto plan_has_no_owned_authority(const UpgradePlan &plan) -> bool {
    return plan.old_authority_pid == 0 && plan.old_authority_start == 0U &&
           plan.old_authority_bus_owner == "-" && plan.old_authority_namespace_device == 0U &&
           plan.old_authority_namespace_inode == 0U;
}

[[nodiscard]] auto no_owned_stock_authority_matches(const UpgradePlan &plan,
                                                    const ProcessId authority_pid,
                                                    const std::vector<ProcessId> &cgroup_members)
    -> bool {
    return plan_has_no_owned_authority(plan) && authority_pid > 0 && cgroup_members.size() == 1U &&
           cgroup_members.front() == authority_pid;
}

[[nodiscard]] auto bus_owner_bytes(const std::string_view owner) -> Bytes {
    Bytes bytes;
    bytes.reserve(owner.size());
    for (const char character : owner) {
        // INVARIANT: D-Bus unique-name bytes are ASCII and therefore fit in unsigned char.
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(character)));
    }
    return bytes;
}

[[nodiscard]] auto machine_name(const UpgradeMachine machine) -> std::string_view {
    return machine == UpgradeMachine::main ? "main" : "laptop";
}

[[nodiscard]] auto root_owned_directory(const std::filesystem::path &path) -> Result<Descriptor> {
    if (::geteuid() != 0 || !path.is_absolute() || path != path.lexically_normal()) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const std::filesystem::path &component : path.relative_path()) {
        if (component.empty() || component == "." || component == "..") {
            return std::unexpected{Error::invalid_input};
        }
        Descriptor next{::openat(current.get(), component.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat metadata{};
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0U || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    return current;
}

[[nodiscard]] auto
read_private_regular(const int directory, const std::string_view name,
                     const std::size_t maximum_bytes = maximum_upgrade_record_bytes)
    -> Result<std::string> {
    const Descriptor file{::openat(directory, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0777U) != 0600U ||
        metadata.st_size < 1 || std::cmp_greater(metadata.st_size, maximum_bytes)) {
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
    return contents;
}

[[nodiscard]] auto lower_hex(const std::string_view value) -> bool {
    return value.size() == 64U && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto read_root_regular(const int directory, const std::string_view name,
                                     const std::size_t maximum_bytes) -> Result<std::string> {
    const Descriptor file{::openat(directory, std::string{name}.c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0U || metadata.st_nlink != 1U || (metadata.st_mode & 0022U) != 0U ||
        metadata.st_size < 1 || std::cmp_greater(metadata.st_size, maximum_bytes)) {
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
    return contents;
}

[[nodiscard]] auto root_regular_matches(const std::filesystem::path &path,
                                        const std::string_view expected) -> bool {
    if (!lower_hex(expected) || path.filename().empty()) {
        return false;
    }
    const auto parent = root_owned_directory(path.parent_path());
    const auto contents = parent.has_value()
                              ? read_root_regular(parent->get(), path.filename().string(),
                                                  maximum_live_artifact_bytes)
                              : Result<std::string>{std::unexpected{parent.error()}};
    return contents.has_value() && sha256_hex(*contents) == expected;
}

constexpr std::size_t maximum_image_bytes{std::size_t{64U} * 1024U * 1024U};

[[nodiscard]] auto safe_image_metadata(const struct stat &metadata) -> bool {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == 0U && (metadata.st_mode & 0022U) == 0U &&
           metadata.st_nlink > 0U && metadata.st_size > 0 &&
           std::cmp_less_equal(metadata.st_size, maximum_image_bytes);
}

[[nodiscard]] auto immutable_image_matches(const std::filesystem::path &path,
                                           const std::string_view expected) -> bool {
    if (!lower_hex(expected) || path.filename().empty()) {
        return false;
    }
    const auto parent = root_owned_directory(path.parent_path());
    if (!parent.has_value()) {
        return false;
    }
    const Descriptor file{::openat(parent->get(), path.filename().c_str(),
                                   O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 || !safe_image_metadata(before)) {
        return false;
    }
    // Only the kernel fs-verity measurement authorizes immutable image aliases.
    const auto measurement = measure_profile_image(path);
    struct stat after{};
    struct stat named{};
    if (!measurement.has_value() || ::fstat(file.get(), &after) != 0 ||
        ::fstatat(parent->get(), path.filename().c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        !safe_image_metadata(after) || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_nlink != after.st_nlink || named.st_dev != after.st_dev ||
        named.st_ino != after.st_ino || named.st_nlink != after.st_nlink ||
        measurement->device != after.st_dev || measurement->inode != after.st_ino ||
        measurement->verity_digest.size() != 32U || measurement->digest.size() != 32U) {
        return false;
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string digest;
    for (const std::byte value : measurement->digest) {
        const auto byte = std::to_integer<unsigned int>(value);
        digest.push_back(digits[byte >> 4U]);
        digest.push_back(digits[byte & 15U]);
    }
    return digest == expected;
}

[[nodiscard]] auto process_start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "stat";
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    std::array<char, 4097U> contents{};
    const ssize_t count =
        file.get() < 0 ? -1 : ::read(file.get(), contents.data(), contents.size() - 1U);
    const std::string_view status{contents.data(),
                                  count > 0 ? static_cast<std::size_t>(count) : 0U};
    const std::size_t close = status.rfind(')');
    if (count <= 0 || close == std::string_view::npos || close + 2U >= status.size()) {
        return std::unexpected{Error::denied};
    }
    std::string_view fields = status.substr(close + 2U);
    for (std::size_t field{}; field < 19U; ++field) {
        const std::size_t separator = fields.find(' ');
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        fields.remove_prefix(separator + 1U);
    }
    const std::size_t separator = fields.find(' ');
    if (separator == std::string_view::npos) {
        return std::unexpected{Error::denied};
    }
    ProcessStartIdentity start{};
    const std::string token{fields.substr(0U, separator)};
    const auto [end, error] = std::from_chars(token.c_str(), token.c_str() + token.size(), start);
    return error == std::errc{} && end == token.c_str() + token.size() && start != 0U
               ? Result<ProcessStartIdentity>{start}
               : Result<ProcessStartIdentity>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto
namespace_matches_expected(const Descriptor &mount_namespace,
                           const NamespaceIdentity expected_inode,
                           const std::optional<NamespaceIdentity> expected_device) -> bool {
    struct stat identity{};
    return mount_namespace.get() >= 0 && expected_inode != 0U &&
           ::fstat(mount_namespace.get(), &identity) == 0 &&
           static_cast<NamespaceIdentity>(identity.st_ino) == expected_inode &&
           (!expected_device.has_value() ||
            static_cast<NamespaceIdentity>(identity.st_dev) == *expected_device);
}

[[nodiscard]] auto
retain_authority(const ProcessIdentity &expected, const NamespaceIdentity expected_namespace_inode,
                 const std::optional<NamespaceIdentity> expected_namespace_device,
                 Bytes system_bus_owner) -> Result<RetainedAuthority> {
    if (expected.pid <= 0 || expected.start_identity == 0U) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-input\n");
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path namespace_path =
        std::filesystem::path{"/proc"} / std::to_string(expected.pid) / "ns/mnt";
    Descriptor mount_namespace{::open(namespace_path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (mount_namespace.get() < 0) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-namespace-open\n");
        return std::unexpected{Error::unavailable};
    }
    if (!namespace_matches_expected(mount_namespace, expected_namespace_inode,
                                    expected_namespace_device)) {
        emit_close_diagnostic(
            "OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-namespace-initial\n");
        return std::unexpected{Error::denied};
    }
    const long raw = ::syscall(SYS_pidfd_open, expected.pid, 0U);
    if (raw < 0 || raw > std::numeric_limits<int>::max()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-pidfd\n");
        return std::unexpected{Error::unavailable};
    }
    Descriptor pidfd{static_cast<int>(raw)};
    pollfd pending{.fd = pidfd.get(), .events = POLLIN, .revents = 0};
    struct stat current_namespace{};
    const auto start = process_start_identity(expected.pid);
    if (::poll(&pending, 1U, 0) != 0) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-pidfd-live\n");
        return std::unexpected{Error::denied};
    }
    if (!start.has_value() || *start != expected.start_identity) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-start\n");
        return std::unexpected{Error::denied};
    }
    if (!namespace_matches_expected(mount_namespace, expected_namespace_inode,
                                    expected_namespace_device)) {
        emit_close_diagnostic(
            "OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-namespace-retained\n");
        return std::unexpected{Error::denied};
    }
    if (::stat(namespace_path.c_str(), &current_namespace) != 0) {
        emit_close_diagnostic(
            "OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-namespace-current\n");
        return std::unexpected{Error::denied};
    }
    // INVARIANT: the observed namespace inode is nonnegative and represented by NamespaceIdentity.
    if (static_cast<NamespaceIdentity>(current_namespace.st_ino) != expected_namespace_inode ||
        (expected_namespace_device.has_value() &&
         static_cast<NamespaceIdentity>(current_namespace.st_dev) != *expected_namespace_device)) {
        emit_close_diagnostic(
            "OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-namespace-current\n");
        return std::unexpected{Error::denied};
    }
    return RetainedAuthority{
        .process = expected,
        .system_bus_owner = std::move(system_bus_owner),
        .pidfd = std::move(pidfd),
        .mount_namespace = std::move(mount_namespace),
    };
}

[[nodiscard]] auto authority_is_retired(const RetainedAuthority &authority) -> bool {
    pollfd pending{.fd = authority.pidfd.get(), .events = POLLIN, .revents = 0};
    return authority.pidfd.get() >= 0 && authority.mount_namespace.get() >= 0 &&
           ::poll(&pending, 1U, 0) == 1 &&
           (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U;
}

[[nodiscard]] auto
replacement_reuses_retained_namespace(const MaintenanceAuthorityObservation &replacement,
                                      const RetainedAuthority &old) -> Result<bool> {
    const std::filesystem::path namespace_path =
        std::filesystem::path{"/proc"} / std::to_string(replacement.process.pid) / "ns/mnt";
    const Descriptor namespace_descriptor{::open(namespace_path.c_str(), O_RDONLY | O_CLOEXEC)};
    struct stat replacement_identity{};
    struct stat retained_identity{};
    const auto start = process_start_identity(replacement.process.pid);
    if (namespace_descriptor.get() < 0 ||
        ::fstat(namespace_descriptor.get(), &replacement_identity) != 0 ||
        ::fstat(old.mount_namespace.get(), &retained_identity) != 0 || !start.has_value() ||
        *start != replacement.process.start_identity) {
        return std::unexpected{Error::denied};
    }
    return replacement_identity.st_dev == retained_identity.st_dev &&
           replacement_identity.st_ino == retained_identity.st_ino;
}

struct PolkitCgroupCapture final {
    std::vector<ProcessId> members;
    std::vector<Descriptor> pidfds;
};

[[nodiscard]] auto polkit_systemd_property(const std::string &property) -> Result<std::string> {
    if (property != "ControlGroup" && property != "KillMode") {
        return std::unexpected{Error::invalid_input};
    }
    std::array<int, 2U> pipe{};
    if (::pipe2(pipe.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        static_cast<void>(::close(pipe[0U]));
        static_cast<void>(::close(pipe[1U]));
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        static_cast<void>(::dup2(pipe[1U], STDOUT_FILENO));
        static_cast<void>(::close(pipe[0U]));
        static_cast<void>(::close(pipe[1U]));
        ::execl("/usr/bin/systemctl", "systemctl", "show", "--property", property.c_str(),
                "--value", "polkit.service", nullptr);
        _exit(127);
    }
    const Descriptor output{pipe[0U]};
    static_cast<void>(::close(pipe[1U]));
    std::array<char, 513U> bytes{};
    const ssize_t count = ::read(output.get(), bytes.data(), bytes.size() - 1U);
    int status{};
    if (count <= 1 || std::cmp_equal(count, bytes.size() - 1U) ||
        ::waitpid(child, &status, 0) != child || status != 0 ||
        bytes[static_cast<std::size_t>(count) - 1U] != '\n') {
        return std::unexpected{Error::denied};
    }
    return std::string{bytes.data(), static_cast<std::size_t>(count) - 1U};
}

[[nodiscard]] auto capture_polkit_cgroup() -> Result<PolkitCgroupCapture> {
    const auto kill_mode = polkit_systemd_property("KillMode");
    const auto control_group = polkit_systemd_property("ControlGroup");
    if (!kill_mode.has_value() || !control_group.has_value() || *kill_mode != "control-group" ||
        !control_group->starts_with('/') || control_group->contains("..")) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path path =
        std::filesystem::path{"/sys/fs/cgroup"} / control_group->substr(1U);
    const Descriptor members{
        ::open((path / "cgroup.procs").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    struct statfs filesystem{};
    std::array<char, 4097U> bytes{};
    const ssize_t count =
        members.get() < 0 ? -1 : ::read(members.get(), bytes.data(), bytes.size() - 1U);
    if (members.get() < 0 || ::fstatfs(members.get(), &filesystem) != 0 ||
        filesystem.f_type != CGROUP2_SUPER_MAGIC || count <= 0 ||
        std::cmp_equal(count, bytes.size() - 1U)) {
        return std::unexpected{Error::denied};
    }
    PolkitCgroupCapture capture{};
    std::string_view remaining{bytes.data(), static_cast<std::size_t>(count)};
    while (!remaining.empty()) {
        const std::size_t end = remaining.find('\n');
        if (end == std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        const std::string token{remaining.substr(0U, end)};
        ProcessId pid{};
        const auto [parsed, error] =
            std::from_chars(token.c_str(), token.c_str() + token.size(), pid);
        const long raw = error == std::errc{} && end != std::string_view::npos && pid > 0
                             ? ::syscall(SYS_pidfd_open, pid, 0U)
                             : -1;
        if (parsed != token.c_str() + token.size() || raw < 0 ||
            raw > std::numeric_limits<int>::max() || !process_start_identity(pid).has_value()) {
            return std::unexpected{Error::denied};
        }
        capture.members.push_back(pid);
        capture.pidfds.emplace_back(static_cast<int>(raw));
        remaining.remove_prefix(end + 1U);
    }
    return capture;
}

[[nodiscard]] auto captured_members_are_dead(const PolkitCgroupCapture &capture) -> bool {
    return std::ranges::all_of(capture.pidfds, [](const Descriptor &pidfd) {
        pollfd pending{.fd = pidfd.get(), .events = POLLIN, .revents = 0};
        return ::poll(&pending, 1U, 0) == 1 && (static_cast<unsigned int>(pending.revents) &
                                                static_cast<unsigned int>(POLLIN)) != 0U;
    });
}

[[nodiscard]] auto request_shape_is_valid(const UpgradeGuardRequest &request) -> bool {
    return lower_hex(request.candidate_sha256) && lower_hex(request.plan_sha256);
}

[[nodiscard]] auto boot_hash(const BootIdentity &boot) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string encoded;
    encoded.reserve(boot.value.size() * 2U);
    for (const std::byte value : boot.value) {
        const auto byte = std::to_integer<unsigned int>(value);
        encoded.push_back(digits[byte >> 4U]);
        encoded.push_back(digits[byte & 0x0fU]);
    }
    return encoded;
}

struct GuardContext final {
    RootPolicy policy;
    PolicyGeneration epoch{};
    std::string boot_sha256;
};

[[nodiscard]] auto current_context(const UpgradePlan &plan, const bool must_be_old_epoch = true)
    -> Result<GuardContext> {
    auto policy = RootPolicy::load_root_owned(
        std::filesystem::path{"/etc/omarchy-privilege/root-policy-v1.json"});
    const auto epoch = current_profile_epoch();
    if (!policy.has_value() || !epoch.has_value() || *epoch == 0U ||
        (must_be_old_epoch && *epoch != plan.old_epoch) ||
        (!must_be_old_epoch && (*epoch < plan.old_epoch || *epoch > plan.target_generation)) ||
        policy->policy_generation() == 0U || policy->policy_generation() > *epoch ||
        boot_hash(policy->boot_identity()) != plan.boot_sha256 ||
        (must_be_old_epoch &&
         (!root_regular_matches("/etc/omarchy-privilege/root-policy-v1.json",
                                plan.old_policy_sha256) ||
          !root_regular_matches("/etc/omarchy-privilege/public-enrollment-v2.json",
                                plan.old_public_sha256) ||
          !immutable_image_matches("/var/lib/omarchy-privilege/policy/profile.squashfs",
                                   plan.old_profile_sha256)))) {
        return std::unexpected{Error::denied};
    }
    return GuardContext{
        .policy = std::move(*policy),
        .epoch = *epoch,
        .boot_sha256 = plan.boot_sha256,
    };
}

[[nodiscard]] auto inventory_is_current(const int directory, const UpgradePlan &plan)
    -> Result<void> {
    const auto encoded = read_private_regular(directory, inventory_name);
    const auto inventory = encoded.has_value()
                               ? parse_legacy_inventory(*encoded)
                               : Result<LegacyInventory>{std::unexpected{encoded.error()}};
    if (!inventory.has_value() || sha256_hex(*encoded) != plan.legacy_inventory_sha256) {
        return std::unexpected{Error::denied};
    }
    for (const LegacyArtifact &artifact : inventory->artifacts) {
        struct stat metadata{};
        if (!artifact.present) {
            if (::lstat(artifact.path.c_str(), &metadata) == 0 || errno != ENOENT) {
                return std::unexpected{Error::denied};
            }
            continue;
        }
        const Descriptor file{
            ::open(artifact.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
        if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
            metadata.st_uid != artifact.uid || metadata.st_gid != artifact.gid ||
            metadata.st_nlink != 1U || metadata.st_size < 0 ||
            std::cmp_greater(metadata.st_size, maximum_live_artifact_bytes)) {
            return std::unexpected{Error::denied};
        }
        const auto mode = (metadata.st_mode & 0777U);
        char mode_text[5U]{};
        mode_text[0U] = '0';
        mode_text[1U] = static_cast<char>('0' + ((mode >> 6U) & 7U));
        mode_text[2U] = static_cast<char>('0' + ((mode >> 3U) & 7U));
        mode_text[3U] = static_cast<char>('0' + (mode & 7U));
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
        struct stat after{};
        if (::fstat(file.get(), &after) != 0 || metadata.st_dev != after.st_dev ||
            metadata.st_ino != after.st_ino || metadata.st_size != after.st_size ||
            metadata.st_mtim.tv_sec != after.st_mtim.tv_sec ||
            metadata.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
            artifact.mode != std::string_view{mode_text, 4U} ||
            sha256_hex(contents) != artifact.sha256) {
            return std::unexpected{Error::denied};
        }
    }
    return {};
}

[[nodiscard]] auto target_artifact_matches(const int directory, const UpgradePlan &plan,
                                           const std::string_view role,
                                           const std::string_view expected) -> bool {
    if (role == "policy_image") {
        const auto encoded = encode_upgrade_plan(plan);
        if (!encoded.has_value()) {
            return false;
        }
        const std::filesystem::path image = std::filesystem::path{staging_root} /
                                            std::string{machine_name(plan.machine)} /
                                            sha256_hex(*encoded) / "target/policy_image";
        return immutable_image_matches(image, expected);
    }
    const auto contents =
        read_private_regular(directory, role, maximum_compatibility_companion_bytes);
    return contents.has_value() && sha256_hex(*contents) == expected;
}

[[nodiscard]] auto staged_target_inputs_are_verified(const int directory, const UpgradePlan &plan)
    -> bool {
    const Descriptor target_directory{
        ::openat(directory, "target", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (target_directory.get() < 0 || ::fstat(target_directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U || (metadata.st_mode & 0022U) != 0U) {
        return false;
    }
    const auto manifest = read_private_regular(target_directory.get(), "target-manifest.json");
    if (!manifest.has_value() || sha256_hex(*manifest) != plan.target_manifest_sha256) {
        return false;
    }
    constexpr std::array<std::string_view, 8U> roles{
        "administrator_enrollment",
        "policy_enrollment",
        "policy_image",
        "policy_manifest",
        "policy_review",
        "public_enrollment",
        "root_policy",
        "seat_inbox_configuration",
    };
    std::size_t offset{};
    const auto line = [&](const std::string_view prefix) -> std::optional<std::string_view> {
        const std::size_t end = manifest->find('\n', offset);
        if (end == std::string::npos || manifest->substr(offset, prefix.size()) != prefix) {
            return std::nullopt;
        }
        const std::string_view value{*manifest};
        const auto result = value.substr(offset + prefix.size(), end - offset - prefix.size());
        offset = end + 1U;
        return result;
    };
    const auto version = line("version=");
    const auto machine = line("machine=");
    const auto generation = line("target_generation=");
    if (!version.has_value() || *version != "1" || !machine.has_value() ||
        *machine != machine_name(plan.machine) || !generation.has_value() ||
        *generation != std::to_string(plan.target_generation)) {
        return false;
    }
    for (const std::string_view role : roles) {
        const auto artifact = line("artifact=");
        constexpr std::size_t digest_offset{1U};
        if (!artifact.has_value() || !artifact->starts_with(role) ||
            artifact->size() != role.size() + 65U || (*artifact)[role.size()] != '|' ||
            !lower_hex(artifact->substr(role.size() + digest_offset))) {
            return false;
        }
        if (!target_artifact_matches(target_directory.get(), plan, role,
                                     artifact->substr(role.size() + digest_offset))) {
            return false;
        }
    }
    const auto release = line("user_release=");
    const auto release_manifest = line("user_release_manifest_sha256=");
    return release.has_value() && release_manifest.has_value() && lower_hex(*release_manifest) &&
           release->size() >= 7U && release->size() <= 40U &&
           std::ranges::all_of(*release,
                               [](const char character) {
                                   return (character >= '0' && character <= '9') ||
                                          (character >= 'a' && character <= 'f');
                               }) &&
           offset == manifest->size();
}

[[nodiscard]] auto compatibility_approval_is_valid(const UpgradePlan &plan) -> bool {
    const std::filesystem::path directory{compatibility_root};
    const auto root = root_owned_directory(directory);
    const auto record =
        root.has_value()
            ? read_private_regular(root->get(), plan.legacy_inventory_sha256 + ".profile")
            : Result<std::string>{std::unexpected{root.error()}};
    if (!record.has_value()) {
        return false;
    }
    constexpr std::array<std::string_view, 4U> keys{
        "version",
        "inventory_sha256",
        "fixture_sha256",
        "guest_report_sha256",
    };
    std::array<std::string_view, 5U> values{};
    std::size_t offset{};
    for (std::size_t index{}; index < keys.size(); ++index) {
        const std::string prefix{std::string{keys[index]} + "="};
        const std::size_t end = record->find('\n', offset);
        if (end == std::string::npos || record->substr(offset, prefix.size()) != prefix) {
            return false;
        }
        values[index] =
            std::string_view{*record}.substr(offset + prefix.size(), end - offset - prefix.size());
        offset = end + 1U;
    }
    constexpr std::string_view candidate_prefix{"candidate_sha256="};
    const std::size_t candidate_end = record->find('\n', offset);
    if (candidate_end == std::string::npos || candidate_end + 1U != record->size() ||
        record->substr(offset, candidate_prefix.size()) != candidate_prefix) {
        return false;
    }
    values.back() = std::string_view{*record}.substr(
        offset + candidate_prefix.size(), candidate_end - offset - candidate_prefix.size());
    if (values[0U] != "1" || values[1U] != plan.legacy_inventory_sha256 || !lower_hex(values[2U]) ||
        !lower_hex(values[3U]) || values[4U] != plan.candidate_sha256) {
        return false;
    }
    const auto fixtures = root_owned_directory(directory / "fixtures");
    const auto reports = root_owned_directory(directory / "reports");
    const auto fixture =
        fixtures.has_value()
            ? read_private_regular(fixtures->get(), std::string{values[2U]} + ".manifest",
                                   maximum_compatibility_companion_bytes)
            : Result<std::string>{std::unexpected{fixtures.error()}};
    const auto report =
        reports.has_value()
            ? read_private_regular(reports->get(), std::string{values[3U]} + ".json",
                                   maximum_compatibility_companion_bytes)
            : Result<std::string>{std::unexpected{reports.error()}};
    return fixture.has_value() && report.has_value() && sha256_hex(*fixture) == values[2U] &&
           sha256_hex(*report) == values[3U];
}

[[nodiscard]] auto build_guard_receipt(const UpgradeGuardRequest &, const UpgradePlan &,
                                       std::string_view, std::uint64_t, std::uint64_t,
                                       PolicyGeneration, GuardProofKind, GuardReconciliation,
                                       std::string_view) -> GuardReceipt;

[[nodiscard]] auto publish_receipt(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                   const GuardContext &context, const GuardProofKind proof,
                                   const GuardReconciliation reconciliation,
                                   const std::string_view evidence) -> Result<GuardReceipt> {
    GuardReceipt receipt =
        build_guard_receipt(request, plan, context.boot_sha256, context.epoch, context.epoch,
                            context.policy.policy_generation(), proof, reconciliation, evidence);
    const auto encoded = encode_guard_receipt(receipt);
    const auto published = encoded.has_value()
                               ? publish_upgrade_receipt(request.plan_sha256, request.operation,
                                                         context.epoch, evidence, *encoded)
                               : Result<std::string>{std::unexpected{encoded.error()}};
    return published.has_value() ? Result<GuardReceipt>{std::move(receipt)}
                                 : Result<GuardReceipt>{std::unexpected{published.error()}};
}

[[nodiscard]] auto
build_guard_receipt(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                    const std::string_view boot_sha256, const std::uint64_t before_epoch,
                    const std::uint64_t after_epoch, const PolicyGeneration policy_generation,
                    const GuardProofKind proof, const GuardReconciliation reconciliation,
                    const std::string_view evidence) -> GuardReceipt {
    GuardReceipt receipt{};
    receipt.operation = request.operation;
    receipt.machine = request.machine;
    receipt.plan_sha256 = request.plan_sha256;
    receipt.candidate_sha256 = request.candidate_sha256;
    receipt.nonce = plan.nonce;
    receipt.boot_sha256 = boot_sha256;
    receipt.before_epoch = before_epoch;
    receipt.after_epoch = after_epoch;
    receipt.policy_generation = policy_generation;
    receipt.proof_kind = proof;
    receipt.reconciliation = reconciliation;
    receipt.evidence_sha256 = sha256_hex(evidence);
    return receipt;
}

[[nodiscard]] auto native_publication_directory(const std::string_view plan_sha256)
    -> std::filesystem::path {
    return std::filesystem::path{"/var/lib/omarchy-privilege/upgrades"} / std::string{plan_sha256} /
           "native";
}

[[nodiscard]] auto receipt_bindings_match(const GuardReceipt &receipt, const UpgradePlan &plan,
                                          const UpgradeGuardRequest &request,
                                          const GuardOperation operation, const std::uint64_t epoch)
    -> bool {
    return receipt.operation == operation && receipt.machine == request.machine &&
           receipt.plan_sha256 == request.plan_sha256 &&
           receipt.candidate_sha256 == request.candidate_sha256 && receipt.nonce == plan.nonce &&
           receipt.boot_sha256 == plan.boot_sha256 && receipt.after_epoch == epoch &&
           receipt.active_committed_jobs == 0U;
}

[[nodiscard]] auto published_receipt(const UpgradePlan &plan, const UpgradeGuardRequest &request,
                                     const GuardOperation operation,
                                     const std::uint64_t after_epoch) -> Result<GuardReceipt> {
    const auto current =
        root_owned_directory(native_publication_directory(request.plan_sha256) / "current");
    const std::string slot = operation == GuardOperation::advance
                                 ? "advance-" + std::to_string(after_epoch)
                                 : std::string{operation == GuardOperation::close    ? "close"
                                               : operation == GuardOperation::cold   ? "cold"
                                               : operation == GuardOperation::retire ? "retire"
                                                                                     : ""};
    const auto pointer = current.has_value()
                             ? read_private_regular(current->get(), slot)
                             : Result<std::string>{std::unexpected{current.error()}};
    constexpr std::string_view prefix{"receipt_sha256="};
    if (!pointer.has_value() || !pointer->starts_with(prefix) || pointer->size() != 80U ||
        pointer->back() != '\n' || !lower_hex(pointer->substr(prefix.size(), 64U))) {
        return std::unexpected{Error::denied};
    }
    const std::string receipt_hash = pointer->substr(prefix.size(), 64U);
    const auto receipts =
        root_owned_directory(native_publication_directory(request.plan_sha256) / "receipts");
    const auto encoded = receipts.has_value()
                             ? read_private_regular(receipts->get(), receipt_hash + ".receipt")
                             : Result<std::string>{std::unexpected{receipts.error()}};
    const auto receipt = encoded.has_value()
                             ? parse_guard_receipt(*encoded)
                             : Result<GuardReceipt>{std::unexpected{encoded.error()}};
    if (!receipt.has_value() || sha256_hex(*encoded) != receipt_hash ||
        !receipt_bindings_match(*receipt, plan, request, operation, after_epoch)) {
        return std::unexpected{Error::denied};
    }
    return receipt;
}

[[nodiscard]] auto published_evidence(const UpgradeGuardRequest &request,
                                      const GuardReceipt &receipt) -> Result<std::string> {
    const auto evidence =
        root_owned_directory(native_publication_directory(request.plan_sha256) / "evidence");
    const auto contents =
        evidence.has_value()
            ? read_private_regular(evidence->get(), receipt.evidence_sha256 + ".evidence",
                                   maximum_compatibility_companion_bytes)
            : Result<std::string>{std::unexpected{evidence.error()}};
    if (!contents.has_value() || sha256_hex(*contents) != receipt.evidence_sha256) {
        return std::unexpected{Error::denied};
    }
    return contents;
}

[[nodiscard]] auto advance_retirement_evidence(const std::uint64_t before,
                                               const std::uint64_t after) -> std::string {
    return "kind=epoch_transition\nbefore_epoch=" + std::to_string(before) +
           "\nafter_epoch=" + std::to_string(after) + "\nold_authority_pidfd_dead=1\n";
}

struct PublishedGuardRecords final {
    const UpgradePlan &plan;
    const UpgradeGuardRequest &request;
    [[nodiscard]] auto receipt(const GuardOperation operation, const std::uint64_t epoch) const
        -> Result<GuardReceipt> {
        return published_receipt(plan, request, operation, epoch);
    }
    [[nodiscard]] auto evidence(const GuardReceipt &receipt) const -> Result<std::string> {
        return published_evidence(request, receipt);
    }
};

template <typename Records>
[[nodiscard]] auto verify_advance_chain(const UpgradePlan &plan, const std::uint64_t through_epoch,
                                        Records &records) -> Result<void> {
    if (through_epoch < plan.old_epoch || through_epoch > plan.target_generation ||
        through_epoch - plan.old_epoch > 16U) {
        return std::unexpected{Error::denied};
    }
    for (std::uint64_t epoch = plan.old_epoch + 1U; epoch <= through_epoch; ++epoch) {
        const auto receipt = records.receipt(GuardOperation::advance, epoch);
        if (!receipt.has_value() || receipt->proof_kind != GuardProofKind::epoch_transition ||
            receipt->before_epoch != epoch - 1U || receipt->policy_generation == 0U ||
            receipt->policy_generation > epoch) {
            return std::unexpected{Error::denied};
        }
        const auto evidence = records.evidence(*receipt);
        if (!evidence.has_value() || *evidence != advance_retirement_evidence(epoch - 1U, epoch)) {
            return std::unexpected{Error::denied};
        }
    }
    return {};
}

[[nodiscard]] auto verified_advance_chain(const UpgradePlan &plan,
                                          const UpgradeGuardRequest &request,
                                          const std::uint64_t through_epoch) -> Result<void> {
    PublishedGuardRecords records{plan, request};
    return verify_advance_chain(plan, through_epoch, records);
}

[[nodiscard]] auto verified_close_receipt(const UpgradePlan &plan,
                                          const UpgradeGuardRequest &request)
    -> Result<GuardReceipt> {
    const auto receipt = published_receipt(plan, request, GuardOperation::close, plan.old_epoch);
    if (!receipt.has_value() ||
        (receipt->proof_kind != GuardProofKind::modern_settlement &&
         receipt->proof_kind != GuardProofKind::legacy_closure) ||
        receipt->before_epoch != plan.old_epoch || receipt->policy_generation == 0U ||
        receipt->policy_generation > plan.old_epoch) {
        return std::unexpected{Error::denied};
    }
    return receipt;
}

[[nodiscard]] auto write_pending_step(const UpgradeGuardRequest &request,
                                      const GuardContext &context) -> Result<void> {
    if (context.epoch == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected{Error::denied};
    }
    const auto native = root_owned_directory(native_publication_directory(request.plan_sha256));
    if (!native.has_value()) {
        return std::unexpected{native.error()};
    }
    const std::string name{"pending-step-" + std::to_string(context.epoch + 1U)};
    const std::string contents{
        "version=1\nplan_sha256=" + request.plan_sha256 +
            "\nbefore_epoch=" + std::to_string(context.epoch) +
            "\nafter_epoch=" + std::to_string(context.epoch + 1U) + "\n",
    };
    const int raw = ::openat(native->get(), name.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600U);
    if (raw < 0) {
        const auto previous = read_private_regular(native->get(), name);
        return previous.has_value() && *previous == contents
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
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
    return ::fchmod(file.get(), 0600U) == 0 && ::fsync(file.get()) == 0 &&
                   ::fsync(native->get()) == 0
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::unavailable}};
}

[[nodiscard]] auto close_runtime(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                 const GuardContext &context) -> Result<GuardReceipt> {
    const auto persisted = persist_maintenance_for_upgrade_closure();
    if (!persisted.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=persist-maintenance\n");
        return std::unexpected{persisted.error()};
    }
    const auto status = request_lifecycle_settlement(LifecycleSettlementOperation::quiesce);
    if (status.has_value()) {
        if (status->active_committed_jobs != 0U ||
            status->boot.value != context.policy.boot_identity().value ||
            status->profile_epoch != context.epoch ||
            status->policy_generation != context.policy.policy_generation() ||
            !retire_idle_lifecycle_broker(*status).has_value()) {
            emit_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=modern-settlement\n");
            return std::unexpected{Error::denied};
        }
        return publish_receipt(request, plan, context, GuardProofKind::modern_settlement,
                               GuardReconciliation::not_applicable,
                               "kind=modern_settlement\nactive_committed_jobs=0\n");
    }
    if (!compatibility_approval_is_valid(plan)) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=compatibility-approval\n");
        return std::unexpected{Error::denied};
    }
    auto closure = close_legacy_runtime(plan, request.plan_sha256);
    if (!closure.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD close_stage=legacy-closure\n");
        return std::unexpected{closure.error()};
    }
    const auto evidence = closure->encode(plan, request.plan_sha256);
    return evidence.has_value()
               ? publish_receipt(request, plan, context, GuardProofKind::legacy_closure,
                                 GuardReconciliation::not_applicable, *evidence)
               : Result<GuardReceipt>{std::unexpected{evidence.error()}};
}

struct TargetDocumentDigests final {
    std::string root_policy;
    std::string public_enrollment;
    std::string profile_image;
};

[[nodiscard]] auto target_documents_from_manifest(const UpgradePlan &plan,
                                                  const std::string &manifest)
    -> Result<TargetDocumentDigests> {
    if (sha256_hex(manifest) != plan.target_manifest_sha256) {
        return std::unexpected{Error::denied};
    }
    const auto digest = [&](const std::string_view role) -> Result<std::string> {
        const std::string prefix{"\nartifact=" + std::string{role} + "|"};
        const auto offset = manifest.find(prefix);
        if (offset == std::string::npos) {
            return std::unexpected{Error::denied};
        }
        const auto value = manifest.substr(offset + prefix.size(), 64U);
        return lower_hex(value) ? Result<std::string>{value}
                                : Result<std::string>{std::unexpected{Error::denied}};
    };
    const auto policy = digest("root_policy");
    const auto enrollment = digest("public_enrollment");
    const auto image = digest("policy_image");
    if (!policy.has_value() || !enrollment.has_value() || !image.has_value()) {
        return std::unexpected{Error::denied};
    }
    return TargetDocumentDigests{*policy, *enrollment, *image};
}

// This validates the immutable, root-owned staged target. It deliberately does not inspect the
// live root policy: COLD and RETIRE publish their transition before policy-transition installs it.
[[nodiscard]] auto verified_staged_target_documents(const UpgradePlan &plan,
                                                    const UpgradeGuardRequest &request)
    -> Result<TargetDocumentDigests> {
    const auto directory =
        root_owned_directory(std::filesystem::path{staging_root} /
                             std::string{machine_name(plan.machine)} / request.plan_sha256);
    if (!directory.has_value() || !staged_target_inputs_are_verified(directory->get(), plan)) {
        return std::unexpected{Error::denied};
    }
    const auto target = root_owned_directory(std::filesystem::path{staging_root} /
                                             std::string{machine_name(plan.machine)} /
                                             request.plan_sha256 / "target");
    const auto manifest = target.has_value()
                              ? read_private_regular(target->get(), "target-manifest.json")
                              : Result<std::string>{std::unexpected{target.error()}};
    if (!manifest.has_value() || sha256_hex(*manifest) != plan.target_manifest_sha256) {
        return std::unexpected{Error::denied};
    }
    return target_documents_from_manifest(plan, *manifest);
}

[[nodiscard]] auto historical_transition_producer_phase_matches(
    const UpgradePlan &plan, const std::string_view boot_sha256, const PolicyGeneration epoch,
    const PolicyGeneration policy_generation, const PolicyGeneration close_policy_generation,
    const bool old_documents) -> bool {
    return boot_sha256 == plan.boot_sha256 && epoch == plan.target_generation &&
           close_policy_generation != 0U && close_policy_generation <= plan.old_epoch &&
           policy_generation == close_policy_generation && old_documents;
}

auto emit_historical_mask_transition_binding_diagnostics(
    const bool close_is_present, const bool chain_is_valid, const bool completed_is_present,
    const bool evidence_is_present, const bool target_is_present, const bool encoded_is_present,
    const bool completed_encoded_is_present, const bool close_proof_matches,
    const bool completed_proof_matches, const bool receipt_selector_matches,
    const bool evidence_digest_matches, const bool boot_matches, const bool epoch_matches,
    const bool close_policy_generation_matches, const bool old_documents) -> void {
    if (!close_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-close\n");
    }
    if (!chain_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-chain\n");
    }
    if (!completed_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-completed\n");
    }
    if (!evidence_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-evidence\n");
    }
    if (!target_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-staged-target\n");
    }
    if (!encoded_is_present || !completed_encoded_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-receipt-encoding\n");
    }
    if (!close_proof_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-close-proof\n");
    }
    if (!completed_proof_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-completed-proof\n");
    }
    if (!receipt_selector_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-receipt-selector\n");
    }
    if (!evidence_digest_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-evidence-digest\n");
    }
    if (!boot_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-boot\n");
    }
    if (!epoch_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-epoch\n");
    }
    if (!close_policy_generation_matches) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-close-policy-generation\n");
    }
    if (!old_documents) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=transition-old-documents\n");
    }
}

[[nodiscard]] auto historical_mask_transition_binding(
    const UpgradeGuardRequest &request, const UpgradePlan &plan, const GuardContext &context,
    const HistoricalRuntimeMaskTransitionKind kind, const GuardReceipt &published)
    -> Result<HistoricalRuntimeMaskTransitionBinding> {
    const auto close = verified_close_receipt(plan, request);
    const auto chain = verified_advance_chain(plan, request, plan.target_generation);
    const GuardOperation operation = kind == HistoricalRuntimeMaskTransitionKind::cold
                                         ? GuardOperation::cold
                                         : GuardOperation::retire;
    const auto completed = published_receipt(plan, request, operation, plan.target_generation);
    const auto evidence = completed.has_value()
                              ? published_evidence(request, *completed)
                              : Result<std::string>{std::unexpected{completed.error()}};
    const auto target = verified_staged_target_documents(plan, request);
    const auto encoded = encode_guard_receipt(published);
    const auto completed_encoded = completed.has_value()
                                       ? encode_guard_receipt(*completed)
                                       : Result<std::string>{std::unexpected{completed.error()}};
    const GuardProofKind expected_close = kind == HistoricalRuntimeMaskTransitionKind::cold
                                              ? GuardProofKind::legacy_closure
                                              : GuardProofKind::modern_settlement;
    const GuardProofKind expected_completed = kind == HistoricalRuntimeMaskTransitionKind::cold
                                                  ? GuardProofKind::legacy_adoption
                                                  : GuardProofKind::historical_retirement;
    const bool old_documents =
        root_regular_matches("/etc/omarchy-privilege/root-policy-v1.json",
                             plan.old_policy_sha256) &&
        root_regular_matches("/etc/omarchy-privilege/public-enrollment-v2.json",
                             plan.old_public_sha256) &&
        immutable_image_matches("/var/lib/omarchy-privilege/policy/profile.squashfs",
                                plan.old_profile_sha256);
    const bool close_proof_matches = !close.has_value() || close->proof_kind == expected_close;
    const bool completed_proof_matches =
        !completed.has_value() || completed->proof_kind == expected_completed;
    const bool receipt_selector_matches =
        !completed_encoded.has_value() || !encoded.has_value() || *completed_encoded == *encoded;
    const bool evidence_digest_matches = !completed.has_value() || !evidence.has_value() ||
                                         completed->evidence_sha256 == sha256_hex(*evidence);
    const bool boot_matches = context.boot_sha256 == plan.boot_sha256;
    const bool epoch_matches = context.epoch == plan.target_generation;
    const bool close_policy_generation_matches =
        !close.has_value() || context.policy.policy_generation() == close->policy_generation;
    emit_historical_mask_transition_binding_diagnostics(
        close.has_value(), chain.has_value(), completed.has_value(), evidence.has_value(),
        target.has_value(), encoded.has_value(), completed_encoded.has_value(), close_proof_matches,
        completed_proof_matches, receipt_selector_matches, evidence_digest_matches, boot_matches,
        epoch_matches, close_policy_generation_matches, old_documents);
    const bool phase_is_valid = historical_transition_producer_phase_matches(
        plan, context.boot_sha256, context.epoch, context.policy.policy_generation(),
        close.has_value() ? close->policy_generation : 0U, old_documents);
    if (!close.has_value() || !chain.has_value() || !completed.has_value() ||
        !evidence.has_value() || !target.has_value() || !encoded.has_value() ||
        !completed_encoded.has_value() || close->proof_kind != expected_close ||
        completed->proof_kind != expected_completed || *completed_encoded != *encoded ||
        completed->evidence_sha256 != sha256_hex(*evidence) || !phase_is_valid) {
        return std::unexpected{Error::denied};
    }
    return HistoricalRuntimeMaskTransitionBinding{
        .kind = kind,
        .machine = std::string{machine_name(request.machine)},
        .candidate_sha256 = request.candidate_sha256,
        .plan_sha256 = request.plan_sha256,
        .nonce = plan.nonce,
        .boot_sha256 = context.boot_sha256,
        .target_epoch = context.epoch,
        .target_policy_generation = plan.target_generation,
        .old_policy_sha256 = plan.old_policy_sha256,
        .target_policy_sha256 = target->root_policy,
        .completed_receipt_sha256 = sha256_hex(*encoded),
        .completed_evidence_sha256 = completed->evidence_sha256,
    };
}

[[nodiscard]] auto publish_historical_mask_transition(
    const UpgradeGuardRequest &request, const UpgradePlan &plan, const GuardContext &context,
    const HistoricalRuntimeMaskTransitionKind kind, const GuardReceipt &published) -> Result<void> {
    const auto binding =
        historical_mask_transition_binding(request, plan, context, kind, published);
    return binding.has_value() ? publish_historical_runtime_mask_transition(*binding)
                               : Result<void>{std::unexpected{binding.error()}};
}

[[nodiscard]] auto publish_historical_mask_transition(
    const UpgradeGuardRequest &request, const UpgradePlan &plan, const GuardContext &context,
    const HistoricalRuntimeMaskTransitionKind kind, const GuardReceipt &published,
    const HistoricalRuntimeMaskTransitionLock &lock) -> Result<void> {
    const auto binding =
        historical_mask_transition_binding(request, plan, context, kind, published);
    return binding.has_value() ? publish_historical_runtime_mask_transition(*binding, lock)
                               : Result<void>{std::unexpected{binding.error()}};
}

template <typename Records>
[[nodiscard]] auto verify_completed_runtime_receipt(const UpgradePlan &plan,
                                                    const GuardProofKind close_kind,
                                                    Records &records) -> Result<void> {
    const auto chain = verify_advance_chain(plan, plan.target_generation, records);
    const bool legacy = close_kind == GuardProofKind::legacy_closure;
    const auto receipt = records.receipt(legacy ? GuardOperation::cold : GuardOperation::retire,
                                         plan.target_generation);
    if (!chain.has_value() || !receipt.has_value() ||
        receipt->before_epoch != plan.target_generation ||
        receipt->proof_kind !=
            (legacy ? GuardProofKind::legacy_adoption : GuardProofKind::historical_retirement)) {
        return std::unexpected{Error::denied};
    }
    const auto evidence = records.evidence(*receipt);
    const std::string expected = legacy ? "kind=legacy_adoption\nactive_committed_jobs=0\n"
                                        : "kind=historical_retirement\nactive_committed_jobs=0\n";
    return evidence.has_value() && *evidence == expected
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto select_document_source(const bool original, const bool target)
    -> Result<LegacyRuntimeDocumentSource> {
    if (original) {
        return LegacyRuntimeDocumentSource::original;
    }
    if (target) {
        return LegacyRuntimeDocumentSource::verified_target;
    }
    return std::unexpected{Error::denied};
}

template <typename Backend>
[[nodiscard]] auto select_runtime_publication(const UpgradePlan &plan, const PolicyGeneration epoch,
                                              const GuardProofKind close_kind, Backend &backend)
    -> Result<LegacyRuntimePublicationBindings> {
    const bool old_policy = backend.document_matches("root_policy", plan.old_policy_sha256);
    const bool old_public = backend.document_matches("public_enrollment", plan.old_public_sha256);
    const bool old_image = backend.document_matches("policy_image", plan.old_profile_sha256);
    if (old_policy && old_public && old_image) {
        return LegacyRuntimePublicationBindings{};
    }
    if (epoch != plan.target_generation ||
        !verify_completed_runtime_receipt(plan, close_kind, backend).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto target = backend.target_documents();
    if (!target.has_value()) {
        return std::unexpected{target.error()};
    }
    const auto policy = select_document_source(
        old_policy, backend.document_matches("root_policy", target->root_policy));
    const auto enrollment = select_document_source(
        old_public, backend.document_matches("public_enrollment", target->public_enrollment));
    const auto image = select_document_source(
        old_image, backend.document_matches("policy_image", target->profile_image));
    if (!policy.has_value() || !enrollment.has_value() || !image.has_value()) {
        return std::unexpected{Error::denied};
    }
    return LegacyRuntimePublicationBindings{
        .root_policy = *policy,
        .public_enrollment = *enrollment,
        .profile_image = *image,
        .completed_advance_chain_verified = true,
        .target_root_policy_sha256 = target->root_policy,
        .target_public_enrollment_sha256 = target->public_enrollment,
        .target_profile_image_sha256 = target->profile_image,
    };
}

struct NativePublicationBackend final {
    const UpgradePlan &plan;
    const UpgradeGuardRequest &request;
    [[nodiscard]] auto receipt(const GuardOperation op, const std::uint64_t epoch) const
        -> Result<GuardReceipt> {
        return published_receipt(plan, request, op, epoch);
    }
    [[nodiscard]] auto evidence(const GuardReceipt &receipt) const -> Result<std::string> {
        return published_evidence(request, receipt);
    }
    [[nodiscard]] auto target_documents() const -> Result<TargetDocumentDigests> {
        return verified_staged_target_documents(plan, request);
    }
    [[nodiscard]] auto document_matches(const std::string_view role,
                                        const std::string_view digest) const -> bool {
        if (role == "root_policy") {
            return root_regular_matches("/etc/omarchy-privilege/root-policy-v1.json", digest);
        }
        if (role == "public_enrollment") {
            return root_regular_matches("/etc/omarchy-privilege/public-enrollment-v2.json", digest);
        }
        return role == "policy_image" &&
               immutable_image_matches("/var/lib/omarchy-privilege/policy/profile.squashfs",
                                       digest);
    }
};

[[nodiscard]] auto
runtime_publication_bindings(const UpgradePlan &plan, const UpgradeGuardRequest &request,
                             const PolicyGeneration epoch, const GuardProofKind kind)
    -> Result<LegacyRuntimePublicationBindings> {
    NativePublicationBackend backend{plan, request};
    return select_runtime_publication(plan, epoch, kind, backend);
}

// A cached COLD or RETIRE receipt may survive the process that was about to persist its pointer.
// Repair is a post-publication proof: every live document must be the exact old or staged-target
// byte sequence selected by runtime_publication_bindings(), never an unrecognized mixed state.
template <typename Publisher>
[[nodiscard]] auto
recover_historical_mask_transition(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                   const GuardContext &context,
                                   const HistoricalRuntimeMaskTransitionKind kind,
                                   Publisher &&publisher) -> Result<std::optional<GuardReceipt>> {
    const GuardOperation operation = kind == HistoricalRuntimeMaskTransitionKind::cold
                                         ? GuardOperation::cold
                                         : GuardOperation::retire;
    const GuardProofKind expected_close = kind == HistoricalRuntimeMaskTransitionKind::cold
                                              ? GuardProofKind::legacy_closure
                                              : GuardProofKind::modern_settlement;
    const GuardProofKind expected_completed = kind == HistoricalRuntimeMaskTransitionKind::cold
                                                  ? GuardProofKind::legacy_adoption
                                                  : GuardProofKind::historical_retirement;
    const auto receipt = published_receipt(plan, request, operation, plan.target_generation);
    if (!receipt.has_value()) {
        return std::optional<GuardReceipt>{};
    }
    const auto close = verified_close_receipt(plan, request);
    const auto chain = verified_advance_chain(plan, request, plan.target_generation);
    const auto evidence = published_evidence(request, *receipt);
    const auto target = verified_staged_target_documents(plan, request);
    const auto encoded = encode_guard_receipt(*receipt);
    const auto publication =
        runtime_publication_bindings(plan, request, context.epoch, expected_close);
    if (!close.has_value() || !chain.has_value() || !evidence.has_value() || !target.has_value() ||
        !encoded.has_value() || !publication.has_value() || close->proof_kind != expected_close ||
        receipt->proof_kind != expected_completed ||
        receipt->before_epoch != plan.target_generation ||
        receipt->evidence_sha256 != sha256_hex(*evidence) ||
        context.boot_sha256 != plan.boot_sha256 || context.epoch != plan.target_generation) {
        return std::unexpected{Error::denied};
    }
    const auto repaired = std::forward<Publisher>(publisher)(HistoricalRuntimeMaskTransitionBinding{
        .kind = kind,
        .machine = std::string{machine_name(request.machine)},
        .candidate_sha256 = request.candidate_sha256,
        .plan_sha256 = request.plan_sha256,
        .nonce = plan.nonce,
        .boot_sha256 = context.boot_sha256,
        .target_epoch = context.epoch,
        .target_policy_generation = plan.target_generation,
        .old_policy_sha256 = plan.old_policy_sha256,
        .target_policy_sha256 = target->root_policy,
        .completed_receipt_sha256 = sha256_hex(*encoded),
        .completed_evidence_sha256 = receipt->evidence_sha256,
    });
    return repaired.has_value()
               ? Result<std::optional<GuardReceipt>>{*receipt}
               : Result<std::optional<GuardReceipt>>{std::unexpected{repaired.error()}};
}

[[nodiscard]] auto bytes_hex(const Bytes &bytes) -> std::string {
    return boot_hash(BootIdentity{.value = bytes});
}

[[nodiscard]] auto old_transaction_matches(const CurrentPolicyWitness &witness,
                                           const UpgradePlan &plan) -> bool {
    return witness.profile_epoch <= plan.old_epoch &&
           bytes_hex(witness.boot.value) == plan.boot_sha256 &&
           bytes_hex(witness.root_policy_digest) == plan.old_policy_sha256 &&
           bytes_hex(witness.public_enrollment_digest) == plan.old_public_sha256;
}

[[nodiscard]] auto matches_target_witness(const CurrentPolicyWitness &witness,
                                          const UpgradePlan &plan,
                                          const TargetDocumentDigests &target) -> bool {
    return witness.profile_epoch == plan.target_generation &&
           witness.root_policy_generation == plan.target_generation &&
           bytes_hex(witness.boot.value) == plan.boot_sha256 &&
           bytes_hex(witness.root_policy_digest) == target.root_policy &&
           bytes_hex(witness.public_enrollment_digest) == target.public_enrollment;
}

// This dispatch is also exercised by the uninstalled record/kernel-observation harness.
// Every backend must independently reprove closure; a transaction state is never a closure proof.
template <typename Backend>
[[nodiscard]] auto
reconcile_runtime_dispatch(const UpgradePlan &plan, const PolicyGeneration epoch,
                           const std::optional<ActivationTransaction> &transaction,
                           Backend &backend) -> Result<GuardReconciliation> {
    if (!transaction.has_value()) {
        return backend.closed_state();
    }
    if (transaction->state == ActivationTransactionState::pending) {
        const auto witness = backend.prepared_witness();
        return witness.has_value() && backend.target_witness_matches(*witness) &&
                       backend.completed_runtime_verified() &&
                       current_policy_witnesses_match(transaction->witness, *witness)
                   ? Result<GuardReconciliation>{GuardReconciliation::prepared}
                   : Result<GuardReconciliation>{std::unexpected{Error::denied}};
    }
    if (old_transaction_matches(transaction->witness, plan)) {
        // old_active grants no replacement authority. Only a fresh native close may follow;
        // the old enabled witness can legitimately lag a later closed maintenance epoch.
        return backend.closed_state();
    }
    const auto witness = backend.active_witness();
    return epoch == plan.target_generation && witness.has_value() &&
                   backend.target_witness_matches(*witness) &&
                   current_policy_witnesses_match(transaction->witness, *witness)
               ? Result<GuardReconciliation>{GuardReconciliation::acknowledged}
               : Result<GuardReconciliation>{std::unexpected{Error::denied}};
}

template <typename Backend>
[[nodiscard]] auto reprove_closed_state(const UpgradePlan &plan, const PolicyGeneration epoch,
                                        Backend &backend) -> Result<GuardReconciliation> {
    const auto close = backend.receipt(GuardOperation::close, plan.old_epoch);
    if (!close.has_value()) {
        return epoch == plan.old_epoch && backend.original_documents_match()
                   ? Result<GuardReconciliation>{GuardReconciliation::old_active}
                   : Result<GuardReconciliation>{std::unexpected{Error::denied}};
    }
    if ((close->proof_kind != GuardProofKind::legacy_closure &&
         close->proof_kind != GuardProofKind::modern_settlement) ||
        close->before_epoch != plan.old_epoch || close->policy_generation == 0U ||
        close->policy_generation > plan.old_epoch ||
        !verify_advance_chain(plan, epoch, backend).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto evidence = backend.evidence(*close);
    if (!evidence.has_value()) {
        return std::unexpected{evidence.error()};
    }
    const auto publication = backend.publication(close->proof_kind);
    if (!publication.has_value()) {
        return std::unexpected{publication.error()};
    }
    const auto proof = close->proof_kind == GuardProofKind::legacy_closure
                           ? backend.legacy_reproof(*evidence, *publication, epoch > plan.old_epoch)
                           : backend.modern_reproof(*close, *evidence);
    return proof.has_value() ? Result<GuardReconciliation>{GuardReconciliation::old_closed}
                             : Result<GuardReconciliation>{std::unexpected{proof.error()}};
}

struct NativeReconciliationBackend final {
    const UpgradePlan &plan;
    const UpgradeGuardRequest &request;
    const GuardContext &context;
    const LifecycleWriteLock &lock;
    [[nodiscard]] auto receipt(const GuardOperation op, const std::uint64_t epoch) const
        -> Result<GuardReceipt> {
        return published_receipt(plan, request, op, epoch);
    }
    [[nodiscard]] auto evidence(const GuardReceipt &receipt) const -> Result<std::string> {
        return published_evidence(request, receipt);
    }
    [[nodiscard]] auto publication(const GuardProofKind kind) const
        -> Result<LegacyRuntimePublicationBindings> {
        return runtime_publication_bindings(plan, request, context.epoch, kind);
    }
    [[nodiscard]] auto legacy_reproof(const std::string_view evidence,
                                      const LegacyRuntimePublicationBindings &publication,
                                      const bool retired) const -> Result<void> {
        const auto proof = revalidate_legacy_closure(evidence, plan, request.plan_sha256,
                                                     publication, context.epoch, retired);
        return proof.has_value() ? Result<void>{} : Result<void>{std::unexpected{proof.error()}};
    }
    [[nodiscard]] auto modern_reproof(const GuardReceipt &close,
                                      const std::string_view evidence) const -> Result<void> {
        const auto masks =
            verify_owned_runtime_masks(context.policy.boot_identity(), context.epoch,
                                       context.policy.policy_generation(), plan.old_policy_sha256);
        const auto transition = prove_historical_runtime_mask_transition();
        const auto historical =
            transition.has_value() &&
                    transition->binding.kind == HistoricalRuntimeMaskTransitionKind::cold
                ? verify_historical_runtime_mask_transition(*transition)
                : Result<void>{std::unexpected{Error::denied}};
        return evidence == "kind=modern_settlement\nactive_committed_jobs=0\n" &&
                       close.proof_kind == GuardProofKind::modern_settlement &&
                       ((masks.has_value() && prove_already_cold_modern_runtime().has_value()) ||
                        historical.has_value())
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
    }

    [[nodiscard]] auto original_documents_match() const -> bool {
        const NativePublicationBackend documents{plan, request};
        return documents.document_matches("root_policy", plan.old_policy_sha256) &&
               documents.document_matches("public_enrollment", plan.old_public_sha256) &&
               documents.document_matches("policy_image", plan.old_profile_sha256);
    }
    [[nodiscard]] auto closed_state() -> Result<GuardReconciliation> {
        return reprove_closed_state(plan, context.epoch, *this);
    }
    [[nodiscard]] auto active_witness() const -> Result<CurrentPolicyWitness> {
        return verify_published_witness_for_active_handoff_with_lock(lock);
    }
    [[nodiscard]] auto target_witness_matches(const CurrentPolicyWitness &witness) const -> bool {
        const auto target = verified_staged_target_documents(plan, request);
        return target.has_value() && matches_target_witness(witness, plan, *target);
    }

    [[nodiscard]] auto completed_runtime_verified() const -> bool {
        PublishedGuardRecords records{plan, request};
        const auto close = verified_close_receipt(plan, request);
        return close.has_value() &&
               verify_completed_runtime_receipt(plan, close->proof_kind, records).has_value();
    }
    [[nodiscard]] auto prepared_witness() const -> Result<CurrentPolicyWitness> {
        const auto published = read_published_current_policy_witness_with_lock(lock);
        const auto fresh = capture_current_policy_witness_with_lock(lock);
        if (!published.has_value() || !fresh.has_value() || !target_witness_matches(*fresh) ||
            !current_policy_witnesses_match(*published, *fresh) ||
            !prove_fixed_closed_broker_for_activation().has_value()) {
            return std::unexpected{Error::denied};
        }
        return fresh;
    }
};

[[nodiscard]] auto reconcile_native_state(const UpgradePlan &plan,
                                          const UpgradeGuardRequest &request,
                                          const GuardContext &context)
    -> Result<GuardReconciliation> {
    const auto lock = acquire_lifecycle_write_lock();
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto transaction = read_activation_transaction();
    std::optional<ActivationTransaction> observed;
    if (transaction.has_value()) {
        observed = *transaction;
    } else {
        const auto parent = root_owned_directory("/var/lib/omarchy-privilege");
        struct stat metadata{};
        if (!parent.has_value() ||
            ::fstatat(parent->get(), "activation-transaction-v1", &metadata, AT_SYMLINK_NOFOLLOW) ==
                0 ||
            errno != ENOENT) {
            return std::unexpected{transaction.error()};
        }
    }
    NativeReconciliationBackend backend{plan, request, context, *lock};
    return reconcile_runtime_dispatch(plan, context.epoch, observed, backend);
}

[[nodiscard]] auto
publish_advance_receipt(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                        const std::uint64_t before_epoch, const GuardContext &after,
                        const bool old_authority_retired) -> Result<GuardReceipt> {
    if (after.epoch != before_epoch + 1U || after.epoch > plan.target_generation) {
        return std::unexpected{Error::denied};
    }
    GuardReceipt receipt{};
    receipt.operation = GuardOperation::advance;
    receipt.machine = request.machine;
    receipt.plan_sha256 = request.plan_sha256;
    receipt.candidate_sha256 = request.candidate_sha256;
    receipt.nonce = plan.nonce;
    receipt.boot_sha256 = after.boot_sha256;
    receipt.before_epoch = before_epoch;
    receipt.after_epoch = after.epoch;
    receipt.policy_generation = after.policy.policy_generation();
    receipt.proof_kind = GuardProofKind::epoch_transition;
    const std::string evidence{
        "kind=epoch_transition\nbefore_epoch=" + std::to_string(before_epoch) +
            "\nafter_epoch=" + std::to_string(after.epoch) +
            "\nold_authority_pidfd_dead=" + (old_authority_retired ? "1\n" : "0\n"),
    };
    receipt.evidence_sha256 = sha256_hex(evidence);
    const auto encoded = encode_guard_receipt(receipt);
    const auto published =
        encoded.has_value() ? publish_upgrade_receipt(request.plan_sha256, GuardOperation::advance,
                                                      after.epoch, evidence, *encoded)
                            : Result<std::string>{std::unexpected{encoded.error()}};
    return published.has_value() ? Result<GuardReceipt>{std::move(receipt)}
                                 : Result<GuardReceipt>{std::unexpected{published.error()}};
}

[[nodiscard]] auto retain_closed_runtime(const UpgradeGuardRequest &request,
                                         const UpgradePlan &plan, const GuardContext &before,
                                         const GuardReceipt &close)
    -> Result<std::optional<LegacyClosureEvidence>> {

    if (close.proof_kind == GuardProofKind::modern_settlement) {
        if (!prove_already_cold_modern_runtime().has_value()) {
            return std::unexpected{Error::denied};
        }
    } else {
        const auto evidence = published_evidence(request, close);
        const auto publication =
            runtime_publication_bindings(plan, request, before.epoch, close.proof_kind);
        auto verified =
            evidence.has_value() && publication.has_value()
                ? revalidate_legacy_closure(*evidence, plan, request.plan_sha256, *publication,
                                            before.epoch, before.epoch > plan.old_epoch)
                : Result<LegacyClosureEvidence>{std::unexpected{Error::denied}};
        if (!compatibility_approval_is_valid(plan) || !verified.has_value()) {
            return std::unexpected{Error::denied};
        }
        return std::optional<LegacyClosureEvidence>{std::move(*verified)};
    }
    return std::optional<LegacyClosureEvidence>{};
}

[[nodiscard]] auto retain_authority_retirement(const UpgradeGuardRequest &request,
                                               const UpgradePlan &plan, const GuardContext &before)
    -> Result<std::optional<RetainedAuthority>> {

    if (before.epoch == plan.old_epoch) {
        if (plan_has_no_owned_authority(plan)) {
            const auto stock = observe_maintenance_authority();
            if (!stock.has_value()) {
                return std::unexpected{stock.error()};
            }
            auto captured = retain_authority(stock->process, stock->mount_namespace, std::nullopt,
                                             stock->system_bus_owner);
            if (!captured.has_value()) {
                return std::unexpected{captured.error()};
            }
            return std::optional<RetainedAuthority>{std::move(*captured)};
        }
        const ProcessIdentity original{
            .uid = 0U,
            .pid = plan.old_authority_pid,
            .start_identity = plan.old_authority_start,
        };
        auto captured = retain_authority(original, plan.old_authority_namespace_inode,
                                         plan.old_authority_namespace_device,
                                         bus_owner_bytes(plan.old_authority_bus_owner));
        if (!captured.has_value()) {
            return std::unexpected{captured.error()};
        }
        return std::optional<RetainedAuthority>{std::move(*captured)};
    }
    {
        const auto prior = published_receipt(plan, request, GuardOperation::advance, before.epoch);
        const auto evidence = prior.has_value()
                                  ? published_evidence(request, *prior)
                                  : Result<std::string>{std::unexpected{prior.error()}};
        if (!evidence.has_value() || !evidence->contains("old_authority_pidfd_dead=1\n")) {
            return std::unexpected{Error::denied};
        }
    }
    const auto current = observe_maintenance_authority();
    if (!current.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto captured = retain_authority(current->process, current->mount_namespace, std::nullopt,
                                     current->system_bus_owner);
    if (!captured.has_value()) {
        return std::unexpected{captured.error()};
    }
    return std::optional<RetainedAuthority>{std::move(*captured)};
}

[[nodiscard]] auto
verify_replacement_authority(const PolkitCgroupCapture &old_helpers,
                             const std::optional<RetainedAuthority> &old_authority)
    -> Result<void> {
    const auto replacement = observe_maintenance_authority();
    const bool distinct_bus_owner =
        replacement.has_value() &&
        (!old_authority.has_value() ||
         replacement->system_bus_owner != old_authority->system_bus_owner);
    const auto new_helpers = capture_polkit_cgroup();
    if (!replacement.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-observe\n");
        return std::unexpected{Error::denied};
    }
    if (!new_helpers.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-group\n");
        return std::unexpected{Error::denied};
    }
    if (old_authority.has_value() && replacement->process.pid == old_authority->process.pid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-pid\n");
        return std::unexpected{Error::denied};
    }
    if (old_authority.has_value() &&
        replacement->process.start_identity == old_authority->process.start_identity) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-start\n");
        return std::unexpected{Error::denied};
    }
    const auto reused_namespace =
        old_authority.has_value()
            ? replacement_reuses_retained_namespace(*replacement, *old_authority)
            : Result<bool>{false};
    if (!reused_namespace.has_value() || *reused_namespace) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-namespace\n");
        return std::unexpected{Error::denied};
    }
    if (replacement->system_bus_owner.empty()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-bus\n");
        return std::unexpected{Error::denied};
    }
    if (!distinct_bus_owner) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-distinctbus\n");
        return std::unexpected{Error::denied};
    }
    if (!captured_members_are_dead(old_helpers)) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-oldhelpers\n");
        return std::unexpected{Error::denied};
    }
    if (new_helpers->members.size() != 1U) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-count\n");
        return std::unexpected{Error::denied};
    }
    if (new_helpers->members.front() != replacement->process.pid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-member\n");
        return std::unexpected{Error::denied};
    }
    if (old_authority.has_value() && !authority_is_retired(*old_authority)) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacement-oldauthority\n");
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] auto advance_runtime(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                   const GuardContext &before, const int staging_directory)
    -> Result<GuardReceipt> {
    const auto close = verified_close_receipt(plan, request);
    const auto reconciliation = reconcile_native_state(plan, request, before);
    if (!close.has_value() || !reconciliation.has_value() ||
        *reconciliation != GuardReconciliation::old_closed ||
        before.epoch >= plan.target_generation ||
        !staged_target_inputs_are_verified(staging_directory, plan)) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-fence\n");
        return std::unexpected{Error::denied};
    }
    const auto previous = verified_advance_chain(plan, request, before.epoch);
    if (!previous.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-chain\n");
        return std::unexpected{previous.error()};
    }
    const auto legacy_proof = retain_closed_runtime(request, plan, before, *close);
    const auto old_authority = retain_authority_retirement(request, plan, before);
    if (!legacy_proof.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-legacyreproof\n");
        return std::unexpected{Error::denied};
    }
    if (!old_authority.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin\n");
        return std::unexpected{Error::denied};
    }
    std::optional<PolkitCgroupCapture> no_owned_stock_helpers;
    if (plan_has_no_owned_authority(plan)) {
        auto captured_helpers = capture_polkit_cgroup();
        if (!captured_helpers.has_value() || !old_authority->has_value() ||
            !no_owned_stock_authority_matches(plan, (*old_authority)->process.pid,
                                              captured_helpers->members)) {
            emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-authoritypin-stock-group\n");
            return std::unexpected{captured_helpers.has_value() ? Error::denied
                                                                : captured_helpers.error()};
        }
        no_owned_stock_helpers.emplace(std::move(*captured_helpers));
    }
    const auto pending = write_pending_step(request, before);
    if (!pending.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-pending\n");
        return std::unexpected{pending.error()};
    }
    const auto old_helpers = no_owned_stock_helpers.has_value()
                                 ? Result<PolkitCgroupCapture>{std::move(*no_owned_stock_helpers)}
                                 : capture_polkit_cgroup();
    if (!old_helpers.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-cgroup\n");
        return std::unexpected{old_helpers.error()};
    }
    // enter_maintenance owns its child transition; no lifecycle lock is retained across it.
    const auto transitioned = enter_maintenance();
    if (!transitioned.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-maintenance-transition\n");
    }
    const auto after = transitioned.has_value()
                           ? current_context(plan, false)
                           : Result<GuardContext>{std::unexpected{transitioned.error()}};
    if (!after.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-current-context\n");
        return std::unexpected{after.error()};
    }
    const auto replacement = verify_replacement_authority(*old_helpers, *old_authority);
    if (!replacement.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-replacementverify\n");
        return std::unexpected{replacement.error()};
    }
    if (close->proof_kind == GuardProofKind::modern_settlement) {
        const auto lock = acquire_lifecycle_write_lock();
        const auto retired = lock.has_value()
                                 ? AuthenticationSettlementLedger::retire_historical_settled(
                                       *lock, after->policy.boot_identity(), after->epoch,
                                       after->policy.policy_generation())
                                 : Result<std::size_t>{std::unexpected{lock.error()}};
        if (!retired.has_value()) {
            emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-ledgerretirement\n");
            return std::unexpected{retired.error()};
        }
    }
    const auto published = publish_advance_receipt(request, plan, before.epoch, *after, true);
    if (!published.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=advance-publication\n");
    }
    return published;
}

[[nodiscard]] auto modern_retire_fence_is_valid(const bool reconciliation, const bool chain,
                                                const bool transition_present,
                                                const bool cold_transition_valid,
                                                const bool historical_valid,
                                                const bool current_masks_valid,
                                                const bool current_cold_valid) -> bool {
    return reconciliation && chain &&
           (transition_present ? (cold_transition_valid && historical_valid)
                               : (current_masks_valid && current_cold_valid));
}

auto emit_retire_runtime_diagnostics(
    const bool reconciliation_is_present, const bool reconciliation_is_old_closed,
    const bool chain_is_valid, const bool transition_presence_is_valid,
    const bool transition_is_present, const bool cold_transition_is_present,
    const bool cold_transition_is_cold, const bool historical_is_valid,
    const bool current_masks_are_valid, const bool current_cold_is_valid) -> void {
    if (!reconciliation_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-reconciliation\n");
    }
    if (reconciliation_is_present && !reconciliation_is_old_closed) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-reconciliation-state\n");
    }
    if (!chain_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-chain\n");
    }
    if (!transition_presence_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-transition-presence\n");
    }
    if (!cold_transition_is_present) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-cold-transition\n");
    }
    if (cold_transition_is_present && !cold_transition_is_cold) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-cold-kind\n");
    }
    if (cold_transition_is_cold && !historical_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-cold-verify\n");
    }
    if (transition_presence_is_valid && !transition_is_present && !current_masks_are_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-current-masks\n");
    }
    if (transition_presence_is_valid && !transition_is_present && !current_cold_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-current-cold\n");
    }
}

[[nodiscard]] auto retire_runtime(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                  const GuardContext &context) -> Result<GuardReceipt> {
    const auto transition_lock = acquire_historical_runtime_mask_transition_lock();
    if (!transition_lock.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-transition-lock\n");
        return std::unexpected{transition_lock.error()};
    }
    const auto recovered = recover_historical_mask_transition(
        request, plan, context, HistoricalRuntimeMaskTransitionKind::retire,
        [&transition_lock](const HistoricalRuntimeMaskTransitionBinding &binding) {
            return publish_historical_runtime_mask_transition(binding, *transition_lock);
        });
    if (!recovered.has_value()) {
        return std::unexpected{recovered.error()};
    }
    if (recovered->has_value()) {
        return **recovered;
    }
    const auto reconciliation = reconcile_native_state(plan, request, context);
    const auto chain = verified_advance_chain(plan, request, context.epoch);
    const auto transition_present = historical_runtime_mask_transition_is_present(*transition_lock);
    const auto cold_transition = prove_historical_runtime_mask_transition();
    const bool cold_transition_is_valid =
        cold_transition.has_value() &&
        cold_transition->binding.kind == HistoricalRuntimeMaskTransitionKind::cold;
    const auto historical = cold_transition_is_valid
                                ? verify_historical_runtime_mask_transition(*cold_transition)
                                : Result<void>{std::unexpected{Error::denied}};
    const auto current_masks =
        verify_owned_runtime_masks(context.policy.boot_identity(), context.epoch,
                                   context.policy.policy_generation(), plan.old_policy_sha256);
    const auto current_cold = prove_already_cold_modern_runtime();
    const bool reconciliation_is_present = reconciliation.has_value();
    const bool reconciliation_is_old_closed =
        reconciliation.has_value() && *reconciliation == GuardReconciliation::old_closed;
    const bool transition_presence_is_valid = transition_present.has_value();
    const bool transition_is_present = transition_presence_is_valid && *transition_present;
    const bool cold_transition_is_present = cold_transition.has_value();
    const bool fence_is_valid =
        transition_presence_is_valid &&
        modern_retire_fence_is_valid(reconciliation_is_old_closed, chain.has_value(),
                                     transition_is_present, cold_transition_is_valid,
                                     historical.has_value(), current_masks.has_value(),
                                     current_cold.has_value());
    emit_retire_runtime_diagnostics(reconciliation_is_present, reconciliation_is_old_closed,
                                    chain.has_value(), transition_presence_is_valid,
                                    transition_is_present, cold_transition_is_present,
                                    cold_transition_is_valid, historical.has_value(),
                                    current_masks.has_value(), current_cold.has_value());
    if (!fence_is_valid) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-fence\n");
        return std::unexpected{Error::denied};
    }
    const auto lock = acquire_lifecycle_write_lock();
    const auto retired = lock.has_value()
                             ? AuthenticationSettlementLedger::retire_historical_settled(
                                   *lock, context.policy.boot_identity(), context.epoch,
                                   context.policy.policy_generation())
                             : Result<std::size_t>{std::unexpected{lock.error()}};
    if (!retired.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-ledgerretirement\n");
        return std::unexpected{retired.error()};
    }
    const auto published =
        publish_receipt(request, plan, context, GuardProofKind::historical_retirement,
                        GuardReconciliation::not_applicable,
                        "kind=historical_retirement\nactive_committed_jobs=0\n");
    if (!published.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-publication\n");
        return std::unexpected{published.error()};
    }
    const auto transition = publish_historical_mask_transition(
        request, plan, context, HistoricalRuntimeMaskTransitionKind::retire, *published,
        *transition_lock);
    if (!transition.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=retire-transition\n");
        return std::unexpected{transition.error()};
    }
    return *published;
}

[[nodiscard]] auto cold_adopt_runtime(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                      const GuardContext &context, const int staging_directory)
    -> Result<GuardReceipt> {
    const auto recovered = recover_historical_mask_transition(
        request, plan, context, HistoricalRuntimeMaskTransitionKind::cold,
        [](const HistoricalRuntimeMaskTransitionBinding &binding) {
            return publish_historical_runtime_mask_transition(binding);
        });
    if (!recovered.has_value()) {
        return std::unexpected{recovered.error()};
    }
    if (recovered->has_value()) {
        return **recovered;
    }
    const auto reconciliation = reconcile_native_state(plan, request, context);
    const auto close = verified_close_receipt(plan, request);
    const auto chain = verified_advance_chain(plan, request, plan.target_generation);
    const auto evidence = close.has_value() ? published_evidence(request, *close)
                                            : Result<std::string>{std::unexpected{close.error()}};
    const auto publication =
        runtime_publication_bindings(plan, request, context.epoch, GuardProofKind::legacy_closure);
    auto const closure_is_live =
        evidence.has_value() && publication.has_value() && chain.has_value()
            ? revalidate_legacy_closure(*evidence, plan, request.plan_sha256, *publication,
                                        context.epoch, true)
            : Result<LegacyClosureEvidence>{std::unexpected{Error::denied}};
    if (!reconciliation.has_value() || *reconciliation != GuardReconciliation::old_closed ||
        !close.has_value() || close->proof_kind != GuardProofKind::legacy_closure ||
        context.epoch != plan.target_generation ||
        !staged_target_inputs_are_verified(staging_directory, plan)) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-fence\n");
        return std::unexpected{Error::denied};
    }
    if (!chain.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-chain\n");
        return std::unexpected{Error::denied};
    }
    if (!closure_is_live.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-legacyreproof\n");
        return std::unexpected{Error::denied};
    }
    const auto lock = acquire_lifecycle_write_lock();
    const auto initialized = lock.has_value()
                                 ? AuthenticationSettlementLedger::initialize_root_owned()
                                 : Result<void>{std::unexpected{lock.error()}};
    const auto settled =
        initialized.has_value()
            ? AuthenticationSettlementLedger::verify_settled(
                  context.policy.boot_identity(), context.epoch, context.policy.policy_generation())
            : Result<std::size_t>{std::unexpected{initialized.error()}};
    if (!settled.has_value() || *settled != 0U) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-ledgerretirement\n");
        return std::unexpected{Error::denied};
    }
    const auto published = publish_receipt(request, plan, context, GuardProofKind::legacy_adoption,
                                           GuardReconciliation::not_applicable,
                                           "kind=legacy_adoption\nactive_committed_jobs=0\n");
    if (!published.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-publication\n");
        return std::unexpected{published.error()};
    }
    const auto transition = publish_historical_mask_transition(
        request, plan, context, HistoricalRuntimeMaskTransitionKind::cold, *published);
    if (!transition.has_value()) {
        emit_close_diagnostic("OMARCHY_UPGRADE_GUARD stage=cold-transition\n");
        return std::unexpected{transition.error()};
    }
    return *published;
}

[[nodiscard]] auto
recover_or_refuse_pending_advance(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                  const GuardContext &context, const int staging_directory)
    -> Result<GuardReceipt> {
    if (context.epoch != plan.target_generation ||
        !staged_target_inputs_are_verified(staging_directory, plan)) {
        return std::unexpected{Error::denied};
    }
    const auto native = root_owned_directory(native_publication_directory(request.plan_sha256));
    const std::string name{"pending-step-" + std::to_string(context.epoch)};
    const auto pending = native.has_value() ? read_private_regular(native->get(), name)
                                            : Result<std::string>{std::unexpected{native.error()}};
    const std::string expected{
        "version=1\nplan_sha256=" + request.plan_sha256 +
            "\nbefore_epoch=" + std::to_string(context.epoch - 1U) +
            "\nafter_epoch=" + std::to_string(context.epoch) + "\n",
    };
    const auto prior = verified_advance_chain(plan, request, context.epoch - 1U);
    const auto close = verified_close_receipt(plan, request);
    if (!pending.has_value() || *pending != expected || !prior.has_value() || !close.has_value()) {
        return std::unexpected{Error::denied};
    }
    // A prior process cannot retain the original authority pidfd across a crash. Refuse instead
    // of treating an absent or reused PID as proof of retirement.
    return std::unexpected{Error::denied};
}

[[nodiscard]] auto execute_inspect(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                   const GuardContext &context, const int directory)
    -> Result<GuardReceipt> {
    const auto inventory = inventory_is_current(directory, plan);
    if (!inventory.has_value()) {
        return std::unexpected{inventory.error()};
    }
    const std::string evidence =
        "kind=inventory\nplan_sha256=" + request.plan_sha256 +
        "\npolicy_generation=" + std::to_string(context.policy.policy_generation()) + "\n";
    return publish_receipt(request, plan, context, GuardProofKind::inventory,
                           GuardReconciliation::not_applicable, evidence);
}

[[nodiscard]] auto execute_reconcile(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                     const GuardContext &context, const int directory)
    -> Result<GuardReceipt> {
    const auto reconciliation = reconcile_native_state(plan, request, context);
    if (!reconciliation.has_value()) {
        return std::unexpected{reconciliation.error()};
    }
    if (*reconciliation == GuardReconciliation::acknowledged &&
        (context.epoch != plan.target_generation ||
         context.policy.policy_generation() != plan.target_generation ||
         !staged_target_inputs_are_verified(directory, plan))) {
        return std::unexpected{Error::denied};
    }
    const std::string evidence =
        "kind=reconciliation\nstate=" + std::to_string(static_cast<unsigned int>(*reconciliation)) +
        "\n";
    return publish_receipt(request, plan, context, GuardProofKind::reconciliation, *reconciliation,
                           evidence);
}

[[nodiscard]] auto execute_close(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                 const GuardContext &context, const int directory)
    -> Result<GuardReceipt> {
    const auto phase_verified = context.epoch == plan.old_epoch
                                    ? inventory_is_current(directory, plan)
                                : staged_target_inputs_are_verified(directory, plan)
                                    ? Result<void>{}
                                    : Result<void>{std::unexpected{Error::denied}};
    if (!phase_verified.has_value()) {
        return std::unexpected{phase_verified.error()};
    }
    const auto reconciliation = reconcile_native_state(plan, request, context);
    if (!reconciliation.has_value() || *reconciliation == GuardReconciliation::prepared) {
        return std::unexpected{Error::denied};
    }
    if (*reconciliation == GuardReconciliation::old_closed) {
        return verified_close_receipt(plan, request);
    }
    return close_runtime(request, plan, context);
}

[[nodiscard]] auto execute_advance(const UpgradeGuardRequest &request, const UpgradePlan &plan,
                                   const GuardContext &context, const int directory)
    -> Result<GuardReceipt> {
    const auto state = reconcile_native_state(plan, request, context);
    if (!state.has_value() ||
        (*state != GuardReconciliation::old_closed && *state != GuardReconciliation::prepared)) {
        return std::unexpected{Error::denied};
    }
    if (context.epoch == plan.target_generation) {
        const auto published =
            published_receipt(plan, request, GuardOperation::advance, context.epoch);
        return published.has_value()
                   ? published
                   : recover_or_refuse_pending_advance(request, plan, context, directory);
    }
    if (*state != GuardReconciliation::old_closed) {
        return std::unexpected{Error::denied};
    }
    return advance_runtime(request, plan, context, directory);
}

#ifdef OMARCHY_PRIVILEGE_UPGRADE_GUARD_TEST_HARNESS
struct ReconciliationFixtureBackend final {
    GuardReconciliationTestFixture &fixture;
    [[nodiscard]] auto receipt(const GuardOperation operation, const std::uint64_t epoch) const
        -> Result<GuardReceipt> {
        for (const auto &record : fixture.records) {
            const auto decoded = parse_guard_receipt(record.receipt);
            if (decoded.has_value() && decoded->operation == operation &&
                decoded->after_epoch == epoch) {
                if (sha256_hex(record.receipt) != record.receipt_sha256 ||
                    !receipt_bindings_match(*decoded, fixture.plan, fixture.request, operation,
                                            epoch)) {
                    return std::unexpected{Error::denied};
                }
                return decoded;
            }
        }
        return std::unexpected{Error::denied};
    }
    [[nodiscard]] auto evidence(const GuardReceipt &receipt) const -> Result<std::string> {
        for (const auto &record : fixture.records) {
            if (sha256_hex(record.evidence) == receipt.evidence_sha256) {
                return record.evidence;
            }
        }
        return std::unexpected{Error::denied};
    }
    [[nodiscard]] auto document_matches(const std::string_view role,
                                        const std::string_view digest) const -> bool {
        if (role == "root_policy") {
            return fixture.live_policy_sha256 == digest;
        }
        if (role == "public_enrollment") {
            return fixture.live_public_sha256 == digest;
        }
        return role == "policy_image" && fixture.live_image_sha256 == digest;
    }
    [[nodiscard]] auto target_documents() const -> Result<TargetDocumentDigests> {
        if (!fixture.target_inputs_measured) {
            return std::unexpected{Error::denied};
        }
        return target_documents_from_manifest(fixture.plan, fixture.target_manifest);
    }
    [[nodiscard]] auto publication(const GuardProofKind kind)
        -> Result<LegacyRuntimePublicationBindings> {
        return select_runtime_publication(fixture.plan, fixture.epoch, kind, *this);
    }
    [[nodiscard]] auto kernel_closed() const -> bool {
        return fixture.original_masks_owned && fixture.original_outcome_lock_held &&
               fixture.outcomes_terminal && fixture.cgroups_empty && fixture.listener_absent;
    }
    [[nodiscard]] auto legacy_reproof(const std::string_view,
                                      const LegacyRuntimePublicationBindings &, const bool retired)
        -> Result<void> {
        if (retired) {
            ++fixture.post_retirement_reproofs;
        } else {
            ++fixture.pre_retirement_reproofs;
        }
        const bool authority_matches =
            retired ? fixture.replacement_authority_matches && !fixture.old_authority_alive
                    : fixture.old_authority_alive;
        return kernel_closed() && authority_matches ? Result<void>{}
                                                    : Result<void>{std::unexpected{Error::denied}};
    }
    [[nodiscard]] auto modern_reproof(const GuardReceipt &, const std::string_view evidence)
        -> Result<void> {
        ++fixture.modern_reproofs;
        return kernel_closed() && evidence == "kind=modern_settlement\nactive_committed_jobs=0\n"
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::denied}};
    }

    [[nodiscard]] auto original_documents_match() const -> bool {
        return document_matches("root_policy", fixture.plan.old_policy_sha256) &&
               document_matches("public_enrollment", fixture.plan.old_public_sha256) &&
               document_matches("policy_image", fixture.plan.old_profile_sha256);
    }
    [[nodiscard]] auto closed_state() -> Result<GuardReconciliation> {
        return reprove_closed_state(fixture.plan, fixture.epoch, *this);
    }
    [[nodiscard]] auto active_witness() const -> Result<CurrentPolicyWitness> {
        return fixture.active_witness.has_value()
                   ? parse_current_policy_witness(*fixture.active_witness)
                   : Result<CurrentPolicyWitness>{std::unexpected{Error::denied}};
    }
    [[nodiscard]] auto target_witness_matches(const CurrentPolicyWitness &witness) const -> bool {
        const auto target = target_documents();
        return target.has_value() && matches_target_witness(witness, fixture.plan, *target);
    }

    [[nodiscard]] auto completed_runtime_verified() -> bool {
        const auto close = receipt(GuardOperation::close, fixture.plan.old_epoch);
        return close.has_value() &&
               verify_completed_runtime_receipt(fixture.plan, close->proof_kind, *this).has_value();
    }
    [[nodiscard]] auto prepared_witness() const -> Result<CurrentPolicyWitness> {
        if (!fixture.published_witness.has_value() || !fixture.fresh_prepared_witness.has_value() ||
            !fixture.prepared_broker_closed) {
            return std::unexpected{Error::denied};
        }
        const auto published = parse_current_policy_witness(*fixture.published_witness);
        const auto fresh = parse_current_policy_witness(*fixture.fresh_prepared_witness);
        return published.has_value() && fresh.has_value() &&
                       current_policy_witnesses_match(*published, *fresh)
                   ? fresh
                   : Result<CurrentPolicyWitness>{std::unexpected{Error::denied}};
    }
};

[[nodiscard]] auto legacy_cold_proof(const UpgradeGuardTestBackend &backend) -> bool {
    return backend.active_committed_jobs == 0U && backend.boot_matches &&
           backend.executable_matches && backend.pidfd_matches && backend.cgroups_empty &&
           backend.helpers_retired && backend.listener_absent && backend.outcome_lock_matches &&
           backend.outcomes_terminal;
}
#endif

} // namespace

auto verify_historical_runtime_mask_transition(const HistoricalRuntimeMaskTransition &transition)
    -> Result<void> {
    const UpgradeMachine machine =
        transition.binding.machine == "main" ? UpgradeMachine::main : UpgradeMachine::laptop;
    const UpgradeGuardRequest request{
        .machine = machine,
        .candidate_sha256 = transition.binding.candidate_sha256,
        .plan_sha256 = transition.binding.plan_sha256,
    };
    if (!request_shape_is_valid(request)) {
        return std::unexpected{Error::denied};
    }
    const auto directory =
        root_owned_directory(std::filesystem::path{staging_root} /
                             std::string{machine_name(machine)} / request.plan_sha256);
    const auto encoded_plan = directory.has_value()
                                  ? read_private_regular(directory->get(), plan_name)
                                  : Result<std::string>{std::unexpected{directory.error()}};
    const auto plan = encoded_plan.has_value()
                          ? parse_upgrade_plan(*encoded_plan)
                          : Result<UpgradePlan>{std::unexpected{encoded_plan.error()}};
    if (!plan.has_value() || sha256_hex(*encoded_plan) != request.plan_sha256 ||
        plan->machine != machine || plan->candidate_sha256 != request.candidate_sha256 ||
        plan->nonce != transition.binding.nonce ||
        plan->boot_sha256 != transition.binding.boot_sha256 ||
        plan->old_policy_sha256 != transition.binding.old_policy_sha256 ||
        plan->target_generation != transition.binding.target_epoch ||
        plan->target_generation != transition.binding.target_policy_generation) {
        return std::unexpected{Error::denied};
    }
    const auto close = verified_close_receipt(*plan, request);
    const auto chain = verified_advance_chain(*plan, request, plan->target_generation);
    const GuardOperation operation =
        transition.binding.kind == HistoricalRuntimeMaskTransitionKind::cold
            ? GuardOperation::cold
            : GuardOperation::retire;
    const auto completed = published_receipt(*plan, request, operation, plan->target_generation);
    const auto evidence = completed.has_value()
                              ? published_evidence(request, *completed)
                              : Result<std::string>{std::unexpected{completed.error()}};
    const auto encoded_completed = completed.has_value()
                                       ? encode_guard_receipt(*completed)
                                       : Result<std::string>{std::unexpected{completed.error()}};
    const auto target = verified_staged_target_documents(*plan, request);
    const bool installed_target =
        target.has_value() &&
        root_regular_matches("/etc/omarchy-privilege/root-policy-v1.json", target->root_policy) &&
        root_regular_matches("/etc/omarchy-privilege/public-enrollment-v2.json",
                             target->public_enrollment) &&
        immutable_image_matches("/var/lib/omarchy-privilege/policy/profile.squashfs",
                                target->profile_image);
    PublishedGuardRecords records{*plan, request};
    const GuardProofKind expected_close =
        transition.binding.kind == HistoricalRuntimeMaskTransitionKind::cold
            ? GuardProofKind::legacy_closure
            : GuardProofKind::modern_settlement;
    const GuardProofKind expected_completed =
        transition.binding.kind == HistoricalRuntimeMaskTransitionKind::cold
            ? GuardProofKind::legacy_adoption
            : GuardProofKind::historical_retirement;
    return close.has_value() && chain.has_value() && completed.has_value() &&
                   evidence.has_value() && encoded_completed.has_value() && target.has_value() &&
                   installed_target && close->proof_kind == expected_close &&
                   completed->proof_kind == expected_completed &&
                   completed->evidence_sha256 == transition.binding.completed_evidence_sha256 &&
                   sha256_hex(*encoded_completed) == transition.binding.completed_receipt_sha256 &&
                   sha256_hex(*evidence) == transition.binding.completed_evidence_sha256 &&
                   target->root_policy == transition.binding.target_policy_sha256 &&
                   verify_completed_runtime_receipt(*plan, close->proof_kind, records).has_value()
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

auto execute_upgrade_guard(const UpgradeGuardRequest &request) -> Result<GuardReceipt> {
    if (!request_shape_is_valid(request)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::filesystem::path plan_directory = std::filesystem::path{staging_root} /
                                                 std::string{machine_name(request.machine)} /
                                                 request.plan_sha256;
    const auto directory = root_owned_directory(plan_directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto encoded_plan = read_private_regular(directory->get(), plan_name);
    if (!encoded_plan.has_value()) {
        return std::unexpected{encoded_plan.error()};
    }
    const auto plan = parse_upgrade_plan(*encoded_plan);
    if (!plan.has_value() || sha256_hex(*encoded_plan) != request.plan_sha256 ||
        plan->machine != request.machine || plan->candidate_sha256 != request.candidate_sha256) {
        return std::unexpected{Error::denied};
    }
    const bool must_be_old_epoch = request.operation == GuardOperation::inspect;
    const auto context = current_context(*plan, must_be_old_epoch);
    if (!context.has_value()) {
        return std::unexpected{context.error()};
    }
    if (request.operation == GuardOperation::inspect) {
        return execute_inspect(request, *plan, *context, directory->get());
    }
    if (request.operation == GuardOperation::reconcile) {
        return execute_reconcile(request, *plan, *context, directory->get());
    }
    if (request.operation == GuardOperation::close) {
        return execute_close(request, *plan, *context, directory->get());
    }
    if (request.operation == GuardOperation::advance) {
        return execute_advance(request, *plan, *context, directory->get());
    }
    if (request.operation == GuardOperation::retire) {
        return retire_runtime(request, *plan, *context);
    }
    if (request.operation == GuardOperation::cold) {
        return cold_adopt_runtime(request, *plan, *context, directory->get());
    }
    return std::unexpected{Error::denied};
}

#ifdef OMARCHY_PRIVILEGE_UPGRADE_GUARD_TEST_HARNESS
auto UpgradeGuardTestAccess::reconcile_dispatch(GuardReconciliationTestFixture &fixture)
    -> Result<GuardReconciliation> {
    std::optional<ActivationTransaction> transaction;
    if (fixture.transaction.has_value()) {
        const auto parsed = parse_activation_transaction(*fixture.transaction);
        if (!parsed.has_value()) {
            return std::unexpected{parsed.error()};
        }
        transaction = *parsed;
    }
    ReconciliationFixtureBackend backend{fixture};
    return reconcile_runtime_dispatch(fixture.plan, fixture.epoch, transaction, backend);
}

auto UpgradeGuardTestAccess::image_metadata_is_safe(const std::uint64_t links,
                                                    const std::int64_t size, const bool root_owned,
                                                    const bool writable_by_others,
                                                    const bool regular) -> bool {
    struct stat metadata{};
    metadata.st_nlink = links;
    metadata.st_size = size;
    metadata.st_uid = root_owned ? 0U : 1000U;
    metadata.st_mode =
        (regular ? static_cast<unsigned int>(S_IFREG) : static_cast<unsigned int>(S_IFDIR)) |
        0600U | (writable_by_others ? 0022U : 0U);
    return safe_image_metadata(metadata);
}

auto UpgradeGuardTestAccess::close_legacy(UpgradeGuardTestBackend &backend) -> Result<void> {
    return legacy_cold_proof(backend) ? Result<void>{}
                                      : Result<void>{std::unexpected{Error::denied}};
}

auto UpgradeGuardTestAccess::cold_adopt(UpgradeGuardTestBackend &backend) -> Result<void> {
    if (!backend.legacy_closure_proved || !backend.close_receipt_proved ||
        backend.contiguous_advance_receipts != backend.required_advance_receipts ||
        !backend.old_authority_retired || !backend.old_helpers_retired ||
        !legacy_cold_proof(backend)) {
        return std::unexpected{Error::denied};
    }
    ++backend.ledger_initializations;
    ++backend.publication_attempts;
    return {};
}

auto UpgradeGuardTestAccess::advance(UpgradeGuardTestBackend &backend) -> Result<void> {
    if (!backend.close_receipt_proved ||
        backend.acknowledgement != GuardReconciliation::old_closed || backend.before_epoch == 0U ||
        backend.after_epoch != backend.before_epoch || !legacy_cold_proof(backend)) {
        return std::unexpected{Error::denied};
    }
    ++backend.maintenance_transitions;
    ++backend.after_epoch;
    return {};
}

auto UpgradeGuardTestAccess::retire(UpgradeGuardTestBackend &backend) -> Result<void> {
    if (!backend.modern_settlement_proved || !backend.close_receipt_proved ||
        backend.contiguous_advance_receipts != backend.required_advance_receipts ||
        backend.after_epoch <= backend.before_epoch) {
        return std::unexpected{Error::denied};
    }
    ++backend.historical_retirements;
    return {};
}

auto UpgradeGuardTestAccess::modern_retire_fence_is_valid(
    const bool reconciliation, const bool chain, const bool transition_present,
    const bool cold_transition_valid, const bool historical_valid, const bool current_masks_valid,
    const bool current_cold_valid) -> bool {
    return omarchy::privilege::modern_retire_fence_is_valid(
        reconciliation, chain, transition_present, cold_transition_valid, historical_valid,
        current_masks_valid, current_cold_valid);
}

auto UpgradeGuardTestAccess::no_owned_stock_authority_matches(
    const UpgradePlan &plan, const ProcessId authority_pid,
    const std::vector<ProcessId> &cgroup_members) -> bool {
    return omarchy::privilege::no_owned_stock_authority_matches(plan, authority_pid,
                                                                cgroup_members);
}

auto UpgradeGuardTestAccess::historical_transition_producer_phase_is_valid(
    const UpgradePlan &plan, const std::string_view boot_sha256, const PolicyGeneration epoch,
    const PolicyGeneration policy_generation, const PolicyGeneration close_policy_generation,
    const bool old_documents) -> bool {
    return historical_transition_producer_phase_matches(plan, boot_sha256, epoch, policy_generation,
                                                        close_policy_generation, old_documents);
}

auto UpgradeGuardTestAccess::historical_transition_repair_publication_is_valid(
    GuardReconciliationTestFixture &fixture, const GuardProofKind close_kind) -> bool {
    ReconciliationFixtureBackend backend{fixture};
    return select_runtime_publication(fixture.plan, fixture.epoch, close_kind, backend).has_value();
}

auto UpgradeGuardTestAccess::receipt_factory_accepts_close_and_lagging_advance() -> bool {
    const std::string digest(64U, 'a');
    UpgradePlan plan{};
    plan.nonce = digest;
    const UpgradeGuardRequest close_request{
        .operation = GuardOperation::close,
        .machine = UpgradeMachine::main,
        .candidate_sha256 = digest,
        .plan_sha256 = digest,
    };
    const auto close =
        build_guard_receipt(close_request, plan, digest, 7U, 7U, 6U, GuardProofKind::legacy_closure,
                            GuardReconciliation::not_applicable, "evidence\n");
    const UpgradeGuardRequest advance_request{
        .operation = GuardOperation::advance,
        .machine = UpgradeMachine::main,
        .candidate_sha256 = digest,
        .plan_sha256 = digest,
    };
    const auto advance = build_guard_receipt(advance_request, plan, digest, 7U, 8U, 6U,
                                             GuardProofKind::epoch_transition,
                                             GuardReconciliation::not_applicable, "evidence\n");
    const auto close_encoded = encode_guard_receipt(close);
    const auto advance_encoded = encode_guard_receipt(advance);
    return close_encoded.has_value() && advance_encoded.has_value() &&
           parse_guard_receipt(*close_encoded).has_value() &&
           parse_guard_receipt(*advance_encoded).has_value();
}

auto UpgradeGuardTestAccess::retained_namespace_matches_current_process_for_test() -> Result<bool> {
    const ProcessId pid{::getpid()};
    const auto start = process_start_identity(pid);
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "ns/mnt";
    Descriptor mount_namespace{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
    if (!start.has_value() || mount_namespace.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const MaintenanceAuthorityObservation current{
        .process = {.uid = 0U, .pid = pid, .start_identity = *start},
        .mount_namespace = 0U,
        .system_bus_owner = {},
        .host_mount_namespace = 0U,
    };
    const RetainedAuthority retained{
        .process = {.uid = 0U, .pid = pid, .start_identity = *start},
        .system_bus_owner = {},
        .pidfd = Descriptor{-1},
        .mount_namespace = std::move(mount_namespace),
    };
    return replacement_reuses_retained_namespace(current, retained);
}

auto UpgradeGuardTestAccess::reconcile_for_mutation(UpgradeGuardTestBackend &backend)
    -> Result<void> {
    return backend.acknowledgement == GuardReconciliation::old_closed
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}
#endif

} // namespace omarchy::privilege
