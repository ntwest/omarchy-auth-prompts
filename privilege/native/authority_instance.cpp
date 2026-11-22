#include <cstdio>

#include "authentication_settlement.hpp"
#include "authority_instance.hpp"
#include "lifecycle_lock.hpp"
#include "policy_image.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/random.h>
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

constexpr char mode_path[] = "/var/lib/omarchy-privilege/mode";
constexpr char instance_path[] = "/run/omarchy-privilege/authority-instance-v1";
constexpr char managed_dropin_path[]{
    "/run/systemd/system/polkit.service.d/50-omarchy-policy-snapshot.conf",
};
constexpr char transition_helper_path[] = "/usr/lib/omarchy-privilege/policy-transition";
constexpr std::array<std::string_view, policy_source_directory_count> policy_targets{
    "/etc/polkit-1/actions",
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/actions",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/actions",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/actions",
    "/usr/share/polkit-1/rules.d",
};

struct RecordedInstance final {
    ProfileId profile;
    BootIdentity boot;
    PolicyGeneration generation{};
    ProcessIdentity process;
    NamespaceIdentity mount_namespace{};
    Bytes bus_owner;
    Bytes snapshot_digest;
    Bytes snapshot_verity_digest;
    std::uint64_t snapshot_device{};
    std::uint64_t snapshot_inode{};
    std::string package_version;
    std::filesystem::path authority_executable;
    std::filesystem::path snapshot_image;
    Bytes serialized_digest;
};

auto stock_polkit_packages() -> const std::array<StockPolkitPackage, 2U> & {
    static const std::array<StockPolkitPackage, 2U> packages{
        StockPolkitPackage{
            .release = StockPolkitVersion::version_127_3,
            .version = "127-3",
            .authority_executable = "/usr/lib/polkit-1/polkitd",
            .package_description = "/var/lib/pacman/local/polkit-127-3/desc",
        },
        StockPolkitPackage{
            .release = StockPolkitVersion::version_128_1,
            .version = "128-1",
            .authority_executable = "/usr/lib/polkit-1/polkitd",
            .package_description = "/var/lib/pacman/local/polkit-128-1/desc",
        },
    };
    return packages;
}

auto report_stage(const char *const stage) -> void {
    const char *const enabled = ::getenv("OMARCHY_PRIVILEGE_POLICY_DIAGNOSTIC");
    if (::geteuid() == 0 && enabled != nullptr && std::string_view{enabled} == "1") {
        (void)::fputs("authority_stage=", stderr);
        (void)::fputs(stage, stderr);
        (void)::fputc('\n', stderr);
    }
}

auto secure_root_ancestors(const std::filesystem::path &path) -> bool {
    std::filesystem::path current = path.parent_path();
    while (!current.empty()) {
        struct stat metadata{};
        if (::lstat(current.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
            return false;
        }
        if (current == current.root_path()) {
            return true;
        }
        current = current.parent_path();
    }
    return false;
}

// A removed managed drop-in may leave its parent directory behind, or systemd may have removed
// that directory as well. Every existing component must still be a root-owned, non-writable
// directory; an ENOENT component proves all remaining components are absent.
auto secure_root_ancestors_or_missing(const std::filesystem::path &path) -> bool {
    std::filesystem::path current = path.root_path();
    for (const auto &component : path.relative_path()) {
        current /= component;
        struct stat metadata{};
        if (::lstat(current.c_str(), &metadata) != 0) {
            return errno == ENOENT;
        }
        if (!S_ISDIR(metadata.st_mode) || metadata.st_uid != 0U ||
            (static_cast<unsigned int>(metadata.st_mode) &
             (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U) {
            return false;
        }
    }
    return true;
}

auto is_genuinely_absent(const std::filesystem::path &path) -> bool {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) == 0 || errno != ENOENT) {
        return false;
    }
    return secure_root_ancestors_or_missing(path.parent_path());
}

[[nodiscard]] auto admission_handoff_mode_permissions_are_safe(const mode_t permissions) -> bool {
    return permissions == 0600U || permissions == 0644U;
}

auto read_pinned_regular_file(const std::filesystem::path &path, const bool root_owned)
    -> Result<std::string> {
    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        (root_owned &&
         (metadata.st_uid != 0 || !secure_root_ancestors(path) ||
          (static_cast<unsigned int>(metadata.st_mode) &
           (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U))) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 || opened_metadata.st_dev != metadata.st_dev ||
        opened_metadata.st_ino != metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    std::string contents;
    std::array<char, 4096> buffer{};
    for (;;) {
        const auto count = ::read(descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        const auto byte_count = static_cast<std::size_t>(count);
        if (contents.size() + byte_count > 1'048'576U) {
            (void)::close(descriptor);
            return std::unexpected{Error::invalid_input};
        }
        contents.append(buffer.data(), byte_count);
    }
    if (::close(descriptor) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return contents;
}

auto read_root_file(const std::filesystem::path &path) -> Result<std::string> {
    return read_pinned_regular_file(path, true);
}

[[nodiscard]] auto write_all(const int descriptor, const std::string_view contents) -> bool {
    std::size_t offset{};
    while (offset < contents.size()) {
        const auto written =
            ::write(descriptor, contents.data() + offset, contents.size() - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (written == 0) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

[[nodiscard]] auto temporary_mode_name() -> Result<std::string> {
    std::array<std::byte, 16U> nonce{};
    std::size_t offset{};
    while (offset < nonce.size()) {
        const auto count = ::getrandom(nonce.data() + offset, nonce.size() - offset, 0U);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            return std::unexpected{Error::unavailable};
        }
        offset += static_cast<std::size_t>(count);
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string name{".mode.handoff."};
    name.reserve(name.size() + nonce.size() * 2U);
    for (const std::byte byte : nonce) {
        const auto value = std::to_integer<unsigned int>(byte);
        name.push_back(digits[value >> 4U]);
        name.push_back(digits[value & 0x0fU]);
    }
    return name;
}

auto read_proc_file(const ProcessId pid, const std::string_view leaf) -> Result<std::string> {
    if (pid <= 0 || (leaf != "stat" && leaf != "mountinfo" && leaf != "status")) {
        return std::unexpected{Error::invalid_input};
    }
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / std::string{leaf};
    return read_pinned_regular_file(path, false);
}

auto valid_hex(const std::string_view value) -> bool {
    return std::ranges::all_of(value, [](const char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    });
}

auto parse_hex(const std::string_view value) -> Result<Bytes> {
    if (value.empty() || value.size() % 2U != 0U || !valid_hex(value)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes bytes;
    bytes.reserve(value.size() / 2U);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        const unsigned char high = value[index] <= '9'
                                       ? static_cast<unsigned char>(value[index] - '0')
                                       : static_cast<unsigned char>(value[index] - 'a' + 10);
        const unsigned char low = value[index + 1U] <= '9'
                                      ? static_cast<unsigned char>(value[index + 1U] - '0')
                                      : static_cast<unsigned char>(value[index + 1U] - 'a' + 10);
        const auto combined =
            (static_cast<std::uint32_t>(high) << 4U) | static_cast<std::uint32_t>(low);
        bytes.push_back(static_cast<std::byte>(combined));
    }
    return bytes;
}

auto parse_unsigned(const std::string_view value) -> Result<std::uint64_t> {
    if (value.empty() || !std::ranges::all_of(value, [](const char character) {
            return character >= '0' && character <= '9';
        })) {
        return std::unexpected{Error::invalid_input};
    }
    std::uint64_t number{};
    for (const char character : value) {
        const auto digit = static_cast<std::uint64_t>(character - '0');
        if (number > (UINT64_MAX - digit) / 10U) {
            return std::unexpected{Error::invalid_input};
        }
        number = number * 10U + digit;
    }
    return number;
}

auto parse_positive_canonical_unsigned(const std::string_view value) -> Result<std::uint64_t> {
    if (value.size() > 1U && value.front() == '0') {
        return std::unexpected{Error::invalid_input};
    }
    auto number = parse_unsigned(value);
    if (!number.has_value() || *number == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    return number;
}

auto read_busctl_output(const int read_descriptor, const auto child) -> Result<std::string> {
    std::string output;
    std::array<char, 256> buffer{};
    for (;;) {
        const auto count = ::read(read_descriptor, buffer.data(), buffer.size());
        if (count < 0) {
            (void)::close(read_descriptor);
            return std::unexpected{Error::unavailable};
        }
        if (count == 0) {
            break;
        }
        output.append(buffer.data(), static_cast<std::size_t>(count));
        if (output.size() > 512U) {
            (void)::close(read_descriptor);
            return std::unexpected{Error::invalid_input};
        }
    }
    const int close_result = ::close(read_descriptor);
    int status{};
    if (close_result != 0 || ::waitpid(child, &status, 0) != child || status != 0) {
        return std::unexpected{Error::unavailable};
    }
    return output;
}

auto current_bus_owner() -> Result<Bytes> {
    std::array<int, 2> pipe_descriptors{};
    if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        if (::dup2(pipe_descriptors[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        ::execl("/usr/bin/busctl", "busctl", "--system", "--timeout=500ms", "--no-pager",
                "--no-legend", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "GetNameOwner", "s", "org.freedesktop.PolicyKit1", nullptr);
        _exit(127);
    }
    (void)::close(pipe_descriptors[1]);
    auto output = read_busctl_output(pipe_descriptors[0], child);
    if (!output.has_value()) {
        return std::unexpected{output.error()};
    }
    const std::size_t first_quote = output->find('"');
    const std::size_t second_quote =
        first_quote == std::string::npos ? first_quote : output->find('"', first_quote + 1U);
    if (first_quote == std::string::npos || second_quote == std::string::npos ||
        output->find('"', second_quote + 1U) != std::string::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string_view owner{output->data() + first_quote + 1U,
                                 second_quote - first_quote - 1U};
    if (!owner.starts_with(":1.") || owner.size() > 128U) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(owner.size());
    for (const char character : owner) {
        result.push_back(static_cast<std::byte>(character));
    }
    return result;
}

auto bus_owner_pid(const Bytes &owner) -> Result<ProcessId> {
    std::string owner_text;
    owner_text.reserve(owner.size());
    for (const std::byte character : owner) {
        owner_text.push_back(static_cast<char>(std::to_integer<unsigned char>(character)));
    }
    std::array<int, 2> pipe_descriptors{};
    if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        if (::dup2(pipe_descriptors[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        ::execl("/usr/bin/busctl", "busctl", "--system", "--timeout=500ms", "--no-pager",
                "--no-legend", "call", "org.freedesktop.DBus", "/org/freedesktop/DBus",
                "org.freedesktop.DBus", "GetConnectionUnixProcessID", "s", owner_text.c_str(),
                nullptr);
        _exit(127);
    }
    (void)::close(pipe_descriptors[1]);
    auto output = read_busctl_output(pipe_descriptors[0], child);
    if (!output.has_value() || !output->starts_with("u ")) {
        return std::unexpected{Error::unavailable};
    }
    std::string_view pid_text{*output};
    pid_text.remove_prefix(2U);
    if (!pid_text.ends_with('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    pid_text.remove_suffix(1U);
    auto pid = parse_unsigned(pid_text);
    if (!pid.has_value() || *pid == 0U || *pid > static_cast<std::uint64_t>(INT32_MAX)) {
        return std::unexpected{Error::invalid_input};
    }
    return static_cast<ProcessId>(*pid);
}

auto parse_instance(const std::string &contents) -> Result<RecordedInstance> {
    std::array<std::string_view, 15> fields{};
    std::size_t line_index{};
    std::size_t cursor{};
    while (cursor < contents.size() && line_index < fields.size()) {
        const std::size_t next = contents.find('\n', cursor);
        if (next == std::string::npos) {
            fields[line_index] = std::string_view{contents}.substr(cursor);
            ++line_index;
            break;
        }
        fields[line_index] = std::string_view{contents}.substr(cursor, next - cursor);
        ++line_index;
        cursor = next + 1U;
    }
    if (line_index != fields.size() || fields[0] != "version=1") {
        return std::unexpected{Error::invalid_input};
    }
    constexpr std::array<std::string_view, 14> prefixes{
        "profile=",
        "pid=",
        "start=",
        "mount_namespace=",
        "bus_owner=",
        "snapshot_sha256=",
        "snapshot_verity_sha256=",
        "snapshot_device=",
        "snapshot_inode=",
        "polkit_package=",
        "authority_executable=",
        "snapshot_image=",
        "boot_sha256=",
        "generation=",
    };
    for (std::size_t index = 0U; index < prefixes.size(); ++index) {
        if (!fields[index + 1U].starts_with(prefixes[index])) {
            return std::unexpected{Error::invalid_input};
        }
    }
    auto boot = parse_hex(fields[13].substr(prefixes[12].size()));
    auto generation = parse_unsigned(fields[14].substr(prefixes[13].size()));
    auto profile = parse_hex(fields[1].substr(prefixes[0].size()));
    auto pid = parse_unsigned(fields[2].substr(prefixes[1].size()));
    auto start = parse_unsigned(fields[3].substr(prefixes[2].size()));
    auto mount_namespace = parse_unsigned(fields[4].substr(prefixes[3].size()));
    auto snapshot = parse_hex(fields[6].substr(prefixes[5].size()));
    auto snapshot_verity = parse_hex(fields[7].substr(prefixes[6].size()));
    auto snapshot_device = parse_unsigned(fields[8].substr(prefixes[7].size()));
    auto snapshot_inode = parse_unsigned(fields[9].substr(prefixes[8].size()));
    const std::string_view owner = fields[5].substr(prefixes[4].size());
    const std::string_view package_version = fields[10].substr(prefixes[9].size());
    const std::filesystem::path authority_executable{fields[11].substr(prefixes[10].size())};
    const std::filesystem::path snapshot_image{fields[12].substr(prefixes[11].size())};
    const auto supported_package = supported_stock_polkit_package(package_version);
    if (!boot.has_value() || boot->size() != 32U || !generation.has_value() ||
        !profile.has_value() || !pid.has_value() || !start.has_value() ||
        !mount_namespace.has_value() || !snapshot.has_value() || !snapshot_verity.has_value() ||
        !snapshot_device.has_value() || !snapshot_inode.has_value() || snapshot->size() != 32U ||
        snapshot_verity->size() != 32U || *snapshot_device == 0U || *snapshot_inode == 0U ||
        owner.size() < 4U || !owner.starts_with(":1.") || !supported_package.has_value() ||
        authority_executable != supported_package->authority_executable ||
        !snapshot_image.is_absolute()) {
        return std::unexpected{Error::invalid_input};
    }
    if (*pid == 0U || *pid > static_cast<std::uint64_t>(INT32_MAX)) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes bus_owner;
    bus_owner.reserve(owner.size());
    for (const char character : owner) {
        bus_owner.push_back(static_cast<std::byte>(character));
    }
    return RecordedInstance{
        .profile = ProfileId{.value = std::move(*profile)},
        .boot = BootIdentity{.value = std::move(*boot)},
        .generation = *generation,
        .process =
            ProcessIdentity{
                .uid = 0U,
                .pid = static_cast<ProcessId>(*pid),
                .start_identity = *start,
            },
        .mount_namespace = *mount_namespace,
        .bus_owner = std::move(bus_owner),
        .snapshot_digest = std::move(*snapshot),
        .snapshot_verity_digest = std::move(*snapshot_verity),
        .snapshot_device = *snapshot_device,
        .snapshot_inode = *snapshot_inode,
        .package_version = std::string{package_version},
        .authority_executable = authority_executable,
        .snapshot_image = snapshot_image,
        .serialized_digest = {},
    };
}

auto record_matches_instance(const RecordedInstance &record, const AuthorityInstance &instance)
    -> bool {
    return record.profile.value == instance.profile.value &&
           record.boot.value == instance.broker_boot_identity.value &&
           record.generation == instance.policy_generation &&
           record.process.pid == instance.authority_process.pid &&
           record.process.start_identity == instance.authority_process.start_identity &&
           record.mount_namespace == instance.mount_namespace &&
           record.bus_owner == instance.system_bus_owner &&
           record.snapshot_digest == instance.policy_snapshot_digest &&
           record.snapshot_verity_digest == instance.policy_snapshot_verity_digest &&
           record.snapshot_device == instance.policy_snapshot_device &&
           record.snapshot_inode == instance.policy_snapshot_inode;
}

auto observed_start_identity(const ProcessId pid) -> Result<ProcessStartIdentity> {
    auto contents = read_proc_file(pid, "stat");
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    const std::size_t close_parenthesis = contents->rfind(')');
    if (close_parenthesis == std::string::npos) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<std::string_view> fields;
    std::string_view remaining{*contents};
    remaining.remove_prefix(close_parenthesis + 2U);
    while (!remaining.empty()) {
        const std::size_t delimiter = remaining.find(' ');
        fields.push_back(remaining.substr(0U, delimiter));
        if (delimiter == std::string_view::npos) {
            break;
        }
        remaining.remove_prefix(delimiter + 1U);
    }
    if (fields.size() <= 19U) {
        return std::unexpected{Error::invalid_input};
    }
    return parse_unsigned(fields[19]);
}

auto observed_mount_namespace(const ProcessId pid) -> Result<NamespaceIdentity> {
    const std::filesystem::path path =
        std::filesystem::path{"/proc"} / std::to_string(pid) / "ns/mnt";
    struct stat metadata{};
    if (::stat(path.c_str(), &metadata) != 0 || metadata.st_ino == 0U) {
        return std::unexpected{Error::unavailable};
    }
    return static_cast<NamespaceIdentity>(metadata.st_ino);
}

auto stock_polkit_identity(const ProcessId pid, const std::filesystem::path &expected_executable,
                           const std::string &expected_version) -> Result<void> {
    const auto supported_package = supported_stock_polkit_package(expected_version);
    std::error_code error;
    const std::filesystem::path observed = std::filesystem::read_symlink(
        std::filesystem::path{"/proc"} / std::to_string(pid) / "exe", error);
    if (!supported_package.has_value() || error || observed != expected_executable ||
        expected_executable != supported_package->authority_executable) {
        return std::unexpected{Error::denied};
    }
    auto package = read_root_file(supported_package->package_description);
    std::string expected_version_field{"%VERSION%\n"};
    expected_version_field += supported_package->version;
    expected_version_field += '\n';
    if (!package.has_value() || !package->contains("%NAME%\npolkit\n") ||
        !package->contains(expected_version_field)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto parse_maintenance_uid_line(const std::string_view line) -> Result<UserId> {
    if (!line.starts_with("Uid:\t")) {
        return std::unexpected{Error::invalid_input};
    }
    std::array<UserId, 4U> values{};
    std::string_view remaining = line.substr(5U);
    for (std::size_t index{}; index < values.size(); ++index) {
        const std::size_t delimiter = remaining.find('\t');
        const bool final_field = index + 1U == values.size();
        if ((final_field && delimiter != std::string_view::npos) ||
            (!final_field && delimiter == std::string_view::npos)) {
            return std::unexpected{Error::invalid_input};
        }
        const auto parsed = parse_unsigned(remaining.substr(0U, delimiter));
        if (!parsed.has_value() || *parsed > std::numeric_limits<UserId>::max()) {
            return std::unexpected{Error::invalid_input};
        }
        values[index] = static_cast<UserId>(*parsed);
        if (!final_field) {
            remaining.remove_prefix(delimiter + 1U);
        }
    }
    if (!std::ranges::all_of(
            values, [first = values.front()](const UserId value) { return value == first; })) {
        return std::unexpected{Error::invalid_input};
    }
    return values.front();
}

auto maintenance_process_uid(const std::string_view status) -> Result<UserId> {
    const std::size_t uid_start = status.find("Uid:");
    if (uid_start == std::string_view::npos ||
        status.find("Uid:", uid_start + 1U) != std::string_view::npos ||
        (uid_start != 0U && status[uid_start - 1U] != '\n')) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t uid_end = status.find('\n', uid_start);
    return parse_maintenance_uid_line(status.substr(uid_start, uid_end - uid_start));
}

auto split_words(const std::string_view line) -> std::vector<std::string_view> {
    std::vector<std::string_view> words;
    std::size_t cursor{};
    while (cursor < line.size()) {
        while (cursor < line.size() && line[cursor] == ' ') {
            ++cursor;
        }
        if (cursor == line.size()) {
            break;
        }
        const std::size_t next = line.find(' ', cursor);
        words.push_back(line.substr(cursor, next - cursor));
        if (next == std::string_view::npos) {
            break;
        }
        cursor = next + 1U;
    }
    return words;
}

auto stock_authority_has_no_managed_policy_mounts(const ProcessId pid) -> Result<void> {
    const auto contents = read_proc_file(pid, "mountinfo");
    if (!contents.has_value()) {
        return std::unexpected{contents.error()};
    }
    std::size_t cursor{};
    while (cursor < contents->size()) {
        const std::size_t next = contents->find('\n', cursor);
        const std::string_view line = std::string_view{*contents}.substr(cursor, next - cursor);
        const std::size_t separator = line.find(" - ");
        if (separator == std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const auto before = split_words(line.substr(0U, separator));
        const auto after = split_words(line.substr(separator + 3U));
        if (before.size() < 5U || after.size() < 2U) {
            return std::unexpected{Error::invalid_input};
        }
        const bool policy_target =
            std::ranges::any_of(policy_targets, [&before](const std::string_view target) {
                return before[4] == target;
            });
        if (policy_target && after[0] == "squashfs" && after[1].starts_with("/dev/loop")) {
            return std::unexpected{Error::denied};
        }
        if (next == std::string_view::npos) {
            break;
        }
        cursor = next + 1U;
    }
    return {};
}

auto valid_manifest(const ProfileManifest &manifest) -> bool {
    return manifest.capture_boot_identity.value.size() == 32U && manifest.id.value.size() == 64U &&
           manifest.source_tree_digest.size() == 32U && manifest.image_digest.size() == 32U &&
           manifest.verity_digest.size() == 32U &&
           manifest.reviewed_non_retention_evidence.size() == 32U && !manifest.mappings.empty();
}

auto matching_manifest(const ProfileManifest &left, const ProfileManifest &right) -> bool {
    return left.id.value == right.id.value && left.source_directories == right.source_directories &&
           left.compiled_action_directory == right.compiled_action_directory &&
           left.compiled_rules_directory == right.compiled_rules_directory &&
           left.source_build_path == right.source_build_path &&
           left.image_path == right.image_path && left.enrollment_path == right.enrollment_path &&
           left.review_evidence_path == right.review_evidence_path &&
           left.source_tree_digest == right.source_tree_digest &&
           left.image_digest == right.image_digest && left.verity_digest == right.verity_digest &&
           left.reviewed_non_retention_evidence == right.reviewed_non_retention_evidence &&
           left.mappings == right.mappings && left.capture_epoch == right.capture_epoch &&
           left.capture_boot_identity.value == right.capture_boot_identity.value;
}

auto recapture_manifest(const ProfileManifest &manifest) -> Result<ProfileManifest> {
    const ProfileSources sources{
        .source_directories = manifest.source_directories,
        .compiled_action_directory = manifest.compiled_action_directory,
        .compiled_rules_directory = manifest.compiled_rules_directory,
        .source_build_path = manifest.source_build_path,
        .image_path = manifest.image_path,
        .enrollment_path = manifest.enrollment_path,
        .review_evidence_path = manifest.review_evidence_path,
    };
    return capture_profile(sources);
}

auto hex_encode(const Bytes &value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte value_byte : value) {
        const auto byte_value = std::to_integer<unsigned char>(value_byte);
        result.push_back(digits[byte_value >> 4U]);
        result.push_back(digits[byte_value & 0x0fU]);
    }
    return result;
}

struct PreparedTransitionReceipt final {
    ProfileId profile;
    PolicyGeneration profile_epoch{};
    PolicyGeneration active_instance_generation{};
    Bytes authority_record_digest;
};

auto parse_prepared_transition_receipt(const std::string_view output)
    -> Result<PreparedTransitionReceipt> {
    constexpr std::string_view profile_prefix{"prepared profile_id="};
    constexpr std::string_view epoch_prefix{" profile_epoch="};
    constexpr std::string_view generation_prefix{" active_instance_generation="};
    constexpr std::string_view digest_prefix{" authority_instance_sha256="};
    if (!output.starts_with(profile_prefix) || !output.ends_with('\n')) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t profile_start = profile_prefix.size();
    const std::size_t epoch_start = output.find(epoch_prefix, profile_start);
    if (epoch_start == std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t epoch_value_start = epoch_start + epoch_prefix.size();
    const std::size_t generation_start = output.find(generation_prefix, epoch_value_start);
    if (generation_start == std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t generation_value_start = generation_start + generation_prefix.size();
    const std::size_t digest_start = output.find(digest_prefix, generation_value_start);
    if (digest_start == std::string_view::npos) {
        return std::unexpected{Error::invalid_input};
    }
    const std::size_t digest_value_start = digest_start + digest_prefix.size();
    const std::string_view profile_hex = output.substr(profile_start, epoch_start - profile_start);
    const std::string_view epoch_text =
        output.substr(epoch_value_start, generation_start - epoch_value_start);
    const std::string_view generation_text =
        output.substr(generation_value_start, digest_start - generation_value_start);
    const std::string_view digest_hex =
        output.substr(digest_value_start, output.size() - digest_value_start - 1U);
    auto profile = parse_hex(profile_hex);
    auto profile_epoch = parse_positive_canonical_unsigned(epoch_text);
    auto active_instance_generation = parse_positive_canonical_unsigned(generation_text);
    auto authority_record_digest = parse_hex(digest_hex);
    if (!profile.has_value() || profile->size() != 64U || !profile_epoch.has_value() ||
        !active_instance_generation.has_value() || !authority_record_digest.has_value() ||
        authority_record_digest->size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    return PreparedTransitionReceipt{
        .profile = ProfileId{.value = std::move(*profile)},
        .profile_epoch = *profile_epoch,
        .active_instance_generation = *active_instance_generation,
        .authority_record_digest = std::move(*authority_record_digest),
    };
}

auto trusted_transition_helper() -> Result<int> {
    struct stat metadata{};
    const std::filesystem::path helper{transition_helper_path};
    if (::lstat(helper.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != 0 || !secure_root_ancestors(helper) ||
        (static_cast<unsigned int>(metadata.st_mode) &
         (static_cast<unsigned int>(S_IWGRP) | static_cast<unsigned int>(S_IWOTH))) != 0U ||
        (metadata.st_mode & S_IXUSR) == 0) {
        return std::unexpected{Error::denied};
    }
    const int descriptor = ::open(helper.c_str(), O_RDONLY | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat opened_metadata{};
    if (::fstat(descriptor, &opened_metadata) != 0 || opened_metadata.st_dev != metadata.st_dev ||
        opened_metadata.st_ino != metadata.st_ino) {
        (void)::close(descriptor);
        return std::unexpected{Error::denied};
    }
    return descriptor;
}

[[nodiscard]] auto is_profile_transition(const std::string_view operation) -> bool {
    return operation == "activate" || operation == "prepare" || operation == "reprepare";
}

auto run_transition(const std::string_view operation, const ProfileManifest *const manifest)
    -> Result<std::string> {
    const bool has_manifest = is_profile_transition(operation);
    if (!has_manifest && operation != "maintenance" && operation != "teardown") {
        return std::unexpected{Error::invalid_input};
    }
    std::string image_path;
    std::string image_digest;
    std::string verity_digest;
    std::string profile_digest;
    std::string boot_digest;
    std::string generation;
    if (has_manifest) {
        if (manifest == nullptr || manifest->image_path.native().size() > 4096U) {
            return std::unexpected{Error::invalid_input};
        }
        image_path = manifest->image_path.native();
        image_digest = hex_encode(manifest->image_digest);
        verity_digest = hex_encode(manifest->verity_digest);
        profile_digest = hex_encode(manifest->id.value);
        boot_digest = hex_encode(manifest->capture_boot_identity.value);
        generation = std::to_string(manifest->capture_epoch);
    }
    auto helper = trusted_transition_helper();
    if (!helper.has_value()) {
        return std::unexpected{helper.error()};
    }
    std::array<int, 2> pipe_descriptors{};
    if (::pipe2(pipe_descriptors.data(), O_CLOEXEC) != 0) {
        (void)::close(*helper);
        return std::unexpected{Error::unavailable};
    }
    const auto child = ::fork();
    if (child < 0) {
        (void)::close(*helper);
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        if (::dup2(pipe_descriptors[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        (void)::close(pipe_descriptors[0]);
        (void)::close(pipe_descriptors[1]);
        char program_name[] = "policy-transition";
        char activate_operation[] = "activate";
        char prepare_operation[] = "prepare";
        char reprepare_operation[] = "reprepare";
        char maintenance_operation[] = "maintenance";
        char teardown_operation[] = "teardown";
        char *const environment[] = {nullptr};
        if (has_manifest) {
            char *const arguments[] = {
                program_name,
                operation == "activate"  ? activate_operation
                : operation == "prepare" ? prepare_operation
                                         : reprepare_operation,
                image_path.data(),
                image_digest.data(),
                verity_digest.data(),
                profile_digest.data(),
                boot_digest.data(),
                generation.data(),
                nullptr,
            };
            (void)::fexecve(*helper, arguments, environment);
        } else {
            char *const arguments[] = {
                program_name,
                operation == "teardown" ? teardown_operation : maintenance_operation,
                nullptr,
            };
            (void)::fexecve(*helper, arguments, environment);
        }
        _exit(127);
    }
    (void)::close(*helper);
    (void)::close(pipe_descriptors[1]);
    return read_busctl_output(pipe_descriptors[0], child);
}

auto current_record(const std::string_view expected_mode = "enabled\n")
    -> Result<RecordedInstance> {
    if (::geteuid() != 0) {
        report_stage("record_euid");
        return std::unexpected{Error::denied};
    }
    auto mode = read_root_file(std::filesystem::path{mode_path});
    if (!mode.has_value()) {
        report_stage("record_mode_read");
        return std::unexpected{Error::denied};
    }
    if (*mode != expected_mode) {
        report_stage("record_mode_value");
        return std::unexpected{Error::denied};
    }
    auto contents = read_root_file(std::filesystem::path{instance_path});
    if (!contents.has_value()) {
        report_stage("record_instance_read");
        return std::unexpected{contents.error()};
    }
    auto serialized_digest = authority_record_digest(*contents);
    if (!serialized_digest.has_value()) {
        report_stage("record_instance_digest");
        return std::unexpected{serialized_digest.error()};
    }
    auto instance = parse_instance(*contents);
    if (!instance.has_value()) {
        report_stage("record_instance_parse");
        return std::unexpected{instance.error()};
    }
    instance->serialized_digest = std::move(*serialized_digest);
    return instance;
}

auto verify_bus_binding(const RecordedInstance &record, const AuthorityInstance &instance,
                        const Result<Bytes> &bus_owner, const Result<ProcessId> &bus_pid)
    -> Result<void> {
    if (!bus_owner.has_value()) {
        report_stage("verify_bus_owner_read");
        return std::unexpected{Error::denied};
    }
    if (!bus_pid.has_value()) {
        report_stage("verify_bus_pid_read");
        return std::unexpected{Error::denied};
    }
    if (record.bus_owner != instance.system_bus_owner) {
        report_stage("verify_bus_record_mismatch");
        return std::unexpected{Error::denied};
    }
    if (*bus_owner != instance.system_bus_owner) {
        report_stage("verify_bus_owner_mismatch");
        return std::unexpected{Error::denied};
    }
    if (*bus_pid != instance.authority_process.pid) {
        report_stage("verify_bus_pid_mismatch");
        return std::unexpected{Error::denied};
    }
    return {};
}

} // namespace

auto supported_stock_polkit_package(const std::string_view version)
    -> std::optional<StockPolkitPackage> {
    const auto package = std::ranges::find_if(
        stock_polkit_packages(),
        [version](const StockPolkitPackage &candidate) { return candidate.version == version; });
    if (package != stock_polkit_packages().end()) {
        return *package;
    }
    return std::nullopt;
}

auto activate_profile(const ProfileManifest &manifest) -> Result<AuthorityInstance> {
    if (!valid_manifest(manifest)) {
        report_stage("activate_manifest");
        return std::unexpected{Error::invalid_input};
    }
    auto recaptured = recapture_manifest(manifest);
    if (!recaptured.has_value()) {
        report_stage("activate_recapture");
        return std::unexpected{Error::denied};
    }
    if (!matching_manifest(manifest, *recaptured)) {
        report_stage("activate_manifest_binding");
        return std::unexpected{Error::denied};
    }
    auto image = measure_profile_image(recaptured->image_path);
    if (!image.has_value() || image->digest != recaptured->image_digest ||
        image->verity_digest != recaptured->verity_digest) {
        report_stage("activate_image_measurement");
        return std::unexpected{Error::denied};
    }
    auto transition = run_transition("activate", &*recaptured);
    if (!transition.has_value()) {
        report_stage("activate_transition");
        return std::unexpected{transition.error()};
    }
    auto record = current_record();
    if (!record.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (record->boot.value != recaptured->capture_boot_identity.value ||
        record->generation != recaptured->capture_epoch) {
        report_stage("activate_record_boot_epoch");
        return std::unexpected{Error::denied};
    }
    if (record->profile.value != recaptured->id.value) {
        report_stage("activate_record_profile");
        return std::unexpected{Error::denied};
    }
    if (record->snapshot_digest != recaptured->image_digest) {
        report_stage("activate_record_image");
        return std::unexpected{Error::denied};
    }
    if (record->snapshot_verity_digest != recaptured->verity_digest) {
        report_stage("activate_record_verity");
        return std::unexpected{Error::denied};
    }
    if (record->snapshot_device != image->device) {
        report_stage("activate_record_device");
        return std::unexpected{Error::denied};
    }
    if (record->snapshot_inode != image->inode) {
        report_stage("activate_record_inode");
        return std::unexpected{Error::denied};
    }
    if (record->snapshot_image != recaptured->image_path) {
        report_stage("activate_record_path");
        return std::unexpected{Error::denied};
    }
    AuthorityInstance instance{
        .profile = record->profile,
        .broker_boot_identity = record->boot,
        .policy_generation = record->generation,
        .authority_process = record->process,
        .mount_namespace = record->mount_namespace,
        .system_bus_owner = record->bus_owner,
        .policy_snapshot_digest = image->digest,
        .policy_snapshot_verity_digest = image->verity_digest,
        .policy_snapshot_device = image->device,
        .policy_snapshot_inode = image->inode,
    };
    auto verified = verify_instance(instance);
    if (!verified.has_value()) {
        report_stage("activate_verify");
        return std::unexpected{verified.error()};
    }
    return instance;
}

namespace {

auto prepare_profile_impl(const ProfileManifest &manifest, const bool reactivation)
    -> Result<PreparedAuthorityInstance> {
    if (!valid_manifest(manifest)) {
        report_stage("prepare_manifest");
        return std::unexpected{Error::invalid_input};
    }
    auto recaptured = recapture_manifest(manifest);
    if (!recaptured.has_value()) {
        report_stage("prepare_recapture");
        return std::unexpected{Error::denied};
    }
    if (!matching_manifest(manifest, *recaptured)) {
        report_stage("prepare_manifest_binding");
        return std::unexpected{Error::denied};
    }
    auto image = measure_profile_image(recaptured->image_path);
    if (!image.has_value() || image->digest != recaptured->image_digest ||
        image->verity_digest != recaptured->verity_digest) {
        report_stage("prepare_image_measurement");
        return std::unexpected{Error::denied};
    }
    // Ledger initialization precedes helper execution, but the fixed helper owns the same
    // lifecycle flock while it creates the prepared authority.  Do not retain this descriptor
    // across the child process: that would make the helper wait on its parent indefinitely.
    {
        const auto lifecycle_lock = acquire_lifecycle_write_lock();
        if (!lifecycle_lock.has_value()) {
            report_stage("prepare_lifecycle_lock");
            return std::unexpected{lifecycle_lock.error()};
        }
        const auto initialized = AuthenticationSettlementLedger::initialize_root_owned();
        if (!initialized.has_value()) {
            report_stage("prepare_authentication_ledger");
            return std::unexpected{initialized.error()};
        }
    }
    auto transition = run_transition(reactivation ? "reprepare" : "prepare", &*recaptured);
    if (!transition.has_value()) {
        report_stage("prepare_transition");
        return std::unexpected{transition.error()};
    }
    auto receipt = parse_prepared_transition_receipt(*transition);
    if (!receipt.has_value() || receipt->profile.value != recaptured->id.value ||
        receipt->profile_epoch != recaptured->capture_epoch ||
        receipt->active_instance_generation != recaptured->capture_epoch) {
        report_stage("prepare_transition_receipt");
        return std::unexpected{Error::denied};
    }
    auto prepared = load_prepared_instance();
    if (!prepared.has_value()) {
        report_stage("prepare_load");
        return std::unexpected{prepared.error()};
    }
    if (prepared->profile().value != recaptured->id.value ||
        prepared->policy_generation() != recaptured->capture_epoch ||
        prepared->authority_record_digest() != receipt->authority_record_digest) {
        report_stage("prepare_binding");
        return std::unexpected{Error::denied};
    }
    return prepared;
}

} // namespace

auto prepare_profile(const ProfileManifest &manifest) -> Result<PreparedAuthorityInstance> {
    return prepare_profile_impl(manifest, false);
}

auto prepare_profile_for_reactivation(const ProfileManifest &manifest)
    -> Result<PreparedAuthorityInstance> {
    return prepare_profile_impl(manifest, true);
}

namespace {

[[nodiscard]] auto instance_from_record(const RecordedInstance &record) -> AuthorityInstance {
    return AuthorityInstance{
        .profile = record.profile,
        .broker_boot_identity = record.boot,
        .policy_generation = record.generation,
        .authority_process = record.process,
        .mount_namespace = record.mount_namespace,
        .system_bus_owner = record.bus_owner,
        .policy_snapshot_digest = record.snapshot_digest,
        .policy_snapshot_verity_digest = record.snapshot_verity_digest,
        .policy_snapshot_device = record.snapshot_device,
        .policy_snapshot_inode = record.snapshot_inode,
    };
}

} // namespace

auto load_active_instance() -> Result<AuthorityInstance> {
    auto record = current_record();
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    auto instance = instance_from_record(*record);
    auto verified = verify_instance(instance);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    return instance;
}

auto load_prepared_instance() -> Result<PreparedAuthorityInstance> {
    auto record = current_record("maintenance\n");
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    auto instance = instance_from_record(*record);
    PreparedAuthorityInstance prepared{std::move(instance), std::move(record->serialized_digest)};
    auto verified = verify_prepared_instance(prepared);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    return prepared;
}

auto observe_maintenance_authority() -> Result<MaintenanceAuthorityObservation> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const auto mode = read_root_file(std::filesystem::path{mode_path});
    if (!mode.has_value() || *mode != "maintenance\n" ||
        !is_genuinely_absent(std::filesystem::path{instance_path}) ||
        !is_genuinely_absent(std::filesystem::path{managed_dropin_path})) {
        return std::unexpected{Error::denied};
    }
    const auto owner = current_bus_owner();
    const auto pid = owner.has_value() ? bus_owner_pid(*owner)
                                       : Result<ProcessId>{std::unexpected{owner.error()}};
    const auto start = pid.has_value() ? observed_start_identity(*pid)
                                       : Result<ProcessStartIdentity>{std::unexpected{pid.error()}};
    const auto mount_namespace = pid.has_value()
                                     ? observed_mount_namespace(*pid)
                                     : Result<NamespaceIdentity>{std::unexpected{pid.error()}};
    const auto status = pid.has_value() ? read_proc_file(*pid, "status")
                                        : Result<std::string>{std::unexpected{pid.error()}};
    const auto uid = status.has_value() ? maintenance_process_uid(*status)
                                        : Result<UserId>{std::unexpected{status.error()}};
    if (!owner.has_value() || !pid.has_value() || !start.has_value() ||
        !mount_namespace.has_value() || !status.has_value() || *pid <= 0 || *start == 0U ||
        *mount_namespace == 0U || !uid.has_value() || *uid == 0U) {
        return std::unexpected{Error::denied};
    }
    bool stock{};
    for (const StockPolkitPackage &package : stock_polkit_packages()) {
        if (stock_polkit_identity(*pid, package.authority_executable, std::string{package.version})
                .has_value()) {
            stock = true;
            break;
        }
    }
    const auto no_managed_mounts = stock_authority_has_no_managed_policy_mounts(*pid);
    if (!stock || !no_managed_mounts.has_value()) {
        return std::unexpected{Error::denied};
    }
    return MaintenanceAuthorityObservation{
        .process = {.uid = *uid, .pid = *pid, .start_identity = *start},
        .mount_namespace = *mount_namespace,
        .system_bus_owner = *owner,
        .host_mount_namespace = 0U,
    };
}

static auto verify_instance_for_mode(const AuthorityInstance &instance, const std::string_view mode,
                                     const ProfileSourceVerification verification =
                                         ProfileSourceVerification::exact) -> Result<void> {
    if (instance.broker_boot_identity.value.size() != 32U || instance.profile.value.size() != 64U ||
        instance.authority_process.uid != 0U || instance.authority_process.pid <= 0 ||
        instance.authority_process.start_identity == 0U || instance.mount_namespace == 0U ||
        instance.system_bus_owner.empty() || instance.policy_snapshot_digest.size() != 32U ||
        instance.policy_snapshot_verity_digest.size() != 32U ||
        instance.policy_snapshot_device == 0U || instance.policy_snapshot_inode == 0U) {
        report_stage("verify_instance_input");
        return std::unexpected{Error::invalid_input};
    }
    auto record = current_record(mode);
    const auto boot = current_boot_identity();
    const auto epoch = current_profile_epoch();
    if (!record.has_value() || !boot.has_value() || !epoch.has_value() ||
        instance.broker_boot_identity.value != boot->value || record->boot.value != boot->value ||
        instance.policy_generation != *epoch || record->generation != *epoch) {
        report_stage("verify_boot_epoch");
        return std::unexpected{Error::denied};
    }
    auto start = observed_start_identity(instance.authority_process.pid);
    auto mount_namespace = observed_mount_namespace(instance.authority_process.pid);
    const auto dropin_absent = is_genuinely_absent(std::filesystem::path{managed_dropin_path});
    const auto stock_directories =
        stock_authority_has_no_managed_policy_mounts(instance.authority_process.pid);
    auto image = measure_profile_image(record.has_value() ? record->snapshot_image
                                                          : std::filesystem::path{});
    const auto stock_identity = stock_polkit_identity(
        instance.authority_process.pid,
        record.has_value() ? record->authority_executable : std::filesystem::path{},
        record.has_value() ? record->package_version : std::string{});
    const auto bus_owner = current_bus_owner();
    const auto bus_pid = bus_owner_pid(instance.system_bus_owner);
    if (!record.has_value()) {
        report_stage("verify_record");
        return std::unexpected{Error::denied};
    }
    if (!start.has_value()) {
        report_stage("verify_start_read");
        return std::unexpected{Error::denied};
    }
    if (record->process.start_identity != instance.authority_process.start_identity) {
        report_stage("verify_start_record");
        return std::unexpected{Error::denied};
    }
    if (*start != instance.authority_process.start_identity) {
        report_stage("verify_start_observed");
        return std::unexpected{Error::denied};
    }
    if (!mount_namespace.has_value()) {
        report_stage("verify_namespace_service_read");
        return std::unexpected{Error::denied};
    }
    if (*mount_namespace != instance.mount_namespace) {
        report_stage("verify_namespace_instance_mismatch");
        return std::unexpected{Error::denied};
    }
    if (record->mount_namespace != instance.mount_namespace) {
        report_stage("verify_namespace_record_mismatch");
        return std::unexpected{Error::denied};
    }
    if (!dropin_absent) {
        report_stage("verify_managed_dropin_absent");
        return std::unexpected{Error::denied};
    }
    if (!image.has_value() || record->snapshot_image.empty() ||
        image->digest != instance.policy_snapshot_digest ||
        image->verity_digest != instance.policy_snapshot_verity_digest ||
        image->device != instance.policy_snapshot_device ||
        image->inode != instance.policy_snapshot_inode) {
        report_stage("verify_image_measurement");
        return std::unexpected{Error::denied};
    }
    if (!stock_identity.has_value()) {
        report_stage("verify_stock_polkit");
        return std::unexpected{Error::denied};
    }
    if (!stock_directories.has_value()) {
        report_stage("verify_stock_policy_directories");
        return std::unexpected{Error::denied};
    }
    const auto bus_binding = verify_bus_binding(*record, instance, bus_owner, bus_pid);
    if (!bus_binding.has_value()) {
        return std::unexpected{Error::denied};
    }
    if (!record_matches_instance(*record, instance)) {
        report_stage("verify_record_binding");
        return std::unexpected{Error::denied};
    }
    if (!verify_live_profile_sources(instance, verification).has_value()) {
        report_stage("verify_live_policy_sources");
        return std::unexpected{Error::denied};
    }
    return {};
}

auto verify_instance(const AuthorityInstance &instance) -> Result<void> {
    return verify_instance_for_mode(instance, "enabled\n");
}

auto verify_closing_instance(const AuthorityInstance &instance) -> Result<void> {
    // Closure may proceed across safe source drift, but it grants no approval authority.
    const auto enabled =
        verify_instance_for_mode(instance, "enabled\n", ProfileSourceVerification::closure);
    return enabled.has_value() || enabled.error() != Error::denied
               ? enabled
               : verify_instance_for_mode(instance, "maintenance\n",
                                          ProfileSourceVerification::closure);
}

auto observe_closing_managed_authority() -> Result<ClosingManagedAuthorityObservation> {
    const auto mode = read_root_file(std::filesystem::path{mode_path});
    if (!mode.has_value() || (*mode != "enabled\n" && *mode != "maintenance\n")) {
        return std::unexpected{Error::denied};
    }
    const auto record = current_record(*mode);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    const auto instance = instance_from_record(*record);
    const auto verified =
        verify_instance_for_mode(instance, *mode, ProfileSourceVerification::closure);
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    const auto current = current_record(*mode);
    if (!current.has_value() || current->serialized_digest != record->serialized_digest) {
        return std::unexpected{Error::denied};
    }
    return ClosingManagedAuthorityObservation{
        .process = record->process,
        .mount_namespace = record->mount_namespace,
        .system_bus_owner = record->bus_owner,
        .boot = record->boot,
        .generation = record->generation,
        .record_digest = record->serialized_digest,
    };
}

struct PinnedClosingManagedAuthority::State final {
    ClosingManagedAuthorityObservation observation;
    int pidfd;

    State(ClosingManagedAuthorityObservation observed, const int descriptor)
        : observation{std::move(observed)}, pidfd{descriptor} {}
    State(const State &) = delete;
    auto operator=(const State &) -> State & = delete;
    State(State &&) = delete;
    auto operator=(State &&) -> State & = delete;
    ~State() { static_cast<void>(::close(pidfd)); }
};

PinnedClosingManagedAuthority::PinnedClosingManagedAuthority(std::unique_ptr<State> state) noexcept
    : state_{std::move(state)} {}
PinnedClosingManagedAuthority::PinnedClosingManagedAuthority(
    PinnedClosingManagedAuthority &&) noexcept = default;
auto PinnedClosingManagedAuthority::operator=(PinnedClosingManagedAuthority &&) noexcept
    -> PinnedClosingManagedAuthority & = default;
PinnedClosingManagedAuthority::~PinnedClosingManagedAuthority() = default;

auto PinnedClosingManagedAuthority::observation() const noexcept
    -> const ClosingManagedAuthorityObservation & {
    return state_->observation;
}

auto PinnedClosingManagedAuthority::exited() const -> Result<bool> {
    if (state_ == nullptr) {
        return std::unexpected{Error::denied};
    }
    pollfd pending{.fd = state_->pidfd, .events = POLLIN, .revents = 0};
    const int ready = ::poll(&pending, 1U, 0);
    if (ready == 0) {
        return false;
    }
    if (ready == 1 &&
        (static_cast<unsigned int>(pending.revents) & static_cast<unsigned int>(POLLIN)) != 0U) {
        return true;
    }
    return std::unexpected{Error::unavailable};
}

auto PinnedClosingManagedAuthority::observe_stock_replacement() const
    -> Result<MaintenanceAuthorityObservation> {
    const auto dead = exited();
    if (!dead.has_value() || !*dead) {
        return std::unexpected{dead.has_value() ? Error::denied : dead.error()};
    }
    const auto &old = observation();
    const auto boot = current_boot_identity();
    const auto epoch = current_profile_epoch();
    if (!boot.has_value() || boot->value != old.boot.value || !epoch.has_value() ||
        *epoch != old.generation) {
        return std::unexpected{Error::denied};
    }
    auto current = observe_maintenance_authority();
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    if (current->system_bus_owner == old.system_bus_owner ||
        (current->process.pid == old.process.pid &&
         current->process.start_identity == old.process.start_identity)) {
        return std::unexpected{Error::denied};
    }
    return current;
}

auto PinnedClosingManagedAuthority::teardown_for_interrupted_recovery() const -> Result<void> {
    const auto dead = exited();
    if (!dead.has_value() || *dead) {
        return std::unexpected{Error::denied};
    }
    const auto current = observe_closing_managed_authority();
    if (!current.has_value() || current->record_digest != observation().record_digest) {
        return std::unexpected{Error::denied};
    }
    const auto output = run_transition("teardown", nullptr);
    if (!output.has_value() || !output->empty()) {
        return std::unexpected{output.has_value() ? Error::denied : output.error()};
    }
    return {};
}

auto PinnedClosingManagedAuthority::capture() -> Result<PinnedClosingManagedAuthority> {
    auto old = observe_closing_managed_authority();
    if (!old.has_value()) {
        return std::unexpected{old.error()};
    }
    const long descriptor = ::syscall(SYS_pidfd_open, old->process.pid, 0U);
    if (descriptor < 0 || descriptor > std::numeric_limits<int>::max()) {
        return std::unexpected{Error::unavailable};
    }
    PinnedClosingManagedAuthority pin{
        std::make_unique<State>(std::move(*old), static_cast<int>(descriptor))};
    const auto rebound = observe_closing_managed_authority();
    const auto dead = pin.exited();
    if (!rebound.has_value() || rebound->record_digest != pin.observation().record_digest ||
        !dead.has_value() || *dead) {
        return std::unexpected{Error::denied};
    }
    return pin;
}

auto active_authority_record_digest_matches_published(const Bytes &current_digest,
                                                      const Bytes &published_digest) -> bool {
    return current_digest.size() == 32U && published_digest.size() == 32U &&
           current_digest == published_digest;
}

auto verify_active_instance_record_digest(const AuthorityInstance &instance,
                                          const Bytes &published_digest) -> Result<void> {
    auto record = current_record();
    if (!record.has_value() || !record_matches_instance(*record, instance) ||
        !active_authority_record_digest_matches_published(record->serialized_digest,
                                                          published_digest)) {
        report_stage("verify_active_record_digest");
        return std::unexpected{Error::denied};
    }
    return {};
}

auto verify_prepared_instance(const PreparedAuthorityInstance &instance) -> Result<void> {
    auto verified = verify_instance_for_mode(instance.instance_, "maintenance\n");
    if (!verified.has_value()) {
        return std::unexpected{verified.error()};
    }
    auto record = current_record("maintenance\n");
    if (!record.has_value() || record->serialized_digest != instance.authority_record_digest_) {
        report_stage("verify_prepared_record_digest");
        return std::unexpected{Error::denied};
    }
    return {};
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto AuthorityInstanceTestAccess::record_matches_for_test(const std::string_view actual_mode,
                                                          const std::string_view expected_mode,
                                                          const std::string &record,
                                                          const AuthorityInstance &instance)
    -> bool {
    if (actual_mode != expected_mode) {
        return false;
    }
    const auto parsed = parse_instance(record);
    return parsed.has_value() && record_matches_instance(*parsed, instance);
}

auto AuthorityInstanceTestAccess::prepared_receipt_matches_for_test(
    const std::string_view receipt, const ProfileId &profile, const PolicyGeneration generation,
    const Bytes &record_digest) -> bool {
    const auto parsed = parse_prepared_transition_receipt(receipt);
    return parsed.has_value() && parsed->profile.value == profile.value &&
           parsed->profile_epoch == generation &&
           parsed->active_instance_generation == generation &&
           parsed->authority_record_digest == record_digest;
}

auto AuthorityInstanceTestAccess::record_digest_matches_for_test(const std::string_view record,
                                                                 const Bytes &digest) -> bool {
    const auto calculated = authority_record_digest(record);
    return calculated.has_value() && *calculated == digest;
}

auto AuthorityInstanceTestAccess::admission_handoff_mode_permissions_are_safe_for_test(
    const unsigned int permissions) -> bool {
    return admission_handoff_mode_permissions_are_safe(static_cast<mode_t>(permissions));
}

auto AuthorityInstanceTestAccess::maintenance_process_uid_for_test(const std::string_view status)
    -> std::optional<UserId> {
    const auto uid = maintenance_process_uid(status);
    if (!uid.has_value()) {
        return std::nullopt;
    }
    return *uid;
}

#endif

namespace {
enum class MaintenancePersistencePolicy {
    handoff_failure,
    upgrade_closure,
};

[[nodiscard]] auto mode_is_accepted_for_maintenance(const std::string_view mode,
                                                    const MaintenancePersistencePolicy policy)
    -> bool {
    if (policy == MaintenancePersistencePolicy::handoff_failure) {
        return mode == "enabled\n";
    }
    return mode == "enabled\n" || mode == "disabled\n" || mode == "maintenance\n";
}

auto persist_maintenance_mode(const std::filesystem::path &path,
                              const MaintenancePersistencePolicy policy,
                              const UserId required_owner, const bool require_root_ancestors)
    -> Result<void> {
    if ((require_root_ancestors && (::geteuid() != 0 || !secure_root_ancestors(path))) ||
        (!require_root_ancestors && path.parent_path().empty())) {
        return std::unexpected{Error::denied};
    }
    const std::filesystem::path parent_path = path.parent_path();
    const std::string name = path.filename().string();
    const int directory =
        ::open(parent_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto close_directory = [&directory] noexcept { (void)::close(directory); };
    struct stat parent{};
    struct stat current{};
    if (::fstat(directory, &parent) != 0 || !S_ISDIR(parent.st_mode) ||
        parent.st_uid != required_owner || (parent.st_mode & 0022U) != 0U ||
        ::fstatat(directory, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(current.st_mode) || current.st_uid != required_owner ||
        !admission_handoff_mode_permissions_are_safe(current.st_mode & 0777U)) {
        close_directory();
        return std::unexpected{Error::denied};
    }
    const int current_descriptor =
        ::openat(directory, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (current_descriptor < 0) {
        close_directory();
        return std::unexpected{Error::unavailable};
    }
    struct stat opened{};
    std::array<char, 64U> contents{};
    const auto count = ::read(current_descriptor, contents.data(), contents.size());
    const bool current_is_valid =
        ::fstat(current_descriptor, &opened) == 0 && count >= 0 &&
        static_cast<std::size_t>(count) != contents.size() && opened.st_dev == current.st_dev &&
        opened.st_ino == current.st_ino &&
        mode_is_accepted_for_maintenance(
            std::string_view{contents.data(), static_cast<std::size_t>(count)}, policy);
    if (::close(current_descriptor) != 0 || !current_is_valid) {
        close_directory();
        return std::unexpected{Error::denied};
    }
    const auto temporary_name = temporary_mode_name();
    if (!temporary_name.has_value()) {
        close_directory();
        return std::unexpected{temporary_name.error()};
    }
    const mode_t mode_permissions = current.st_mode & 0777U;
    const int temporary = ::openat(directory, temporary_name->c_str(),
                                   O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode_permissions);
    if (temporary < 0) {
        close_directory();
        return std::unexpected{Error::unavailable};
    }
    const auto remove_temporary = [&directory, &temporary_name] noexcept {
        (void)::unlinkat(directory, temporary_name->c_str(), 0);
    };
    struct stat written{};
    const bool completed =
        write_all(temporary, "maintenance\n") && ::fchmod(temporary, mode_permissions) == 0 &&
        ::fsync(temporary) == 0 && ::fstat(temporary, &written) == 0 && S_ISREG(written.st_mode) &&
        written.st_uid == required_owner && (written.st_mode & 0777U) == mode_permissions &&
        ::close(temporary) == 0 &&
        ::syscall(SYS_renameat, directory, temporary_name->c_str(), directory, name.c_str()) == 0 &&
        ::fsync(directory) == 0;
    if (!completed) {
        (void)::close(temporary);
        remove_temporary();
        close_directory();
        return std::unexpected{Error::unavailable};
    }
    close_directory();
    return {};
}

} // namespace

auto persist_maintenance_after_admission_handoff_failure() -> Result<void> {
    return persist_maintenance_mode(std::filesystem::path{mode_path},
                                    MaintenancePersistencePolicy::handoff_failure, 0U, true);
}

auto persist_maintenance_for_upgrade_closure() -> Result<void> {
    return persist_maintenance_mode(std::filesystem::path{mode_path},
                                    MaintenancePersistencePolicy::upgrade_closure, 0U, true);
}

#ifdef OMARCHY_PRIVILEGE_POLICY_IMAGE_TEST_HARNESS
auto AuthorityInstanceTestAccess::persist_maintenance_after_admission_handoff_failure_for_test(
    const std::filesystem::path &path) -> Result<void> {
    return persist_maintenance_mode(path, MaintenancePersistencePolicy::handoff_failure,
                                    static_cast<UserId>(::geteuid()), false);
}

auto AuthorityInstanceTestAccess::persist_maintenance_for_upgrade_closure_for_test(
    const std::filesystem::path &path) -> Result<void> {
    return persist_maintenance_mode(path, MaintenancePersistencePolicy::upgrade_closure,
                                    static_cast<UserId>(::geteuid()), false);
}
#endif

auto enter_maintenance() -> Result<void> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    auto previous_epoch = current_profile_epoch();
    if (!previous_epoch.has_value()) {
        report_stage("maintenance_epoch_before");
        return std::unexpected{previous_epoch.error()};
    }
    auto transition = run_transition("maintenance", nullptr);
    if (!transition.has_value()) {
        report_stage("maintenance_transition");
        return std::unexpected{transition.error()};
    }
    auto mode = read_root_file(std::filesystem::path{mode_path});
    if (!mode.has_value()) {
        report_stage("maintenance_mode_read");
        return std::unexpected{Error::denied};
    }
    if (*mode != "maintenance\n") {
        report_stage("maintenance_mode_value");
        return std::unexpected{Error::denied};
    }
    auto next_epoch = current_profile_epoch();
    if (!next_epoch.has_value()) {
        report_stage("maintenance_epoch_after");
        return std::unexpected{Error::denied};
    }
    if (*next_epoch <= *previous_epoch) {
        report_stage("maintenance_epoch_not_advanced");
        return std::unexpected{Error::denied};
    }
    struct stat metadata{};
    if (::lstat(std::filesystem::path{instance_path}.c_str(), &metadata) == 0) {
        return std::unexpected{Error::denied};
    }
    return {};
}

} // namespace omarchy::privilege
