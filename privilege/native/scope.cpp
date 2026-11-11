#include "scope.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <asm-generic/ioctls.h>
#include <asm-generic/socket.h>
#include <bits/types/struct_iovec.h>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <linux/prctl.h>
#include <memory>
#include <mutex>
#include <optional>
#include <poll.h>
#include <pwd.h>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <system_error>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::string_view scope_path{"/var/lib/omarchy-privilege/scopes"};
constexpr std::string_view cgroup_path{"/sys/fs/cgroup/omarchy-privilege"};
constexpr std::string_view installed_path{"/etc/omarchy-privilege/installed"};
constexpr std::string_view mode_path{"/var/lib/omarchy-privilege/mode"};
constexpr std::string_view broker_path{"/run/omarchy-privilege-broker/broker.sock"};
constexpr std::string_view scoped_relay_path{
    "/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
constexpr int linux_sigkill{9};
constexpr std::size_t maximum_scope_record_bytes{512U};

class Descriptor final {
  public:
    explicit Descriptor(const int fd = -1) noexcept : fd_{fd} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : fd_{other.release()} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }
    [[nodiscard]] auto get() const noexcept -> int { return fd_; }
    [[nodiscard]] auto release() noexcept -> int {
        const int previous = fd_;
        fd_ = -1;
        return previous;
    }
    auto reset(const int fd = -1) noexcept -> void {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
        fd_ = fd;
    }

  private:
    int fd_;
};

class DirectoryStream final {
  public:
    explicit DirectoryStream(DIR *stream = nullptr) noexcept : stream_{stream} {}
    DirectoryStream(const DirectoryStream &) = delete;
    auto operator=(const DirectoryStream &) -> DirectoryStream & = delete;
    DirectoryStream(DirectoryStream &&other) noexcept
        : stream_{std::exchange(other.stream_, nullptr)} {}
    auto operator=(DirectoryStream &&other) noexcept -> DirectoryStream & {
        if (this != &other) {
            reset(std::exchange(other.stream_, nullptr));
        }
        return *this;
    }
    ~DirectoryStream() { reset(); }

    [[nodiscard]] auto get() const noexcept -> DIR * { return stream_; }
    [[nodiscard]] explicit operator bool() const noexcept { return stream_ != nullptr; }

  private:
    auto reset(DIR *stream = nullptr) noexcept -> void {
        if (stream_ != nullptr) {
            (void)::closedir(stream_);
        }
        stream_ = stream;
    }

    DIR *stream_;
};

class CreatedCgroup final {
  public:
    CreatedCgroup(const int parent, std::string name) : parent_{parent}, name_{std::move(name)} {}
    CreatedCgroup(const CreatedCgroup &) = delete;
    auto operator=(const CreatedCgroup &) -> CreatedCgroup & = delete;
    CreatedCgroup(CreatedCgroup &&) = delete;
    auto operator=(CreatedCgroup &&) -> CreatedCgroup & = delete;
    ~CreatedCgroup() {
        if (active_) {
            (void)::unlinkat(parent_, name_.c_str(), AT_REMOVEDIR);
        }
    }
    auto publish() noexcept -> void { active_ = false; }

  private:
    int parent_;
    std::string name_;
    bool active_{true};
};

struct ScopeRecord final {
    RequestId request;
    RouteId route;
    CgroupIdentity cgroup{};
    ProcessIdentity owner;
    ProcessIdentity launcher;
    std::chrono::nanoseconds deadline{};
    std::string boot_identity;
    std::string broker_instance;
    ProfileId profile;
    std::uint64_t profile_epoch{};
    PolicyGeneration policy_generation{};
    bool interactive{};
    ScopeState state{ScopeState::active};
};

struct HeldResources final {
    Descriptor pidfd;
    Descriptor cgroup;
    ProcessIdentity launcher;
};

struct ScopeRegistry final {
    std::mutex mutex;
    std::unordered_map<std::string, HeldResources> held;
};

struct InteractivePolicyWitnessRegistry final {
    std::mutex mutex;
    std::shared_ptr<const InteractivePolicySnapshotSource> source;
};

struct OwnedBrokerListener final {
    Descriptor listener;
    dev_t device{};
    ino_t inode{};
    ProcessId owner{};
    UserId owner_uid{};
    std::uint64_t registration{};
};

struct BrokerListenerRegistry final {
    std::mutex mutex;
    std::optional<OwnedBrokerListener> listener;
    std::uint64_t next_registration{1U};
};

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
struct OfflineScopeTestRegistry final {
    std::optional<OfflineScopeTestEnvironment> environment;
};
#endif

[[nodiscard]] auto scope_registry() -> ScopeRegistry & {
    static ScopeRegistry registry;
    return registry;
}

[[nodiscard]] auto interactive_policy_witness_registry() -> InteractivePolicyWitnessRegistry & {
    static InteractivePolicyWitnessRegistry registry;
    return registry;
}

[[nodiscard]] auto broker_listener_registry() -> BrokerListenerRegistry & {
    static BrokerListenerRegistry registry;
    return registry;
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
[[nodiscard]] auto offline_scope_test_registry() -> OfflineScopeTestRegistry & {
    static OfflineScopeTestRegistry registry;
    return registry;
}

[[nodiscard]] auto offline_scope_test_environment() -> const OfflineScopeTestEnvironment * {
    const auto &environment = offline_scope_test_registry().environment;
    return environment.has_value() ? std::addressof(*environment) : nullptr;
}
#endif

[[nodiscard]] auto trusted_root_uid() -> UserId {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = offline_scope_test_environment(); environment != nullptr) {
        return environment->secure_owner;
    }
#endif
    return 0U;
}

[[nodiscard]] auto root_execution() -> bool {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (offline_scope_test_environment() != nullptr) {
        return true;
    }
#endif
    return ::geteuid() == 0;
}

[[nodiscard]] auto trusted_owner(const uid_t owner) -> bool {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    return owner == trusted_root_uid() ||
           (offline_scope_test_environment() != nullptr && owner == 0U);
#else
    return owner == trusted_root_uid();
#endif
}

[[nodiscard]] auto recovery_scope_root() -> std::filesystem::path {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = offline_scope_test_environment(); environment != nullptr) {
        return environment->scope_root;
    }
#endif
    return std::filesystem::path{scope_path};
}

[[nodiscard]] auto recovery_cgroup_root() -> std::filesystem::path {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = offline_scope_test_environment(); environment != nullptr) {
        return environment->cgroup_root;
    }
#endif
    return std::filesystem::path{cgroup_path};
}

[[nodiscard]] auto hex(const auto &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result;
    result.reserve(id.value.size() * 2U);
    for (const auto value : id.value) {
        const auto byte = std::to_integer<std::uint8_t>(value);
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto valid_id(const auto &id) -> bool {
    return std::any_of(id.value.begin(), id.value.end(),
                       [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto broker_instance() -> std::optional<std::string> {
    static const auto instance = [] -> std::optional<std::string> {
        RequestId value{};
        if (::getrandom(value.value.data(), value.value.size(), 0) !=
                static_cast<ssize_t>(value.value.size()) ||
            !valid_id(value)) {
            return std::nullopt;
        }
        return hex(value);
    }();
    return instance;
}

[[nodiscard]] auto nibble(const char digit) -> std::optional<std::uint8_t> {
    if (digit >= '0' && digit <= '9') {
        return static_cast<std::uint8_t>(digit - '0');
    }
    if (digit >= 'a' && digit <= 'f') {
        return static_cast<std::uint8_t>(digit - 'a' + 10);
    }
    return std::nullopt;
}

template <typename Id>
[[nodiscard]] auto parse_id(const std::string_view value) -> std::optional<Id> {
    Id result{};
    if (value.size() != result.value.size() * 2U) {
        return std::nullopt;
    }
    for (std::size_t index{}; index < result.value.size(); ++index) {
        const auto high = nibble(value[index * 2U]);
        const auto low = nibble(value[index * 2U + 1U]);
        if (!high.has_value() || !low.has_value()) {
            return std::nullopt;
        }
        result.value[index] = static_cast<std::byte>((static_cast<unsigned int>(*high) << 4U) |
                                                     static_cast<unsigned int>(*low));
    }
    return result;
}

[[nodiscard]] auto parse_bytes(const std::string_view value) -> std::optional<Bytes> {
    if (value.empty() || value.size() % 2U != 0U || value.size() > Limits::maximum_frame_bytes) {
        return std::nullopt;
    }
    Bytes result;
    result.reserve(value.size() / 2U);
    for (std::size_t index{}; index < value.size(); index += 2U) {
        const auto high = nibble(value[index]);
        const auto low = nibble(value[index + 1U]);
        if (!high.has_value() || !low.has_value()) {
            return std::nullopt;
        }
        result.push_back(static_cast<std::byte>((static_cast<unsigned int>(*high) << 4U) |
                                                static_cast<unsigned int>(*low)));
    }
    return result;
}

[[nodiscard]] auto secure_directory(const std::filesystem::path &path, const bool private_final)
    -> Result<Descriptor> {
    if (!root_execution() || !path.is_absolute() || path != path.lexically_normal()) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const auto &component : path.relative_path()) {
        if (component.empty() || component == "." || component == "..") {
            return std::unexpected{Error::invalid_input};
        }
        Descriptor next{::openat(current.get(), component.c_str(),
                                 O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
        if (next.get() < 0) {
            return std::unexpected{Error::denied};
        }
        struct stat metadata{};
        if (::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            !trusted_owner(metadata.st_uid) || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    if (private_final) {
        struct stat metadata{};
        if (::fstat(current.get(), &metadata) != 0 || (metadata.st_mode & 0777U) != 0700U) {
            return std::unexpected{Error::denied};
        }
    }
    return current;
}

[[nodiscard]] auto root_file(const std::filesystem::path &path, const std::size_t maximum)
    -> Result<std::string> {
    auto directory = secure_directory(path.parent_path(), false);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    Descriptor const file{
        ::openat(directory->get(), path.filename().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return std::unexpected{Error::denied};
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        !trusted_owner(metadata.st_uid) || (metadata.st_mode & 0022U) != 0U ||
        metadata.st_size < 0 || std::cmp_greater(metadata.st_size, maximum)) {
        return std::unexpected{Error::denied};
    }
    std::string data(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t position{};
    while (position < data.size()) {
        const auto count = ::read(file.get(), data.data() + position, data.size() - position);
        if (count <= 0) {
            return std::unexpected{Error::denied};
        }
        position += static_cast<std::size_t>(count);
    }
    return data;
}

[[nodiscard]] auto broker_socket_metadata() -> std::optional<struct stat> {
    auto parent = secure_directory(std::filesystem::path{broker_path}.parent_path(), false);
    if (!parent.has_value()) {
        return std::nullopt;
    }
    struct stat metadata{};
    if (::fstatat(parent->get(), "broker.sock", &metadata, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(metadata.st_mode) || metadata.st_uid != 0 ||
        (metadata.st_mode & 0777U) != 0660U) {
        return std::nullopt;
    }
    const auto *const wheel = ::getgrnam("wheel");
    if (wheel == nullptr || metadata.st_gid != wheel->gr_gid) {
        return std::nullopt;
    }
    return metadata;
}

[[nodiscard]] auto fixed_broker_listener(const int listener) -> bool {
    if (listener < 0) {
        return false;
    }
    int type{};
    socklen_t type_size{sizeof(type)};
    int accepting{};
    socklen_t accepting_size{sizeof(accepting)};
    sockaddr_un address{};
    socklen_t address_size{sizeof(address)};
    return ::getsockopt(listener, SOL_SOCKET, SO_TYPE, &type, &type_size) == 0 &&
           type_size == sizeof(type) && type == SOCK_SEQPACKET &&
           ::getsockopt(listener, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &accepting_size) == 0 &&
           accepting_size == sizeof(accepting) && accepting == 1 &&
           ::getsockname(
               listener,
               // INVARIANT: sockaddr_un begins with sa_family_t and address has full storage.
               reinterpret_cast<sockaddr *>(&address), &address_size) == 0 &&
           address.sun_family == AF_UNIX &&
           std::string_view{address.sun_path}.size() == broker_path.size() &&
           std::string_view{address.sun_path} == broker_path;
}

[[nodiscard]] auto owned_broker_available() -> std::optional<bool> {
    auto &registry = broker_listener_registry();
    const std::scoped_lock lock{registry.mutex};
    if (!registry.listener.has_value()) {
        return std::nullopt;
    }
    const OwnedBrokerListener &listener = *registry.listener;
    if (::geteuid() != 0 || listener.owner_uid != 0U ||
        listener.owner != static_cast<ProcessId>(::getpid()) ||
        !fixed_broker_listener(listener.listener.get())) {
        return false;
    }
    const auto metadata = broker_socket_metadata();
    return metadata.has_value() && metadata->st_dev == listener.device &&
           metadata->st_ino == listener.inode;
}

[[nodiscard]] auto broker_available() -> bool {
    const auto owned = owned_broker_available();
    if (owned.has_value()) {
        return *owned;
    }
    if (!broker_socket_metadata().has_value()) {
        return false;
    }
    Descriptor const socket{::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0) {
        return false;
    }
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (std::string_view{broker_path}.size() >= sizeof(address.sun_path)) {
        return false;
    }
    std::ranges::copy(broker_path, address.sun_path);
    // INVARIANT: sockaddr_un begins with sa_family_t and is passed at its full size to connect.
    return ::connect(socket.get(), reinterpret_cast<const sockaddr *>(&address), sizeof(address)) ==
           0;
}

[[nodiscard]] auto mode() -> Result<std::string> {
    auto const installed = root_file(std::filesystem::path{installed_path}, 64U);
    if (!installed.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto value = root_file(std::filesystem::path{mode_path}, 32U);
    if (!value.has_value() ||
        (*value != "enabled\n" && *value != "maintenance\n" && *value != "disabled\n")) {
        return std::unexpected{Error::denied};
    }
    return value;
}

[[nodiscard]] auto numeric(const std::string_view text) -> std::optional<std::uint64_t> {
    std::uint64_t value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

[[nodiscard]] auto process_start(const ProcessId pid) -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    std::ifstream input{"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    if (!std::getline(input, line)) {
        return std::nullopt;
    }
    const auto end = line.rfind(')');
    if (end == std::string::npos || end + 2U >= line.size()) {
        return std::nullopt;
    }
    std::istringstream fields{line.substr(end + 2U)};
    std::string field;
    for (std::size_t index{}; index <= 19U; ++index) {
        if (!(fields >> field)) {
            return std::nullopt;
        }
    }
    return numeric(field);
}

[[nodiscard]] auto real_uid(const ProcessId pid) -> std::optional<UserId> {
    std::ifstream input{"/proc/" + std::to_string(pid) + "/status"};
    std::string line;
    while (std::getline(input, line)) {
        if (!line.starts_with("Uid:\t")) {
            continue;
        }
        std::istringstream field{line.substr(5U)};
        std::uint64_t uid{};
        if (!(field >> uid) || uid > UINT32_MAX) {
            return std::nullopt;
        }
        return static_cast<UserId>(uid);
    }
    return std::nullopt;
}

[[nodiscard]] auto process_cgroup(const ProcessId pid) -> std::optional<std::string> {
    std::ifstream input{"/proc/" + std::to_string(pid) + "/cgroup"};
    std::string line;
    while (std::getline(input, line)) {
        if (line.starts_with("0::")) {
            return line.substr(3U);
        }
    }
    return std::nullopt;
}

[[nodiscard]] auto boot_identity() -> std::optional<std::string> {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = offline_scope_test_environment(); environment != nullptr) {
        return environment->boot_identity;
    }
#endif
    std::ifstream input{"/proc/sys/kernel/random/boot_id"};
    std::string value;
    if (!std::getline(input, value) || value.size() != 36U) {
        return std::nullopt;
    }
    for (std::size_t index{}; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') {
                return std::nullopt;
            }
        } else if (!nibble(value[index]).has_value()) {
            return std::nullopt;
        }
    }
    return value;
}

[[nodiscard]] auto observed_cgroup_inode(const ProcessId pid) -> std::optional<CgroupIdentity> {
    const auto path = process_cgroup(pid);
    if (!path.has_value() || path->empty() || path->front() != '/') {
        return std::nullopt;
    }
    struct stat metadata{};
    const std::string full = "/sys/fs/cgroup" + *path;
    if (::stat(full.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode)) {
        return std::nullopt;
    }
    return metadata.st_ino;
}

[[nodiscard]] auto pidfd_alive(const int descriptor, const ProcessId pid) -> bool {
    if (descriptor < 0 || pid <= 0) {
        return false;
    }
    std::ifstream input{"/proc/self/fdinfo/" + std::to_string(descriptor)};
    std::string line;
    bool matched{};
    while (std::getline(input, line)) {
        if (line.starts_with("Pid:\t")) {
            const auto observed = numeric(std::string_view{line}.substr(5U));
            matched = observed.has_value() && std::cmp_equal(*observed, pid);
            break;
        }
    }
    pollfd event{.fd = descriptor, .events = POLLIN, .revents = 0};
    return matched && ::poll(&event, 1, 0) == 0;
}

[[nodiscard]] auto scope_name(const RequestId &id) -> std::string { return "s-" + hex(id); }

[[nodiscard]] auto serialize(const ScopeRecord &record) -> std::string {
    const std::string common =
        hex(record.request) + '\n' + hex(record.route) + '\n' + std::to_string(record.cgroup) +
        '\n' + std::to_string(record.owner.uid) + '\n' + std::to_string(record.owner.pid) + '\n' +
        std::to_string(record.owner.start_identity) + '\n' +
        std::to_string(record.deadline.count()) + '\n' + record.boot_identity + '\n' +
        record.broker_instance + '\n' + std::to_string(record.launcher.uid) + '\n' +
        std::to_string(record.launcher.pid) + '\n' +
        std::to_string(record.launcher.start_identity) + '\n' +
        std::to_string(record.state == ScopeState::closed ? 2 : 1) + '\n';
    if (!record.interactive) {
        return "OAPR-S1\n" + common;
    }
    return "OAPR-S2\n" + common + "1\n" + hex(record.profile) + '\n' +
           std::to_string(record.profile_epoch) + '\n' + std::to_string(record.policy_generation) +
           '\n';
}

[[nodiscard]] auto parse_record(const std::string &data) -> std::optional<ScopeRecord> {
    std::istringstream input{data};
    std::vector<std::string> lines;
    for (std::string line; std::getline(input, line);) {
        lines.push_back(std::move(line));
    }
    const bool interactive = !lines.empty() && lines.front() == "OAPR-S2";
    if ((interactive && lines.size() != 18U) || (!interactive && lines.size() != 14U) ||
        (!interactive && (lines.empty() || lines.front() != "OAPR-S1"))) {
        return std::nullopt;
    }
    auto request = parse_id<RequestId>(lines[1]);
    auto route = parse_id<RouteId>(lines[2]);
    auto cgroup = numeric(lines[3]);
    auto owner_uid = numeric(lines[4]);
    auto owner_pid = numeric(lines[5]);
    auto owner_start = numeric(lines[6]);
    auto deadline = numeric(lines[7]);
    auto launcher_uid = numeric(lines[10]);
    auto launcher_pid = numeric(lines[11]);
    auto launcher_start = numeric(lines[12]);
    auto state = numeric(lines[13]);
    if (!request.has_value() || !route.has_value() || !cgroup.has_value() ||
        !owner_uid.has_value() || *owner_uid > UINT32_MAX || !owner_pid.has_value() ||
        *owner_pid > INT32_MAX || !owner_start.has_value() || !deadline.has_value() ||
        *deadline > INT64_MAX || lines[8].size() != 36U || lines[9].size() != 32U ||
        !launcher_uid.has_value() || *launcher_uid > UINT32_MAX || !launcher_pid.has_value() ||
        *launcher_pid > INT32_MAX || !launcher_start.has_value() || !state.has_value() ||
        (*state != 1U && *state != 2U)) {
        return std::nullopt;
    }
    ProfileId profile;
    std::uint64_t profile_epoch{};
    PolicyGeneration policy_generation{};
    if (interactive) {
        auto parsed_profile = parse_bytes(lines[15]);
        auto parsed_epoch = numeric(lines[16]);
        auto parsed_generation = numeric(lines[17]);
        if (lines[14] != "1" || !parsed_profile.has_value() || !parsed_epoch.has_value() ||
            !parsed_generation.has_value()) {
            return std::nullopt;
        }
        profile.value = std::move(*parsed_profile);
        profile_epoch = *parsed_epoch;
        policy_generation = *parsed_generation;
    }
    return ScopeRecord{
        .request = *request,
        .route = *route,
        .cgroup = *cgroup,
        .owner =
            ProcessIdentity{
                .uid = static_cast<UserId>(*owner_uid),
                .pid = static_cast<ProcessId>(*owner_pid),
                .start_identity = *owner_start,
            },
        .launcher =
            ProcessIdentity{
                .uid = static_cast<UserId>(*launcher_uid),
                .pid = static_cast<ProcessId>(*launcher_pid),
                .start_identity = *launcher_start,
            },
        .deadline = std::chrono::nanoseconds{static_cast<std::int64_t>(*deadline)},
        .boot_identity = lines[8],
        .broker_instance = lines[9],
        .profile = std::move(profile),
        .profile_epoch = profile_epoch,
        .policy_generation = policy_generation,
        .interactive = interactive,
        .state = *state == 1U ? ScopeState::active : ScopeState::closed,
    };
}

[[nodiscard]] auto read_scope(const RequestId &id) -> Result<ScopeRecord> {
    auto data =
        root_file(std::filesystem::path{scope_path} / scope_name(id), maximum_scope_record_bytes);
    if (!data.has_value()) {
        return std::unexpected{Error::denied};
    }
    auto record = parse_record(*data);
    if (!record.has_value() || record->request.value != id.value) {
        return std::unexpected{Error::denied};
    }
    return *record;
}

[[nodiscard]] auto read_persisted_scope_record(const int directory, const std::string_view name)
    -> Result<ScopeRecord> {
    if (directory < 0 || name.empty() || name.contains('/')) {
        return std::unexpected{Error::denied};
    }
    Descriptor const file{
        ::openat(directory, std::string{name}.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return std::unexpected{Error::denied};
    }
    struct stat before{};
    if (::fstat(file.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        !trusted_owner(before.st_uid) || before.st_nlink != 1U ||
        (before.st_mode & 0777U) != 0600U || before.st_size < 0 ||
        std::cmp_greater(before.st_size, maximum_scope_record_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::string data(static_cast<std::size_t>(before.st_size), '\0');
    std::size_t offset{};
    while (offset < data.size()) {
        const auto read_count = ::read(file.get(), data.data() + offset, data.size() - offset);
        if (read_count <= 0) {
            return std::unexpected{Error::denied};
        }
        offset += static_cast<std::size_t>(read_count);
    }
    struct stat after{};
    if (::fstat(file.get(), &after) != 0 || after.st_dev != before.st_dev ||
        after.st_ino != before.st_ino || after.st_mode != before.st_mode ||
        after.st_uid != before.st_uid || after.st_nlink != before.st_nlink ||
        after.st_size != before.st_size) {
        return std::unexpected{Error::denied};
    }
    auto record = parse_record(data);
    if (!record.has_value() || scope_name(record->request) != name) {
        return std::unexpected{Error::denied};
    }
    return *record;
}

[[nodiscard]] auto save_scope(const ScopeRecord &record) -> Result<void> {
    auto directory = secure_directory(std::filesystem::path{scope_path}, true);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    std::array<std::uint8_t, 8> nonce{};
    if (::getrandom(nonce.data(), nonce.size(), 0) != static_cast<ssize_t>(nonce.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string temporary{"t-" + hex(record.request)};
    for (const auto value : nonce) {
        temporary.push_back(digits[value >> 4U]);
        temporary.push_back(digits[value & 0x0fU]);
    }
    Descriptor file{::openat(directory->get(), temporary.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const std::string data = serialize(record);
    std::size_t position{};
    while (position < data.size()) {
        const auto written = ::write(file.get(), data.data() + position, data.size() - position);
        if (written <= 0) {
            (void)::unlinkat(directory->get(), temporary.c_str(), 0);
            return std::unexpected{Error::unavailable};
        }
        position += static_cast<std::size_t>(written);
    }
    if (::fsync(file.get()) != 0) {
        (void)::unlinkat(directory->get(), temporary.c_str(), 0);
        return std::unexpected{Error::unavailable};
    }
    file.reset();
    const std::string permanent = scope_name(record.request);
    if (::syscall(SYS_renameat2, directory->get(), temporary.c_str(), directory->get(),
                  permanent.c_str(), 0U) != 0 ||
        ::fsync(directory->get()) != 0) {
        (void)::unlinkat(directory->get(), temporary.c_str(), 0);
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return {};
}

[[nodiscard]] auto now() -> std::chrono::nanoseconds {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch());
}

[[nodiscard]] auto argv_strings(const Argv &argv) -> Result<std::vector<std::string>> {
    if (argv.empty() || argv.size() > Limits::maximum_arguments) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<std::string> result;
    result.reserve(argv.size());
    std::size_t aggregate{};
    for (const auto &argument : argv) {
        if (argument.empty() || argument.size() > Limits::maximum_argument_bytes ||
            aggregate > Limits::maximum_aggregate_argument_bytes - argument.size()) {
            return std::unexpected{Error::invalid_input};
        }
        aggregate += argument.size();
        std::string value;
        value.reserve(argument.size());
        for (const auto byte : argument) {
            const auto character = std::to_integer<unsigned char>(byte);
            if (character == 0U) {
                return std::unexpected{Error::invalid_input};
            }
            value.push_back(static_cast<char>(character));
        }
        result.push_back(std::move(value));
    }
    if (result.front().front() != '/') {
        return std::unexpected{Error::invalid_input};
    }
    return result;
}

[[nodiscard]] auto child_identity(const ProcessId pid) -> Result<ProcessIdentity> {
    const auto uid = real_uid(pid);
    const auto start = process_start(pid);
    if (!uid.has_value() || !start.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    return ProcessIdentity{.uid = *uid, .pid = pid, .start_identity = *start};
}

[[nodiscard]] auto peer_capture_is_current(const KernelPeer &peer) -> bool {
#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
    if (const auto *const environment = offline_scope_test_environment(); environment != nullptr) {
        return environment->pidfd_live && environment->observed_peer.uid == peer.process().uid &&
               environment->observed_peer.pid == peer.process().pid &&
               environment->observed_peer.start_identity == peer.process().start_identity &&
               environment->observed_cgroup == peer.cgroup_identity();
    }
#endif
    const auto observed = child_identity(peer.process().pid);
    const auto cgroup = process_cgroup(peer.process().pid);
    return observed.has_value() && cgroup.has_value() &&
           pidfd_alive(peer.pidfd(), peer.process().pid) && observed->uid == peer.process().uid &&
           observed->pid == peer.process().pid &&
           observed->start_identity == peer.process().start_identity &&
           observed_cgroup_inode(peer.process().pid) == peer.cgroup_identity();
}

[[nodiscard]] auto wait_for_child_exit(ProcessId pid) -> bool;

[[nodiscard]] auto pidfd_matches_launcher(const int descriptor, const ProcessIdentity &launcher)
    -> bool {
    if (descriptor < 0 || launcher.pid <= 0) {
        return false;
    }
    std::ifstream input{"/proc/self/fdinfo/" + std::to_string(descriptor)};
    std::string line;
    bool matched{};
    while (std::getline(input, line)) {
        if (line.starts_with("Pid:\t")) {
            const auto observed = numeric(std::string_view{line}.substr(5U));
            matched = observed.has_value() && std::cmp_equal(*observed, launcher.pid);
            break;
        }
    }
    const auto observed = child_identity(launcher.pid);
    return matched && observed.has_value() && observed->uid == launcher.uid &&
           observed->pid == launcher.pid && observed->start_identity == launcher.start_identity;
}

[[nodiscard]] auto interactive_launcher_is_live(const int descriptor,
                                                const ProcessIdentity &launcher) -> bool {
    return pidfd_matches_launcher(descriptor, launcher) && pidfd_alive(descriptor, launcher.pid);
}

auto terminate_interactive_launcher(const int descriptor, const ProcessIdentity &launcher) -> bool {
    if (!interactive_launcher_is_live(descriptor, launcher)) {
        return false;
    }
    return ::syscall(SYS_pidfd_send_signal, descriptor, linux_sigkill, nullptr, 0U) == 0;
}

[[nodiscard]] auto wait_for_interactive_launcher(const int descriptor,
                                                 const ProcessIdentity &launcher) -> bool {
    return pidfd_matches_launcher(descriptor, launcher) && wait_for_child_exit(launcher.pid);
}

[[nodiscard]] auto pidfd(const ProcessId pid) -> Descriptor {
    const auto result = ::syscall(SYS_pidfd_open, pid, 0);
    if (result < 0 || result > INT32_MAX) {
        return Descriptor{};
    }
    return Descriptor{static_cast<int>(result)};
}

auto terminate_process(const ProcessId pid) -> void {
    (void)::syscall(SYS_kill, pid, linux_sigkill);
}

[[nodiscard]] auto wait_for_child_exit(const ProcessId pid) -> bool {
    while (::waitpid(pid, nullptr, 0) < 0) {
        if (errno != EINTR) {
            return errno == ECHILD;
        }
    }
    return true;
}

[[nodiscard]] auto release_child(const int gate, const ProcessId pid) -> bool {
    // The broker was checked to be single-threaded before fork; ignore EPIPE's signal only
    // around this one pipe write so a dead held child cannot kill the broker before cleanup.
    constexpr int linux_sigpipe{13};
    const auto previous = std::signal(linux_sigpipe, SIG_IGN);
    if (previous == SIG_ERR) {
        terminate_process(pid);
        (void)::waitpid(pid, nullptr, 0);
        return false;
    }
    const char release{'R'};
    const bool released = ::write(gate, &release, 1U) == 1;
    const bool restored = std::signal(linux_sigpipe, previous) != SIG_ERR;
    if (released && restored) {
        return true;
    }
    terminate_process(pid);
    (void)::waitpid(pid, nullptr, 0);
    return false;
}

[[nodiscard]] auto release_interactive_child(const int gate, const int launcher_pidfd,
                                             const ProcessIdentity &launcher) -> bool {
    if (!interactive_launcher_is_live(launcher_pidfd, launcher)) {
        return false;
    }
    constexpr int linux_sigpipe{13};
    const auto previous = std::signal(linux_sigpipe, SIG_IGN);
    if (previous == SIG_ERR) {
        return false;
    }
    const char release{'R'};
    const bool released = ::write(gate, &release, 1U) == 1;
    const bool restored = std::signal(linux_sigpipe, previous) != SIG_ERR;
    return released && restored;
}

[[nodiscard]] auto held_scope_matches(const RequestId &request, const CgroupIdentity identity)
    -> bool {
    auto &registry = scope_registry();
    const std::scoped_lock lock{registry.mutex};
    const auto held = registry.held.find(scope_name(request));
    struct stat metadata{};
    return held != registry.held.end() && ::fstat(held->second.cgroup.get(), &metadata) == 0 &&
           metadata.st_ino == identity;
}

auto cleanup_failed_release(const RequestId &request, const std::string &name) -> void {
    const auto closed = close_scope(request);
    if (!closed.has_value()) {
        auto &registry = scope_registry();
        const std::scoped_lock lock{registry.mutex};
        registry.held.erase(name);
    }
}

[[nodiscard]] auto local_after_closure(const bool interactive) -> bool {
    const auto current_mode = mode();
    return current_mode.has_value() &&
           (*current_mode == "disabled\n" || (!interactive && broker_available()));
}

[[nodiscard]] auto account_groups(const passwd &requester) -> Result<std::vector<gid_t>> {
    int count{};
    (void)::getgrouplist(requester.pw_name, requester.pw_gid, nullptr, &count);
    if (count < 1 || count > 64) {
        return std::unexpected{Error::denied};
    }
    std::vector<gid_t> groups(static_cast<std::size_t>(count));
    if (::getgrouplist(requester.pw_name, requester.pw_gid, groups.data(), &count) < 0 ||
        count < 1 || count > 64) {
        return std::unexpected{Error::denied};
    }
    groups.resize(static_cast<std::size_t>(count));
    return groups;
}

[[nodiscard]] auto single_threaded() -> bool {
    std::error_code error;
    std::size_t count{};
    for (std::filesystem::directory_iterator entry{"/proc/self/task", error};
         !error && entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
        ++count;
        if (count > 1U) {
            return false;
        }
    }
    return !error && count == 1U;
}

[[nodiscard]] auto authorized_route(const Route &route) -> bool {
    return ::geteuid() == 0 && valid_id(route.id) && route.remaining_lifetime.count() > 0 &&
           route.remaining_lifetime <= Limits::maximum_route_duration;
}

[[nodiscard]] auto scoped_relay_is_root_owned() -> bool {
    const std::filesystem::path path{scoped_relay_path};
    auto directory = secure_directory(path.parent_path(), false);
    if (!directory.has_value()) {
        return false;
    }
    Descriptor const executable{
        ::openat(directory->get(), path.filename().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (executable.get() < 0 || ::fstat(executable.get(), &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 || metadata.st_gid != 0 ||
        (metadata.st_mode & (S_ISUID | S_ISGID | 0022U)) != 0U ||
        (metadata.st_mode & 0100U) == 0U) {
        return false;
    }
    errno = 0;
    return ::fgetxattr(executable.get(), "security.capability", nullptr, 0U) < 0 &&
           errno == ENODATA;
}

[[nodiscard]] auto scoped_relay_launch_is_admissible(const Route &route,
                                                     const std::span<const ReceivedFd> descriptors,
                                                     const std::chrono::nanoseconds deadline,
                                                     const std::chrono::nanoseconds current)
    -> bool {
    return authorized_route(route) && validate_relay_stdio(descriptors).has_value() &&
           scoped_relay_is_root_owned() && deadline > current;
}

[[nodiscard]] auto duplicate_relay_streams(const std::span<const ReceivedFd> descriptors)
    -> Result<std::array<ReceivedFd, 2>> {
    if (descriptors.size() != 2U) {
        return std::unexpected{Error::invalid_input};
    }
    std::array<ReceivedFd, 2> retained{
        ReceivedFd{::fcntl(descriptors[0].get(), F_DUPFD_CLOEXEC, 3)},
        ReceivedFd{::fcntl(descriptors[1].get(), F_DUPFD_CLOEXEC, 3)},
    };
    if (retained[0].get() < 0 || retained[1].get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    return retained;
}

[[nodiscard]] auto open_scoped_relay_cgroups() -> Result<Descriptor> {
    const auto current_mode = mode();
    const auto scopes = secure_directory(std::filesystem::path{scope_path}, true);
    auto cgroups = secure_directory(std::filesystem::path{cgroup_path}, true);
    if (!current_mode.has_value() || *current_mode != "enabled\n" || !broker_available() ||
        !scopes.has_value() || !cgroups.has_value()) {
        return std::unexpected{Error::denied};
    }
    return std::move(*cgroups);
}

enum class RelayDescriptorDirection {
    input,
    output,
};

enum class InteractiveDescriptorDirection {
    input,
    output,
};

constexpr std::size_t maximum_interactive_environment_entries{64U};
constexpr std::size_t maximum_interactive_environment_bytes{16'384U};
constexpr std::size_t maximum_interactive_profile_bytes{64U};
constexpr std::size_t maximum_interactive_path_bytes{4'096U};
constexpr std::string_view interactive_path{"/home/ntw/.local/bin:/usr/bin:/bin"};

[[nodiscard]] auto interactive_policy_matches(const ProfileId &profile,
                                              const std::uint64_t profile_epoch,
                                              const PolicyGeneration policy_generation) -> bool {
    const auto current = RootInteractivePolicyWitness::current();
    return current.has_value() && current->profile.value == profile.value &&
           current->profile_epoch == profile_epoch &&
           current->policy_generation == policy_generation;
}

[[nodiscard]] auto interactive_record_policy_is_current(const ScopeRecord &record) -> bool {
    return !record.interactive || interactive_policy_matches(record.profile, record.profile_epoch,
                                                             record.policy_generation);
}

[[nodiscard]] auto same_file(const struct stat &left, const struct stat &right) noexcept -> bool {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

[[nodiscard]] auto valid_interactive_pipe_descriptor(const int descriptor,
                                                     const InteractiveDescriptorDirection direction,
                                                     struct stat &metadata) noexcept -> bool {
    if (descriptor < 0 || ::isatty(descriptor) != 0 || ::fstat(descriptor, &metadata) != 0) {
        return false;
    }
    const int status_flags = ::fcntl(descriptor, F_GETFL);
    if (status_flags < 0) {
        return false;
    }
    const auto raw_flags = static_cast<unsigned int>(status_flags);
    if ((raw_flags & static_cast<unsigned int>(O_PATH)) != 0U) {
        return false;
    }
    const auto access = raw_flags & static_cast<unsigned int>(O_ACCMODE);
    const auto expected = direction == InteractiveDescriptorDirection::input
                              ? static_cast<unsigned int>(O_RDONLY)
                              : static_cast<unsigned int>(O_WRONLY);
    if (S_ISFIFO(metadata.st_mode)) {
        return access == expected;
    }
    if (!S_ISSOCK(metadata.st_mode) || access != static_cast<unsigned int>(O_RDWR)) {
        return false;
    }
    int socket_type{};
    socklen_t type_length{sizeof(socket_type)};
    sockaddr_storage peer{};
    socklen_t peer_length{sizeof(peer)};
    // INVARIANT: sockaddr_storage begins with sockaddr fields and is large enough for peer.
    auto *const peer_address = reinterpret_cast<sockaddr *>(&peer);
    return ::getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &socket_type, &type_length) == 0 &&
           type_length == sizeof(socket_type) && socket_type == SOCK_STREAM &&
           ::getpeername(descriptor, peer_address, &peer_length) == 0;
}

[[nodiscard]] auto valid_interactive_pty_descriptor(const int descriptor,
                                                    struct stat &metadata) noexcept -> bool {
    if (descriptor < 0 || ::isatty(descriptor) == 0 || ::fstat(descriptor, &metadata) != 0) {
        return false;
    }
    const int status_flags = ::fcntl(descriptor, F_GETFL);
    if (status_flags < 0) {
        return false;
    }
    const auto raw_flags = static_cast<unsigned int>(status_flags);
    int pty_number{};
    return (raw_flags & static_cast<unsigned int>(O_PATH)) == 0U &&
           (raw_flags & static_cast<unsigned int>(O_ACCMODE)) ==
               static_cast<unsigned int>(O_RDWR) &&
           ::ioctl(descriptor, TIOCGPTN, &pty_number) != 0;
}

[[nodiscard]] auto valid_interactive_working_directory(const std::string_view working_directory)
    -> bool {
    if (working_directory.empty() || working_directory.size() > maximum_interactive_path_bytes ||
        working_directory.front() != '/' || working_directory.contains('\0')) {
        return false;
    }
    const std::filesystem::path path{working_directory};
    return path.is_absolute() && path == path.lexically_normal();
}

[[nodiscard]] auto valid_environment_name(const std::string_view name) -> bool {
    if (name.empty() ||
        (std::isalpha(static_cast<unsigned char>(name.front())) == 0 && name.front() != '_')) {
        return false;
    }
    return std::all_of(name.begin() + 1, name.end(), [](const char character) {
        return std::isalnum(static_cast<unsigned char>(character)) != 0 || character == '_';
    });
}

[[nodiscard]] auto allowed_interactive_environment_name(const std::string_view name) -> bool {
    return name == "HOME" || name == "USER" || name == "LOGNAME" || name == "SHELL" ||
           name == "TERM" || name == "COLORTERM" || name == "LANG" || name == "TZ" ||
           name == "PATH" || name.starts_with("LC_");
}

[[nodiscard]] auto duplicate_interactive_streams(const std::span<const ReceivedFd> descriptors)
    -> Result<std::vector<ReceivedFd>> {
    std::vector<ReceivedFd> retained;
    retained.reserve(descriptors.size());
    for (const ReceivedFd &descriptor : descriptors) {
        const int duplicate = ::fcntl(descriptor.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (duplicate < 0) {
            return std::unexpected{Error::unavailable};
        }
        retained.emplace_back(duplicate);
    }
    return retained;
}

[[nodiscard]] auto valid_relay_descriptor(const int descriptor,
                                          const RelayDescriptorDirection direction,
                                          struct stat &metadata) noexcept -> bool {
    if (descriptor < 0 || ::isatty(descriptor) != 0 || ::fstat(descriptor, &metadata) != 0) {
        return false;
    }
    const int status_flags = ::fcntl(descriptor, F_GETFL);
    if (status_flags < 0) {
        return false;
    }
    const auto raw_flags = static_cast<unsigned int>(status_flags);
    if ((raw_flags & static_cast<unsigned int>(O_PATH)) != 0U) {
        return false;
    }
    const auto access = raw_flags & static_cast<unsigned int>(O_ACCMODE);
    const auto expected = direction == RelayDescriptorDirection::input
                              ? static_cast<unsigned int>(O_RDONLY)
                              : static_cast<unsigned int>(O_WRONLY);
    if (S_ISFIFO(metadata.st_mode)) {
        return access == expected;
    }
    if (!S_ISSOCK(metadata.st_mode) || access != static_cast<unsigned int>(O_RDWR)) {
        return false;
    }
    int socket_type{};
    socklen_t type_length{sizeof(socket_type)};
    sockaddr_storage peer{};
    socklen_t peer_length{sizeof(peer)};
    // INVARIANT: sockaddr_storage begins with sockaddr fields and is large enough for peer.
    auto *const peer_address = reinterpret_cast<sockaddr *>(&peer);
    return ::getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &socket_type, &type_length) == 0 &&
           type_length == sizeof(socket_type) && socket_type == SOCK_STREAM &&
           ::getpeername(descriptor, peer_address, &peer_length) == 0;
}

[[nodiscard]] auto relay_child_still_owns_stream(const ProcessId pid, const int standard_fd,
                                                 const struct stat &expected) -> bool {
    if (pid <= 0 || (standard_fd != STDIN_FILENO && standard_fd != STDOUT_FILENO)) {
        return false;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/fd/" + std::to_string(standard_fd);
    struct stat observed{};
    return ::stat(path.c_str(), &observed) == 0 && observed.st_dev == expected.st_dev &&
           observed.st_ino == expected.st_ino;
}

[[noreturn]] auto exec_scoped_child(const int gate_read, const int gate_write, const int ready_read,
                                    const int ready_write, const uid_t uid, const gid_t gid,
                                    const std::vector<gid_t> &groups,
                                    const std::vector<char *> &arguments) -> void {
    (void)::close(gate_write);
    (void)::close(ready_read);
    if (::setgroups(groups.size(), groups.data()) != 0 || ::setgid(gid) != 0 ||
        ::setuid(uid) != 0 || ::chdir("/") != 0) {
        _exit(125);
    }
    const char ready_byte{'Y'};
    if (::write(ready_write, &ready_byte, 1U) != 1) {
        _exit(125);
    }
    (void)::close(ready_write);
    char release{};
    if (::read(gate_read, &release, 1U) != 1 || release != 'R') {
        _exit(125);
    }
    (void)::close(gate_read);
    // INVARIANT: all descriptors above stdio belong to the broker and none authorize the child.
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) {
        _exit(125);
    }
    char *const environment[] = {nullptr};
    (void)::execve(arguments.front(), arguments.data(), environment);
    _exit(127);
}

[[noreturn]] auto exec_scoped_relay_child(const int gate_read, const int gate_write,
                                          const int ready_read, const int ready_write,
                                          const int input, const int output, const uid_t uid,
                                          const gid_t gid, const std::vector<gid_t> &groups)
    -> void {
    (void)::close(gate_write);
    (void)::close(ready_read);
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        ::setgroups(groups.size(), groups.data()) != 0 || ::setgid(gid) != 0 ||
        ::setuid(uid) != 0 || ::chdir("/") != 0) {
        _exit(125);
    }
    Descriptor const relay_input{::fcntl(input, F_DUPFD_CLOEXEC, STDERR_FILENO + 1)};
    Descriptor const relay_output{::fcntl(output, F_DUPFD_CLOEXEC, STDERR_FILENO + 1)};
    Descriptor const null_output{::open("/dev/null", O_WRONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (relay_input.get() < 0 || relay_output.get() < 0 || null_output.get() < 0 ||
        ::dup2(relay_input.get(), STDIN_FILENO) != STDIN_FILENO ||
        ::dup2(relay_output.get(), STDOUT_FILENO) != STDOUT_FILENO ||
        ::dup2(null_output.get(), STDERR_FILENO) != STDERR_FILENO) {
        _exit(125);
    }
    const char ready_byte{'Y'};
    if (::write(ready_write, &ready_byte, 1U) != 1) {
        _exit(125);
    }
    (void)::close(ready_write);
    char release{};
    if (::read(gate_read, &release, 1U) != 1 || release != 'R') {
        _exit(125);
    }
    (void)::close(gate_read);
    // INVARIANT: stdin, stdout, and stderr are the only descriptors the relay may inherit.
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) {
        _exit(125);
    }
    char executable[]{"/usr/libexec/omarchy-privilege/privilege-scoped-relay"};
    char *const arguments[]{executable, nullptr};
    char *const environment[]{nullptr};
    (void)::execve(executable, arguments, environment);
    _exit(127);
}

[[noreturn]] auto
exec_interactive_child(const InteractiveStdioTopology topology, const int gate_read,
                       const int gate_write, const int ready_read, const int ready_write,
                       const std::span<const ReceivedFd> stdio, const uid_t uid, const gid_t gid,
                       const std::vector<gid_t> &groups, const std::string_view working_directory,
                       const std::vector<char *> &arguments, const std::vector<char *> &environment)
    -> void {
    (void)::close(gate_write);
    (void)::close(ready_read);
    if (::prctl(PR_SET_PDEATHSIG, linux_sigkill, 0, 0, 0) != 0 ||
        ::setgroups(groups.size(), groups.data()) != 0 || ::setgid(gid) != 0 ||
        ::setuid(uid) != 0 || ::getppid() == 1) {
        _exit(125);
    }
    if (topology == InteractiveStdioTopology::pty) {
        if (::setsid() < 0 || ::ioctl(stdio.front().get(), TIOCSCTTY, 0) != 0 ||
            ::dup2(stdio.front().get(), STDIN_FILENO) != STDIN_FILENO ||
            ::dup2(stdio.front().get(), STDOUT_FILENO) != STDOUT_FILENO ||
            ::dup2(stdio.front().get(), STDERR_FILENO) != STDERR_FILENO) {
            _exit(125);
        }
    } else if (::setpgid(0, 0) != 0 || ::dup2(stdio[0].get(), STDIN_FILENO) != STDIN_FILENO ||
               ::dup2(stdio[1].get(), STDOUT_FILENO) != STDOUT_FILENO ||
               ::dup2(stdio[2].get(), STDERR_FILENO) != STDERR_FILENO) {
        _exit(125);
    }
    if (::chdir(std::string{working_directory}.c_str()) != 0) {
        _exit(125);
    }
    const char ready_byte{'Y'};
    if (::write(ready_write, &ready_byte, 1U) != 1) {
        _exit(125);
    }
    (void)::close(ready_write);
    char release{};
    if (::read(gate_read, &release, 1U) != 1 || release != 'R') {
        _exit(125);
    }
    (void)::close(gate_read);
    // INVARIANT: the validated standard descriptors are the only descriptors the child inherits.
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) {
        _exit(125);
    }
    (void)::execve(arguments.front(), arguments.data(), environment.data());
    _exit(127);
}

struct InteractiveChildEnrollment final {
    Scope scope;
    Descriptor held_pidfd;
};

[[nodiscard]] auto enroll_interactive_child(
    const ProcessId child, const int ready_read, Descriptor &release_gate, const Descriptor &cgroup,
    const struct stat &cgroup_metadata, const UserId requester_uid, const RequestId &request,
    const RouteId &route_id, const std::chrono::nanoseconds original_deadline,
    const std::string &launch_broker_instance, const ProfileId &profile,
    const std::uint64_t profile_epoch, const PolicyGeneration policy_generation)
    -> Result<InteractiveChildEnrollment> {
    char ready_byte{};
    if (::read(ready_read, &ready_byte, 1U) != 1 || ready_byte != 'Y') {
        release_gate.reset();
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    auto identity = child_identity(child);
    Descriptor held_pidfd = pidfd(child);
    Descriptor const procs{
        ::openat(cgroup.get(), "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW)};
    const std::string pid_text = std::to_string(child);
    if (!identity.has_value() || identity->uid != requester_uid || held_pidfd.get() < 0 ||
        procs.get() < 0 ||
        ::write(procs.get(), pid_text.data(), pid_text.size()) !=
            static_cast<ssize_t>(pid_text.size())) {
        release_gate.reset();
        if (identity.has_value() && held_pidfd.get() >= 0) {
            (void)terminate_interactive_launcher(held_pidfd.get(), *identity);
            (void)wait_for_interactive_launcher(held_pidfd.get(), *identity);
        } else {
            (void)::waitpid(child, nullptr, 0);
        }
        return std::unexpected{Error::unavailable};
    }
    const auto owner = child_identity(::getpid());
    const auto boot = boot_identity();
    if (!owner.has_value() || !boot.has_value() || now() >= original_deadline ||
        broker_instance() != launch_broker_instance) {
        release_gate.reset();
        (void)terminate_interactive_launcher(held_pidfd.get(), *identity);
        (void)wait_for_interactive_launcher(held_pidfd.get(), *identity);
        return std::unexpected{Error::expired};
    }
    Scope const scope{
        .route_id = route_id,
        .request_id = request,
        .launcher = *identity,
        .cgroup_identity = cgroup_metadata.st_ino,
        .deadline = original_deadline,
        .state = ScopeState::active,
    };
    ScopeRecord const record{
        .request = request,
        .route = route_id,
        .cgroup = cgroup_metadata.st_ino,
        .owner = *owner,
        .launcher = *identity,
        .deadline = original_deadline,
        .boot_identity = *boot,
        .broker_instance = launch_broker_instance,
        .profile = profile,
        .profile_epoch = profile_epoch,
        .policy_generation = policy_generation,
        .interactive = true,
    };
    if (!save_scope(record).has_value()) {
        release_gate.reset();
        (void)terminate_interactive_launcher(held_pidfd.get(), *identity);
        (void)wait_for_interactive_launcher(held_pidfd.get(), *identity);
        return std::unexpected{Error::unavailable};
    }
    return InteractiveChildEnrollment{.scope = scope, .held_pidfd = std::move(held_pidfd)};
}

[[nodiscard]] auto socket_option_enabled(const int socket, const int option) -> bool {
    int enabled{};
    socklen_t length{sizeof(enabled)};
    return ::getsockopt(socket, SOL_SOCKET, option, &enabled, &length) == 0 &&
           length == sizeof(enabled) && enabled == 1;
}

[[nodiscard]] auto bounded_ancillary(const bool invalid, const std::size_t rights_messages,
                                     const std::size_t transferred, const std::size_t pidfds)
    -> bool {
    return !invalid && rights_messages <= 1U && transferred <= 4U && pidfds == 1U;
}

[[nodiscard]] auto parse_ancillary_entry(cmsghdr *const entry, std::optional<ucred> &credentials,
                                         std::vector<Descriptor> &pidfds,
                                         std::vector<ReceivedFd> &transferred,
                                         std::size_t &rights_messages) -> bool {
    if (entry->cmsg_level != SOL_SOCKET) {
        return false;
    }
    if (entry->cmsg_type == SCM_CREDENTIALS && entry->cmsg_len == CMSG_LEN(sizeof(ucred))) {
        ucred value{};
        // INVARIANT: cmsg_len was checked against the exact ucred payload length.
        std::memcpy(&value, CMSG_DATA(entry), sizeof(value));
        if (credentials.has_value()) {
            return false;
        }
        credentials = value;
        return true;
    }
    if (entry->cmsg_type == SCM_PIDFD && entry->cmsg_len == CMSG_LEN(sizeof(int))) {
        int value{-1};
        // INVARIANT: cmsg_len was checked against the exact descriptor payload length.
        std::memcpy(&value, CMSG_DATA(entry), sizeof(value));
        pidfds.emplace_back(value);
        return true;
    }
    if (entry->cmsg_type != SCM_RIGHTS || entry->cmsg_len <= CMSG_LEN(0U) ||
        (entry->cmsg_len - CMSG_LEN(0U)) % sizeof(int) != 0U) {
        return false;
    }
    const auto descriptors = (entry->cmsg_len - CMSG_LEN(0U)) / sizeof(int);
    std::array<int, 32> values{};
    if (descriptors > values.size()) {
        return false;
    }
    // INVARIANT: cmsg_len is integral descriptor bytes within the control buffer.
    std::memcpy(values.data(), CMSG_DATA(entry), descriptors * sizeof(int));
    for (std::size_t index{}; index < descriptors; ++index) {
        transferred.emplace_back(values[index]);
    }
    ++rights_messages;
    return true;
}

} // namespace

auto current_interactive_broker_instance() -> Result<std::string> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const auto instance = broker_instance();
    if (!instance.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    return *instance;
}

namespace {
auto unregister_owned_broker_listener(const std::uint64_t registration,
                                      const ProcessId owner) noexcept -> void {
    if (registration == 0U || owner != static_cast<ProcessId>(::getpid())) {
        return;
    }
    auto &registry = broker_listener_registry();
    const std::scoped_lock lock{registry.mutex};
    if (registry.listener.has_value() && registry.listener->registration == registration &&
        registry.listener->owner == owner) {
        registry.listener.reset();
    }
}
} // namespace

BrokerListenerWitness::BrokerListenerWitness(const std::uint64_t registration,
                                             const ProcessId owner) noexcept
    : registration_{registration}, owner_{owner} {}

BrokerListenerWitness::BrokerListenerWitness(BrokerListenerWitness &&other) noexcept
    : registration_{std::exchange(other.registration_, 0U)}, owner_{other.owner_} {}

auto BrokerListenerWitness::operator=(BrokerListenerWitness &&other) noexcept
    -> BrokerListenerWitness & {
    if (this != &other) {
        reset();
        registration_ = std::exchange(other.registration_, 0U);
        owner_ = other.owner_;
    }
    return *this;
}

BrokerListenerWitness::~BrokerListenerWitness() { reset(); }

auto BrokerListenerWitness::reset() noexcept -> void {
    unregister_owned_broker_listener(registration_, owner_);
    registration_ = 0U;
}

auto BrokerListenerWitness::register_owned_listener(const int listener)
    -> Result<BrokerListenerWitness> {
    if (::geteuid() != 0 || !fixed_broker_listener(listener)) {
        return std::unexpected{Error::denied};
    }
    const auto metadata = broker_socket_metadata();
    if (!metadata.has_value()) {
        return std::unexpected{Error::denied};
    }
    Descriptor duplicate{::fcntl(listener, F_DUPFD_CLOEXEC, 3)};
    if (duplicate.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto owner = static_cast<ProcessId>(::getpid());
    auto &registry = broker_listener_registry();
    const std::scoped_lock lock{registry.mutex};
    if (registry.listener.has_value()) {
        return std::unexpected{Error::denied};
    }
    const std::uint64_t registration = registry.next_registration++;
    if (registration == 0U) {
        return std::unexpected{Error::unavailable};
    }
    registry.listener.emplace(OwnedBrokerListener{
        .listener = std::move(duplicate),
        .device = metadata->st_dev,
        .inode = metadata->st_ino,
        .owner = owner,
        .owner_uid = 0U,
        .registration = registration,
    });
    return BrokerListenerWitness{registration, owner};
}

RootInteractivePolicyWitness::RootInteractivePolicyWitness(
    std::shared_ptr<const InteractivePolicySnapshotSource> source) noexcept
    : source_{std::move(source)} {}

auto RootInteractivePolicyWitness::install(RootInteractivePolicyWitness witness) -> Result<void> {
    if (::geteuid() != 0 || !witness.source_) {
        return std::unexpected{Error::denied};
    }
    auto &registry = interactive_policy_witness_registry();
    const std::scoped_lock lock{registry.mutex};
    registry.source = std::move(witness.source_);
    return {};
}

auto RootInteractivePolicyWitness::current() -> Result<InteractivePolicySnapshot> {
    std::shared_ptr<const InteractivePolicySnapshotSource> source;
    {
        auto &registry = interactive_policy_witness_registry();
        const std::scoped_lock lock{registry.mutex};
        source = registry.source;
    }
    if (::geteuid() != 0 || !source) {
        return std::unexpected{Error::denied};
    }
    return source->current_snapshot();
}

ReceivedFd::ReceivedFd(const int descriptor) noexcept : descriptor_{descriptor} {}

ReceivedFd::ReceivedFd(ReceivedFd &&other) noexcept
    : descriptor_{std::exchange(other.descriptor_, -1)} {}

auto ReceivedFd::operator=(ReceivedFd &&other) noexcept -> ReceivedFd & {
    if (this != &other) {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = std::exchange(other.descriptor_, -1);
    }
    return *this;
}

ReceivedFd::~ReceivedFd() {
    if (descriptor_ >= 0) {
        (void)::close(descriptor_);
    }
}

auto ReceivedFd::release() noexcept -> int { return std::exchange(descriptor_, -1); }

KernelPeer::KernelPeer(const int pidfd, const ProcessIdentity process,
                       const CgroupIdentity cgroup_identity,
                       std::vector<ReceivedFd> transferred) noexcept
    : pidfd_{pidfd}, process_{process}, cgroup_identity_{cgroup_identity},
      transferred_{std::move(transferred)} {}

KernelPeer::KernelPeer(KernelPeer &&other) noexcept
    : pidfd_{std::exchange(other.pidfd_, -1)}, process_{other.process_},
      cgroup_identity_{other.cgroup_identity_}, transferred_{std::move(other.transferred_)} {}

auto KernelPeer::retain_without_descriptors() const -> Result<KernelPeer> {
    if (pidfd_ < 0) {
        return std::unexpected{Error::denied};
    }
    const int duplicated = ::fcntl(pidfd_, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicated < 0) {
        return std::unexpected{Error::unavailable};
    }
    return KernelPeer{duplicated, process_, cgroup_identity_, {}};
}

auto KernelPeer::operator=(KernelPeer &&other) noexcept -> KernelPeer & {
    if (this != &other) {
        if (pidfd_ >= 0) {
            (void)::close(pidfd_);
        }
        pidfd_ = std::exchange(other.pidfd_, -1);
        process_ = other.process_;
        cgroup_identity_ = other.cgroup_identity_;
        transferred_ = std::move(other.transferred_);
    }
    return *this;
}

KernelPeer::~KernelPeer() {
    if (pidfd_ >= 0) {
        (void)::close(pidfd_);
    }
}

auto KernelPeer::take_transferred_descriptors() -> std::vector<ReceivedFd> {
    return std::exchange(transferred_, {});
}

auto validate_relay_stdio(const std::span<const ReceivedFd> descriptors) -> Result<void> {
    if (descriptors.size() != 2U) {
        return std::unexpected{Error::denied};
    }
    struct stat input_metadata{};
    struct stat output_metadata{};
    if (!valid_relay_descriptor(descriptors[0].get(), RelayDescriptorDirection::input,
                                input_metadata) ||
        !valid_relay_descriptor(descriptors[1].get(), RelayDescriptorDirection::output,
                                output_metadata) ||
        (input_metadata.st_dev == output_metadata.st_dev &&
         input_metadata.st_ino == output_metadata.st_ino)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto validate_interactive_stdio(const InteractiveStdioTopology topology,
                                const std::span<const ReceivedFd> descriptors) -> Result<void> {
    if (topology == InteractiveStdioTopology::pty) {
        struct stat metadata{};
        if (descriptors.size() != 1U ||
            !valid_interactive_pty_descriptor(descriptors.front().get(), metadata)) {
            return std::unexpected{Error::denied};
        }
        return {};
    }
    if (topology != InteractiveStdioTopology::pipes || descriptors.size() != 3U) {
        return std::unexpected{Error::denied};
    }
    std::array<struct stat, 3> metadata{};
    if (!valid_interactive_pipe_descriptor(descriptors[0].get(),
                                           InteractiveDescriptorDirection::input, metadata[0]) ||
        !valid_interactive_pipe_descriptor(descriptors[1].get(),
                                           InteractiveDescriptorDirection::output, metadata[1]) ||
        !valid_interactive_pipe_descriptor(descriptors[2].get(),
                                           InteractiveDescriptorDirection::output, metadata[2]) ||
        same_file(metadata[0], metadata[1]) || same_file(metadata[0], metadata[2]) ||
        same_file(metadata[1], metadata[2])) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto validate_interactive_argv(const Argv &argv) -> Result<void> {
    const auto command = argv_strings(argv);
    if (!command.has_value() || command->front().size() > maximum_interactive_path_bytes ||
        command->front().contains("/../") || command->front().ends_with("/..")) {
        return std::unexpected{Error::invalid_input};
    }
    return {};
}

auto validate_interactive_environment(const std::vector<std::string> &environment) -> Result<void> {
    if (environment.empty() || environment.size() > maximum_interactive_environment_entries) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t total{};
    bool has_path{};
    for (auto current = environment.begin(); current != environment.end(); ++current) {
        const std::string &entry = *current;
        const auto separator = entry.find('=');
        if (separator == std::string::npos || separator == 0U || entry.contains('\0') ||
            entry.size() > maximum_interactive_path_bytes ||
            total > maximum_interactive_environment_bytes - entry.size()) {
            return std::unexpected{Error::invalid_input};
        }
        total += entry.size();
        const std::string_view name{entry.data(), separator};
        if (!valid_environment_name(name) || !allowed_interactive_environment_name(name)) {
            return std::unexpected{Error::denied};
        }
        if (name == "PATH") {
            if (entry.substr(separator + 1U) != interactive_path) {
                return std::unexpected{Error::denied};
            }
            has_path = true;
        }
        if (std::any_of(environment.begin(), current, [&name](const std::string &previous) {
                return previous.substr(0U, previous.find('=')) == name;
            })) {
            return std::unexpected{Error::invalid_input};
        }
    }
    return has_path ? Result<void>{} : Result<void>{std::unexpected{Error::invalid_input}};
}

auto KernelPeer::enable_capture(const int socket) -> Result<void> {
    const int enabled{1};
    if (::setsockopt(socket, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0 ||
        ::setsockopt(socket, SOL_SOCKET, SO_PASSPIDFD, &enabled, sizeof(enabled)) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

auto KernelPeer::receive(const int socket, const std::span<std::byte> payload)
    -> Result<std::pair<KernelPeer, std::size_t>> {
    if (!socket_option_enabled(socket, SO_PASSCRED) ||
        !socket_option_enabled(socket, SO_PASSPIDFD)) {
        return std::unexpected{Error::denied};
    }
    alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int)) +
                                          CMSG_SPACE(4U * sizeof(int))>
        control{};
    iovec vector{.iov_base = payload.data(), .iov_len = payload.size()};
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto count = ::recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
    std::optional<ucred> credentials;
    std::vector<Descriptor> pidfds;
    std::vector<ReceivedFd> transferred;
    bool invalid_ancillary{};
    std::size_t rights_messages{};
    for (auto *entry = CMSG_FIRSTHDR(&message); entry != nullptr;
         entry = CMSG_NXTHDR(&message, entry)) {
        if (!parse_ancillary_entry(entry, credentials, pidfds, transferred, rights_messages)) {
            invalid_ancillary = true;
        }
    }
    if (count <= 0 ||
        !bounded_ancillary(invalid_ancillary, rights_messages, transferred.size(), pidfds.size()) ||
        !credentials.has_value() || credentials->pid <= 0 ||
        (static_cast<unsigned int>(message.msg_flags) &
         (static_cast<unsigned int>(MSG_CTRUNC) | static_cast<unsigned int>(MSG_TRUNC))) != 0U ||
        !pidfd_alive(pidfds.front().get(), credentials->pid)) {
        return std::unexpected{Error::denied};
    }
    const auto start = process_start(credentials->pid);
    const auto uid = real_uid(credentials->pid);
    const auto cgroup = observed_cgroup_inode(credentials->pid);
    if (!start.has_value() || !uid.has_value() || !cgroup.has_value() || *uid != credentials->uid ||
        !pidfd_alive(pidfds.front().get(), credentials->pid)) {
        return std::unexpected{Error::denied};
    }
    KernelPeer peer{pidfds.front().release(),
                    ProcessIdentity{
                        .uid = *uid,
                        .pid = credentials->pid,
                        .start_identity = *start,
                    },
                    *cgroup, std::move(transferred)};
    return std::pair<KernelPeer, std::size_t>{std::move(peer), static_cast<std::size_t>(count)};
}

auto scope_launch_deadline(const Route &route,
                           const std::optional<std::chrono::nanoseconds> requested_deadline,
                           const std::chrono::nanoseconds current) noexcept
    -> std::chrono::nanoseconds {
    return requested_deadline.value_or(current + route.remaining_lifetime);
}

auto launch_scope(const Route &route, const Argv &argv,
                  const std::optional<std::chrono::nanoseconds> requested_deadline)
    -> Result<Scope> {
    if (!authorized_route(route)) {
        return std::unexpected{Error::denied};
    }
    auto command = argv_strings(argv);
    auto current_mode = mode();
    auto const scopes = secure_directory(std::filesystem::path{scope_path}, true);
    auto cgroups = secure_directory(std::filesystem::path{cgroup_path}, true);
    if (!command.has_value() || !current_mode.has_value() || *current_mode != "enabled\n" ||
        !broker_available() || !scopes.has_value() || !cgroups.has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto *const requester = ::getpwnam("ntw");
    if (requester == nullptr || requester->pw_uid != 1000U) {
        return std::unexpected{Error::denied};
    }
    auto groups = account_groups(*requester);
    if (!groups.has_value() || !single_threaded()) {
        return std::unexpected{Error::denied};
    }
    RequestId request{};
    if (::getrandom(request.value.data(), request.value.size(), 0) !=
        static_cast<ssize_t>(request.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    const std::string name = scope_name(request);
    if (::mkdirat(cgroups->get(), name.c_str(), 0700) != 0) {
        return std::unexpected{Error::unavailable};
    }
    CreatedCgroup created_cgroup{cgroups->get(), name};
    Descriptor cgroup{
        ::openat(cgroups->get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat cgroup_metadata{};
    if (cgroup.get() < 0 || ::fstat(cgroup.get(), &cgroup_metadata) != 0 ||
        cgroup_metadata.st_uid != 0 || (cgroup_metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    std::array<int, 2> gate{};
    if (::pipe2(gate.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor gate_read{gate[0]};
    const Descriptor gate_write{gate[1]};
    std::array<int, 2> ready{};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor ready_read{ready[0]};
    Descriptor ready_write{ready[1]};
    std::vector<char *> arguments;
    arguments.reserve(command->size() + 1U);
    for (auto &part : *command) {
        arguments.push_back(part.data());
    }
    arguments.push_back(nullptr);
    const auto child = ::fork();
    if (child < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        exec_scoped_child(gate_read.get(), gate_write.get(), ready_read.get(), ready_write.get(),
                          requester->pw_uid, requester->pw_gid, *groups, arguments);
    }
    gate_read.reset();
    ready_write.reset();
    char ready_byte{};
    if (::read(ready_read.get(), &ready_byte, 1U) != 1 || ready_byte != 'Y') {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    auto identity = child_identity(child);
    Descriptor held_pidfd = pidfd(child);
    Descriptor const procs{
        ::openat(cgroup.get(), "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW)};
    const std::string pid_text = std::to_string(child);
    if (!identity.has_value() || identity->uid != requester->pw_uid || held_pidfd.get() < 0 ||
        procs.get() < 0 ||
        ::write(procs.get(), pid_text.data(), pid_text.size()) !=
            static_cast<ssize_t>(pid_text.size())) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    const auto owner = child_identity(::getpid());
    if (!owner.has_value()) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    const auto deadline = scope_launch_deadline(route, requested_deadline, now());
    const auto boot = boot_identity();
    const auto instance = broker_instance();
    if (!boot.has_value() || !instance.has_value()) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    ScopeRecord const record{
        .request = request,
        .route = route.id,
        .cgroup = cgroup_metadata.st_ino,
        .owner = *owner,
        .launcher = *identity,
        .deadline = deadline,
        .boot_identity = *boot,
        .broker_instance = *instance,
        .profile = ProfileId(),
        .profile_epoch = 0U,
        .policy_generation = 0U,
        .interactive = false,
    };
    if (!save_scope(record).has_value()) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    {
        auto &registry = scope_registry();
        const std::scoped_lock lock{registry.mutex};
        registry.held.emplace(name, HeldResources{
                                        .pidfd = std::move(held_pidfd),
                                        .cgroup = std::move(cgroup),
                                        .launcher = *identity,
                                    });
    }
    if (!release_child(gate_write.get(), child)) {
        cleanup_failed_release(request, name);
        return std::unexpected{Error::unknown_execution_outcome};
    }
    created_cgroup.publish();
    return Scope{
        .route_id = route.id,
        .request_id = request,
        .launcher = *identity,
        .cgroup_identity = cgroup_metadata.st_ino,
        .deadline = deadline,
        .state = ScopeState::active,
    };
}

auto launch_scoped_relay(const Route &route, std::vector<ReceivedFd> descriptors,
                         const std::optional<std::chrono::nanoseconds> requested_deadline)
    -> Result<PendingScopedRelayLaunch> {
    const auto launch_started = now();
    const auto deadline = scope_launch_deadline(route, requested_deadline, launch_started);
    if (!scoped_relay_launch_is_admissible(route, descriptors, deadline, launch_started)) {
        return std::unexpected{Error::denied};
    }
    auto retained = duplicate_relay_streams(descriptors);
    if (!retained.has_value()) {
        return std::unexpected{retained.error()};
    }
    auto cgroups = open_scoped_relay_cgroups();
    if (!cgroups.has_value()) {
        return std::unexpected{cgroups.error()};
    }
    const auto *const requester = ::getpwnam("ntw");
    if (requester == nullptr || requester->pw_uid != 1000U) {
        return std::unexpected{Error::denied};
    }
    auto groups = account_groups(*requester);
    if (!groups.has_value() || !single_threaded()) {
        return std::unexpected{Error::denied};
    }
    RequestId request{};
    if (::getrandom(request.value.data(), request.value.size(), 0) !=
        static_cast<ssize_t>(request.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    const std::string name = scope_name(request);
    if (::mkdirat(cgroups->get(), name.c_str(), 0700) != 0) {
        return std::unexpected{Error::unavailable};
    }
    CreatedCgroup created_cgroup{cgroups->get(), name};
    Descriptor cgroup{
        ::openat(cgroups->get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat cgroup_metadata{};
    if (cgroup.get() < 0 || ::fstat(cgroup.get(), &cgroup_metadata) != 0 ||
        cgroup_metadata.st_uid != 0 || (cgroup_metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    std::array<int, 2> gate{};
    if (::pipe2(gate.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor gate_read{gate[0]};
    Descriptor gate_write{gate[1]};
    std::array<int, 2> ready{};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor ready_read{ready[0]};
    Descriptor ready_write{ready[1]};
    const auto child = ::fork();
    if (child < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        exec_scoped_relay_child(gate_read.get(), gate_write.get(), ready_read.get(),
                                ready_write.get(), descriptors[0].get(), descriptors[1].get(),
                                requester->pw_uid, requester->pw_gid, *groups);
    }
    gate_read.reset();
    ready_write.reset();
    char ready_byte{};
    if (::read(ready_read.get(), &ready_byte, 1U) != 1 || ready_byte != 'Y') {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    auto identity = child_identity(child);
    Descriptor held_pidfd = pidfd(child);
    Descriptor const procs{
        ::openat(cgroup.get(), "cgroup.procs", O_WRONLY | O_CLOEXEC | O_NOFOLLOW)};
    const std::string pid_text = std::to_string(child);
    if (!identity.has_value() || identity->uid != requester->pw_uid || held_pidfd.get() < 0 ||
        procs.get() < 0 ||
        ::write(procs.get(), pid_text.data(), pid_text.size()) !=
            static_cast<ssize_t>(pid_text.size())) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    const auto owner = child_identity(::getpid());
    const auto boot = boot_identity();
    const auto instance = broker_instance();
    if (!owner.has_value() || !boot.has_value() || !instance.has_value()) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    Scope const scope{
        .route_id = route.id,
        .request_id = request,
        .launcher = *identity,
        .cgroup_identity = cgroup_metadata.st_ino,
        .deadline = deadline,
        .state = ScopeState::active,
    };
    ScopeRecord const record{
        .request = request,
        .route = route.id,
        .cgroup = cgroup_metadata.st_ino,
        .owner = *owner,
        .launcher = *identity,
        .deadline = deadline,
        .boot_identity = *boot,
        .broker_instance = *instance,
        .profile = ProfileId(),
        .profile_epoch = 0U,
        .policy_generation = 0U,
        .interactive = false,
    };
    if (!save_scope(record).has_value()) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        return std::unexpected{Error::unavailable};
    }
    Descriptor delivered_pidfd{::fcntl(held_pidfd.get(), F_DUPFD_CLOEXEC, 3)};
    if (delivered_pidfd.get() < 0) {
        terminate_process(child);
        (void)::waitpid(child, nullptr, 0);
        const auto closed = close_scope(request);
        return std::unexpected{closed.has_value() ? Error::unavailable
                                                  : Error::unknown_execution_outcome};
    }
    {
        auto &registry = scope_registry();
        const std::scoped_lock lock{registry.mutex};
        registry.held.emplace(name, HeldResources{
                                        .pidfd = std::move(held_pidfd),
                                        .cgroup = std::move(cgroup),
                                        .launcher = *identity,
                                    });
    }
    created_cgroup.publish();
    return PendingScopedRelayLaunch{scope, ReceivedFd{delivered_pidfd.release()},
                                    ReceivedFd{gate_write.release()}, std::move((*retained)[0]),
                                    std::move((*retained)[1])};
}

auto launch_interactive_scope(RootValidatedInteractiveLaunch launch)
    -> Result<PendingInteractiveScopeLaunch> {
    const auto launch_started = now();
    if (::geteuid() != 0 || !valid_id(launch.route_id_) ||
        launch.original_deadline_ <= launch_started || launch.broker_instance_.empty() ||
        launch.profile_.value.empty() ||
        launch.profile_.value.size() > maximum_interactive_profile_bytes ||
        !validate_interactive_stdio(launch.topology_, launch.stdio_).has_value() ||
        !validate_interactive_argv(launch.argv_).has_value() ||
        !valid_interactive_working_directory(launch.working_directory_) ||
        !validate_interactive_environment(launch.environment_).has_value() ||
        broker_instance() != launch.broker_instance_ ||
        !interactive_policy_matches(launch.profile_, launch.profile_epoch_,
                                    launch.policy_generation_)) {
        return std::unexpected{Error::denied};
    }
    auto retained = duplicate_interactive_streams(launch.stdio_);
    if (!retained.has_value()) {
        return std::unexpected{retained.error()};
    }
    auto command = argv_strings(launch.argv_);
    if (!command.has_value()) {
        return std::unexpected{command.error()};
    }
    auto cgroups = open_scoped_relay_cgroups();
    if (!cgroups.has_value()) {
        return std::unexpected{cgroups.error()};
    }
    const auto *const requester = ::getpwnam("ntw");
    if (requester == nullptr || requester->pw_uid != 1000U) {
        return std::unexpected{Error::denied};
    }
    auto groups = account_groups(*requester);
    if (!groups.has_value() || !single_threaded()) {
        return std::unexpected{Error::denied};
    }
    RequestId request{};
    if (::getrandom(request.value.data(), request.value.size(), 0) !=
        static_cast<ssize_t>(request.value.size())) {
        return std::unexpected{Error::unavailable};
    }
    const std::string name = scope_name(request);
    if (::mkdirat(cgroups->get(), name.c_str(), 0700) != 0) {
        return std::unexpected{Error::unavailable};
    }
    CreatedCgroup created_cgroup{cgroups->get(), name};
    Descriptor cgroup{
        ::openat(cgroups->get(), name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat cgroup_metadata{};
    if (cgroup.get() < 0 || ::fstat(cgroup.get(), &cgroup_metadata) != 0 ||
        cgroup_metadata.st_uid != 0 || (cgroup_metadata.st_mode & 0022U) != 0U) {
        return std::unexpected{Error::denied};
    }
    std::array<int, 2> gate{};
    if (::pipe2(gate.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    Descriptor gate_read{gate[0]};
    Descriptor gate_write{gate[1]};
    std::array<int, 2> ready{};
    if (::pipe2(ready.data(), O_CLOEXEC) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const Descriptor ready_read{ready[0]};
    Descriptor ready_write{ready[1]};
    std::vector<char *> arguments;
    arguments.reserve(command->size() + 1U);
    for (std::string &argument : *command) {
        arguments.push_back(argument.data());
    }
    arguments.push_back(nullptr);
    std::vector<char *> environment;
    environment.reserve(launch.environment_.size() + 1U);
    for (std::string &entry : launch.environment_) {
        environment.push_back(entry.data());
    }
    environment.push_back(nullptr);
    const auto child = ::fork();
    if (child < 0) {
        return std::unexpected{Error::unavailable};
    }
    if (child == 0) {
        exec_interactive_child(launch.topology_, gate_read.get(), gate_write.get(),
                               ready_read.get(), ready_write.get(), *retained, requester->pw_uid,
                               requester->pw_gid, *groups, launch.working_directory_, arguments,
                               environment);
    }
    gate_read.reset();
    ready_write.reset();
    auto enrollment = enroll_interactive_child(
        child, ready_read.get(), gate_write, cgroup, cgroup_metadata, requester->pw_uid, request,
        launch.route_id_, launch.original_deadline_, launch.broker_instance_, launch.profile_,
        launch.profile_epoch_, launch.policy_generation_);
    if (!enrollment.has_value()) {
        return std::unexpected{enrollment.error()};
    }
    Descriptor delivered_pidfd{
        ::fcntl(enrollment->held_pidfd.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1)};
    if (delivered_pidfd.get() < 0) {
        gate_write.reset();
        (void)terminate_interactive_launcher(enrollment->held_pidfd.get(),
                                             enrollment->scope.launcher);
        (void)wait_for_interactive_launcher(enrollment->held_pidfd.get(),
                                            enrollment->scope.launcher);
        const auto closed = close_scope(request);
        return std::unexpected{closed.has_value() ? Error::unavailable
                                                  : Error::unknown_execution_outcome};
    }
    {
        auto &registry = scope_registry();
        const std::scoped_lock lock{registry.mutex};
        registry.held.emplace(name, HeldResources{
                                        .pidfd = std::move(enrollment->held_pidfd),
                                        .cgroup = std::move(cgroup),
                                        .launcher = enrollment->scope.launcher,
                                    });
    }
    created_cgroup.publish();
    return PendingInteractiveScopeLaunch{enrollment->scope,
                                         ReceivedFd{delivered_pidfd.release()},
                                         ReceivedFd{gate_write.release()},
                                         launch.route_id_,
                                         launch.original_deadline_,
                                         std::move(launch.broker_instance_),
                                         std::move(launch.profile_),
                                         launch.profile_epoch_,
                                         launch.policy_generation_};
}

auto verify_scope(const Scope &scope) -> Result<void> {
    if (::geteuid() != 0 || scope.state != ScopeState::active || scope.launcher.uid != 1000U ||
        !valid_id(scope.request_id) || !valid_id(scope.route_id)) {
        return std::unexpected{Error::denied};
    }
    const auto record = read_scope(scope.request_id);
    const auto owner = child_identity(::getpid());
    const auto current_mode = mode();
    if (!record.has_value() || !owner.has_value() || !current_mode.has_value() ||
        *current_mode != "enabled\n" || !broker_available() ||
        boot_identity() != record->boot_identity || broker_instance() != record->broker_instance ||
        record->state != ScopeState::active || now() >= record->deadline ||
        record->route.value != scope.route_id.value || record->cgroup != scope.cgroup_identity ||
        record->deadline != scope.deadline || record->launcher.uid != scope.launcher.uid ||
        record->launcher.pid != scope.launcher.pid ||
        record->launcher.start_identity != scope.launcher.start_identity ||
        record->owner.uid != owner->uid || record->owner.pid != owner->pid ||
        record->owner.start_identity != owner->start_identity ||
        !interactive_record_policy_is_current(*record)) {
        return std::unexpected{Error::denied};
    }
    auto cgroup =
        secure_directory(std::filesystem::path{cgroup_path} / scope_name(scope.request_id), true);
    struct stat metadata{};
    if (!cgroup.has_value() || ::fstat(cgroup->get(), &metadata) != 0 ||
        metadata.st_ino != scope.cgroup_identity) {
        return std::unexpected{Error::denied};
    }
    auto &registry = scope_registry();
    const std::scoped_lock lock{registry.mutex};
    const auto held = registry.held.find(scope_name(scope.request_id));
    struct stat held_metadata{};
    if (held == registry.held.end() || held->second.pidfd.get() < 0 ||
        held->second.launcher.uid != scope.launcher.uid ||
        held->second.launcher.pid != scope.launcher.pid ||
        held->second.launcher.start_identity != scope.launcher.start_identity ||
        ::fstat(held->second.cgroup.get(), &held_metadata) != 0 ||
        held_metadata.st_ino != scope.cgroup_identity) {
        return std::unexpected{Error::denied};
    }
    return {};
}

[[nodiscard]] static auto
scan_persisted_scope_entry(const int directory, const std::string_view name,
                           const std::string_view current_boot, const CgroupIdentity peer_cgroup,
                           std::unordered_set<CgroupIdentity> &observed_cgroups) -> Result<bool> {
    if (!name.starts_with("s-") || name.size() != 34U) {
        return std::unexpected{Error::denied};
    }
    const auto request = parse_id<RequestId>(name.substr(2U));
    if (!request.has_value() || scope_name(*request) != name) {
        return std::unexpected{Error::denied};
    }
    auto record = read_persisted_scope_record(directory, name);
    if (!record.has_value() || record->boot_identity != current_boot ||
        !observed_cgroups.insert(record->cgroup).second) {
        return std::unexpected{Error::denied};
    }
    auto cgroup = secure_directory(recovery_cgroup_root() / scope_name(record->request), true);
    struct stat cgroup_metadata{};
    if (!cgroup.has_value() || ::fstat(cgroup->get(), &cgroup_metadata) != 0 ||
        cgroup_metadata.st_ino != record->cgroup) {
        return std::unexpected{Error::denied};
    }
    return record->cgroup == peer_cgroup;
}

auto classify_persisted_scope_peer(const KernelPeer &peer)
    -> Result<PersistedScopePeerDisposition> {
    if (!root_execution() || !peer_capture_is_current(peer)) {
        return PersistedScopePeerDisposition::unsafe;
    }
    const auto current_boot = boot_identity();
    auto directory = secure_directory(recovery_scope_root(), true);
    if (!current_boot.has_value() || !directory.has_value()) {
        return PersistedScopePeerDisposition::unsafe;
    }
    const int duplicated = ::fcntl(directory->get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    if (duplicated < 0) {
        return PersistedScopePeerDisposition::unsafe;
    }
    const DirectoryStream entries{::fdopendir(duplicated)};
    if (!entries) {
        (void)::close(duplicated);
        return PersistedScopePeerDisposition::unsafe;
    }
    std::unordered_set<CgroupIdentity> cgroups;
    std::size_t matching_cgroups{};
    errno = 0;
    while (dirent *const entry = ::readdir(entries.get())) {
        const std::string_view name{entry->d_name};
        if (name == "." || name == "..") {
            continue;
        }
        const auto matches = scan_persisted_scope_entry(directory->get(), name, *current_boot,
                                                        peer.cgroup_identity(), cgroups);
        if (!matches.has_value()) {
            return PersistedScopePeerDisposition::unsafe;
        }
        if (*matches) {
            ++matching_cgroups;
        }
    }
    if (errno != 0) {
        return PersistedScopePeerDisposition::unsafe;
    }
    if (matching_cgroups == 0U) {
        return PersistedScopePeerDisposition::unscoped;
    }
    if (matching_cgroups == 1U) {
        return PersistedScopePeerDisposition::scoped;
    }
    return PersistedScopePeerDisposition::unsafe;
}

auto classify_caller(const KernelPeer &peer) -> Result<ScopeClassification> {
    const auto cgroup = process_cgroup(peer.process().pid);
    if (!peer_capture_is_current(peer) || !cgroup.has_value()) {
        return ScopeClassification{
            .disposition = ScopeDisposition::refuse,
            .route_id = std::nullopt,
        };
    }
    const std::string prefix{"/omarchy-privilege/s-"};
    if (!cgroup->starts_with(prefix)) {
        auto current_mode = mode();
        if (!current_mode.has_value()) {
            const bool never_installed =
                !std::filesystem::exists(std::filesystem::path{installed_path}) &&
                !std::filesystem::exists(std::filesystem::path{cgroup_path});
            return ScopeClassification{
                .disposition = never_installed ? ScopeDisposition::local : ScopeDisposition::refuse,
                .route_id = std::nullopt,
            };
        }
        if (*current_mode == "disabled\n" || broker_available()) {
            return ScopeClassification{
                .disposition = ScopeDisposition::local,
                .route_id = std::nullopt,
            };
        }
        return ScopeClassification{
            .disposition = ScopeDisposition::refuse,
            .route_id = std::nullopt,
        };
    }
    auto request = parse_id<RequestId>(std::string_view{*cgroup}.substr(prefix.size()));
    if (!request.has_value()) {
        return ScopeClassification{
            .disposition = ScopeDisposition::refuse,
            .route_id = std::nullopt,
        };
    }
    auto record = read_scope(*request);
    if (!record.has_value()) {
        return ScopeClassification{
            .disposition = ScopeDisposition::refuse,
            .route_id = std::nullopt,
        };
    }
    ScopeClassification result{.disposition = ScopeDisposition::refuse, .route_id = record->route};
    const std::filesystem::path path = std::filesystem::path{cgroup_path} / scope_name(*request);
    auto directory = secure_directory(path, true);
    struct stat metadata{};
    if (!directory.has_value() || ::fstat(directory->get(), &metadata) != 0 ||
        metadata.st_ino != record->cgroup || peer.cgroup_identity() != metadata.st_ino) {
        return result;
    }
    if (record->state == ScopeState::closed) {
        if (local_after_closure(record->interactive)) {
            result.disposition = ScopeDisposition::local;
            result.route_id.reset();
        }
        return result;
    }
    if (record->state != ScopeState::active) {
        return result;
    }
    if (!interactive_record_policy_is_current(*record)) {
        return result;
    }
    if (!held_scope_matches(*request, record->cgroup)) {
        return result;
    }
    auto current_mode = mode();
    const auto owner_start = process_start(record->owner.pid);
    if (!current_mode.has_value() || *current_mode != "enabled\n" || !broker_available() ||
        boot_identity() != record->boot_identity || broker_instance() != record->broker_instance ||
        !owner_start.has_value() || *owner_start != record->owner.start_identity ||
        now() >= record->deadline) {
        return result;
    }
    if (!pidfd_alive(peer.pidfd(), peer.process().pid)) {
        return result;
    }
    result.disposition = ScopeDisposition::remote;
    return result;
}

auto close_scope(const RequestId &id, const RouteId &route) -> Result<void> {
    if (::geteuid() != 0 || !valid_id(id) || !valid_id(route)) {
        return std::unexpected{Error::denied};
    }
    const auto record = read_scope(id);
    if (!record.has_value() || record->route.value != route.value ||
        record->boot_identity != boot_identity()) {
        return std::unexpected{Error::denied};
    }
    return close_scope(id);
}

auto close_scope(const RequestId &id) -> Result<void> {
    if (::geteuid() != 0 || !valid_id(id)) {
        return std::unexpected{Error::denied};
    }
    auto record = read_scope(id);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    if (record->state == ScopeState::closed) {
        return {};
    }
    record->state = ScopeState::closed;
    auto saved = save_scope(*record);
    if (!saved.has_value()) {
        return std::unexpected{saved.error()};
    }
    auto &registry = scope_registry();
    const std::scoped_lock lock{registry.mutex};
    registry.held.erase(scope_name(id));
    return {};
}

RootValidatedInteractiveLaunch::RootValidatedInteractiveLaunch(
    RootValidatedInteractiveLaunch &&) noexcept = default;

auto RootValidatedInteractiveLaunch::operator=(RootValidatedInteractiveLaunch &&) noexcept
    -> RootValidatedInteractiveLaunch & = default;

RootValidatedInteractiveLaunch::~RootValidatedInteractiveLaunch() = default;

RootInteractiveLaunchAcknowledgement::RootInteractiveLaunchAcknowledgement(
    RootInteractiveLaunchAcknowledgement &&other) noexcept
    : scope_id_{other.scope_id_}, acknowledgement_nonce_{other.acknowledgement_nonce_},
      launcher_{other.launcher_}, route_id_{other.route_id_},
      broker_instance_{std::move(other.broker_instance_)},
      unused_{std::exchange(other.unused_, false)} {}

auto RootInteractiveLaunchAcknowledgement::operator=(
    RootInteractiveLaunchAcknowledgement &&other) noexcept
    -> RootInteractiveLaunchAcknowledgement & {
    if (this != &other) {
        scope_id_ = other.scope_id_;
        acknowledgement_nonce_ = other.acknowledgement_nonce_;
        launcher_ = other.launcher_;
        route_id_ = other.route_id_;
        broker_instance_ = std::move(other.broker_instance_);
        unused_ = std::exchange(other.unused_, false);
    }
    return *this;
}

RootInteractiveLaunchAcknowledgement::~RootInteractiveLaunchAcknowledgement() = default;

PendingInteractiveScopeLaunch::PendingInteractiveScopeLaunch(
    Scope scope, ReceivedFd launcher_pidfd, ReceivedFd release_gate, RouteId route_id,
    const std::chrono::nanoseconds original_deadline, std::string broker_instance,
    ProfileId profile, const std::uint64_t profile_epoch,
    const PolicyGeneration policy_generation) noexcept
    : scope_{scope}, launcher_pidfd_{std::move(launcher_pidfd)},
      release_gate_{std::move(release_gate)}, route_id_{route_id},
      original_deadline_{original_deadline}, broker_instance_{std::move(broker_instance)},
      profile_{std::move(profile)}, profile_epoch_{profile_epoch},
      policy_generation_{policy_generation} {}

PendingInteractiveScopeLaunch::PendingInteractiveScopeLaunch(
    PendingInteractiveScopeLaunch &&other) noexcept
    : scope_{other.scope_}, launcher_pidfd_{std::move(other.launcher_pidfd_)},
      release_gate_{std::move(other.release_gate_)}, route_id_{other.route_id_},
      original_deadline_{other.original_deadline_},
      broker_instance_{std::move(other.broker_instance_)}, profile_{std::move(other.profile_)},
      profile_epoch_{other.profile_epoch_}, policy_generation_{other.policy_generation_},
      pending_{std::exchange(other.pending_, false)} {}

PendingInteractiveScopeLaunch::~PendingInteractiveScopeLaunch() { cancel_unchecked(); }

auto PendingInteractiveScopeLaunch::release(RootInteractiveLaunchAcknowledgement acknowledgement)
    -> Result<void> {
    const bool unused = acknowledgement.unused_;
    acknowledgement.unused_ = false;
    if (!pending_ || release_gate_.get() < 0 || !unused ||
        !valid_id(acknowledgement.acknowledgement_nonce_) ||
        acknowledgement.scope_id_.value != scope_.request_id.value ||
        acknowledgement.launcher_.uid != scope_.launcher.uid ||
        acknowledgement.launcher_.pid != scope_.launcher.pid ||
        acknowledgement.launcher_.start_identity != scope_.launcher.start_identity ||
        acknowledgement.route_id_.value != route_id_.value ||
        acknowledgement.broker_instance_ != broker_instance_ || now() >= original_deadline_ ||
        broker_instance() != broker_instance_ ||
        !interactive_policy_matches(profile_, profile_epoch_, policy_generation_)) {
        const auto cancelled = cancel();
        return std::unexpected{cancelled.has_value() ? Error::denied : cancelled.error()};
    }
    if (!release_interactive_child(release_gate_.get(), launcher_pidfd_.get(), scope_.launcher)) {
        const auto cancelled = cancel();
        return std::unexpected{cancelled.has_value() ? Error::unknown_execution_outcome
                                                     : cancelled.error()};
    }
    release_gate_ = ReceivedFd{};
    pending_ = false;
    return {};
}

auto PendingInteractiveScopeLaunch::cancel() -> Result<void> {
    if (!pending_) {
        return {};
    }
    release_gate_ = ReceivedFd{};
    pending_ = false;
    (void)terminate_interactive_launcher(launcher_pidfd_.get(), scope_.launcher);
    const bool reaped = wait_for_interactive_launcher(launcher_pidfd_.get(), scope_.launcher);
    const auto closed = close_scope(scope_.request_id);
    if (!reaped) {
        return std::unexpected{closed.has_value() ? Error::unknown_execution_outcome
                                                  : closed.error()};
    }
    return closed;
}

auto PendingInteractiveScopeLaunch::cancel_unchecked() noexcept -> void {
    const auto cancelled = cancel();
    if (!cancelled.has_value()) {
        return;
    }
}

auto PendingInteractiveScopeLaunch::scope() const noexcept -> const Scope & { return scope_; }

auto PendingInteractiveScopeLaunch::launcher_pidfd() const noexcept -> int {
    return launcher_pidfd_.get();
}

RootValidatedRelayCapability::RootValidatedRelayCapability(Scope scope, ReceivedFd pidfd,
                                                           ReceivedFd input,
                                                           ReceivedFd output) noexcept
    : scope_{scope}, pidfd_{std::move(pidfd)}, input_{std::move(input)},
      output_{std::move(output)} {}

auto RootValidatedRelayCapability::verify_live() const -> Result<void> {
    struct stat input_metadata{};
    struct stat output_metadata{};
    if (!verify_scope(scope_).has_value() || !pidfd_alive(pidfd_.get(), scope_.launcher.pid) ||
        !valid_relay_descriptor(input_.get(), RelayDescriptorDirection::input, input_metadata) ||
        !valid_relay_descriptor(output_.get(), RelayDescriptorDirection::output, output_metadata) ||
        !relay_child_still_owns_stream(scope_.launcher.pid, STDIN_FILENO, input_metadata) ||
        !relay_child_still_owns_stream(scope_.launcher.pid, STDOUT_FILENO, output_metadata) ||
        (input_metadata.st_dev == output_metadata.st_dev &&
         input_metadata.st_ino == output_metadata.st_ino)) {
        return std::unexpected{Error::denied};
    }
    return {};
}

auto RootValidatedRelayCapability::close_streams() noexcept -> void {
    input_ = ReceivedFd{};
    output_ = ReceivedFd{};
}

PendingScopedRelayLaunch::PendingScopedRelayLaunch(const Scope &scope_value, ReceivedFd pidfd,
                                                   ReceivedFd release_gate, ReceivedFd input,
                                                   ReceivedFd output) noexcept
    : scope_{scope_value}, launcher_pidfd_{std::move(pidfd)},
      release_gate_{std::move(release_gate)}, input_{std::move(input)}, output_{std::move(output)} {
}

PendingScopedRelayLaunch::PendingScopedRelayLaunch(PendingScopedRelayLaunch &&other) noexcept
    : scope_{other.scope_}, launcher_pidfd_{std::move(other.launcher_pidfd_)},
      release_gate_{std::move(other.release_gate_)}, input_{std::move(other.input_)},
      output_{std::move(other.output_)}, pending_{std::exchange(other.pending_, false)} {}

auto PendingScopedRelayLaunch::take_capability() -> Result<RootValidatedRelayCapability> {
    if (!pending_ || launcher_pidfd_.get() < 0 || input_.get() < 0 || output_.get() < 0) {
        return std::unexpected{Error::denied};
    }
    const int copy = ::fcntl(launcher_pidfd_.get(), F_DUPFD_CLOEXEC, 3);
    if (copy < 0) {
        return std::unexpected{Error::unavailable};
    }
    return RootValidatedRelayCapability{scope_, ReceivedFd{copy}, std::move(input_),
                                        std::move(output_)};
}

PendingScopedRelayLaunch::~PendingScopedRelayLaunch() {
    // The destructor cannot return a cancellation error. cancel() already closes the gate and
    // attempts durable scope closure before reporting that error to an explicit caller.
    if (!cancel().has_value()) {
        return;
    }
}

auto PendingScopedRelayLaunch::release() -> Result<void> {
    if (!pending_ || release_gate_.get() < 0) {
        return std::unexpected{Error::denied};
    }
    if (!release_child(release_gate_.get(), scope_.launcher.pid)) {
        release_gate_ = ReceivedFd{};
        pending_ = false;
        const auto closed = close_scope(scope_.request_id);
        return std::unexpected{closed.has_value() ? Error::unknown_execution_outcome
                                                  : closed.error()};
    }
    release_gate_ = ReceivedFd{};
    pending_ = false;
    return {};
}

auto PendingScopedRelayLaunch::cancel() -> Result<void> {
    if (!pending_) {
        return {};
    }
    release_gate_ = ReceivedFd{};
    pending_ = false;
    terminate_process(scope_.launcher.pid);
    const bool reaped = wait_for_child_exit(scope_.launcher.pid);
    const auto closed = close_scope(scope_.request_id);
    if (!reaped) {
        return std::unexpected{closed.has_value() ? Error::unknown_execution_outcome
                                                  : closed.error()};
    }
    return closed;
}

auto PendingScopedRelayLaunch::scope() const noexcept -> const Scope & { return scope_; }

auto PendingScopedRelayLaunch::launcher_pidfd() const noexcept -> int {
    return launcher_pidfd_.get();
}

#if defined(OMARCHY_PRIVILEGE_RECOVERY_TEST_ACCESS)
auto OfflineScopeTestAccess::install(OfflineScopeTestEnvironment environment) -> void {
    offline_scope_test_registry().environment = std::move(environment);
}

auto OfflineScopeTestAccess::clear() -> void { offline_scope_test_registry().environment.reset(); }

auto OfflineScopeTestAccess::peer(const ProcessIdentity process, const CgroupIdentity cgroup)
    -> KernelPeer {
    return KernelPeer{-1, process, cgroup, {}};
}
#endif

} // namespace omarchy::privilege
