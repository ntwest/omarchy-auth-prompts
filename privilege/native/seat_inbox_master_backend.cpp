#include "seat_inbox_master_backend.hpp"
#include "seat_inbox_master_verifier.hpp"
#include "seat_inbox_runtime.hpp"
#include "seat_service_configuration.hpp"
#include "types.hpp"
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <map>

#include <algorithm>
#include <array>
#include <asm-generic/socket.h>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/stat.h>
#include <linux/unix_diag.h>
#include <memory>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <optional>
#include <poll.h>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr UserId managed_uid{1'000U};
constexpr char fixed_ssh_path[]{"/usr/bin/ssh"};
constexpr std::size_t maximum_record_bytes{16'384U};

// Failure lines name the check that failed. They carry no path, key, frame or command text.
auto log_inbox(const char *const event) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=" << event << '\n';
}
auto log_inbox_revents(const char *const event, const int revents) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=" << event << " revents=" << revents << '\n';
}
auto log_master_check(const char *const outcome) -> void {
    std::cerr << "omarchy-privilege seat-inbox event=master_check outcome=" << outcome << '\n';
}
[[nodiscard]] auto safe_directories(const std::filesystem::path &path, UserId owner,
                                    bool require_private = true) -> bool;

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

  private:
    auto reset(const int replacement = -1) noexcept -> void {
        if (value_ >= 0) {
            static_cast<void>(::close(value_));
        }
        value_ = replacement;
    }
    int value_;
};

[[nodiscard]] auto hex_key(const std::array<std::byte, 32U> &value) -> std::string {
    constexpr char digits[]{"0123456789abcdef"};
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto number = std::to_integer<unsigned int>(byte);
        result.push_back(digits[number >> 4U]);
        result.push_back(digits[number & 0x0FU]);
    }
    return result;
}

[[nodiscard]] auto is_private_regular(const struct stat &metadata, const UserId uid,
                                      const std::size_t maximum) -> bool {
    return S_ISREG(metadata.st_mode) && metadata.st_uid == uid && metadata.st_size > 0 &&
           std::cmp_less_equal(metadata.st_size, maximum) && (metadata.st_mode & 0077U) == 0;
}

[[nodiscard]] auto json_string(const std::string_view input, const std::string_view name)
    -> std::optional<std::string> {
    const std::string prefix = "\"" + std::string{name} + "\":\"";
    const std::size_t begin = input.find(prefix);
    if (begin == std::string_view::npos ||
        input.find(prefix, begin + 1U) != std::string_view::npos) {
        return std::nullopt;
    }
    const std::size_t value = begin + prefix.size();
    const std::size_t end = input.find('"', value);
    if (end == std::string_view::npos || input.substr(value, end - value).contains('\\')) {
        return std::nullopt;
    }
    return std::string{input.substr(value, end - value)};
}

[[nodiscard]] auto json_unsigned(const std::string_view input, const std::string_view name)
    -> std::optional<std::uint64_t> {
    const std::string prefix = "\"" + std::string{name} + "\":";
    const std::size_t begin = input.find(prefix);
    if (begin == std::string_view::npos ||
        input.find(prefix, begin + 1U) != std::string_view::npos) {
        return std::nullopt;
    }
    const std::string_view rest = input.substr(begin + prefix.size());
    const std::size_t end = rest.find_first_not_of("0123456789");
    const std::string_view digits = rest.substr(0U, end);
    std::uint64_t value{};
    const auto [parsed, error] =
        std::from_chars(digits.data(), digits.data() + digits.size(), value);
    return !digits.empty() && error == std::errc{} && parsed == digits.data() + digits.size()
               ? std::optional{value}
               : std::nullopt;
}

[[nodiscard]] auto record_control(const std::string_view json, const std::filesystem::path &root)
    -> Result<std::filesystem::path> {
    const auto version = json_unsigned(json, "version");
    if (version == 1U) {
        return root / "control";
    }
    const auto transport = json_string(json, "transport");
    const auto control = json_string(json, "borrowed_control");
    if (version != 2U || !transport || *transport != "borrowed" || !control || control->empty() ||
        control->contains('\0') || control->size() >= sizeof(sockaddr_un::sun_path)) {
        return std::unexpected{Error::denied};
    }
    std::filesystem::path path{*control};
    if (!path.is_absolute() || std::ranges::find(path, "..") != path.end() ||
        std::ranges::find(path, ".") != path.end()) {
        return std::unexpected{Error::denied};
    }
    return path;
}

struct DeviceNumbers final {
    unsigned int major{};
    unsigned int minor{};
};

[[nodiscard]] auto parse_device_numbers(const std::string_view input)
    -> std::optional<DeviceNumbers> {
    const std::size_t separator = input.find(':');
    if (separator == std::string_view::npos ||
        input.find(':', separator + 1U) != std::string_view::npos) {
        return std::nullopt;
    }
    DeviceNumbers result{};
    const auto [major_end, major_error] =
        std::from_chars(input.begin(), input.begin() + separator, result.major);
    const auto [minor_end, minor_error] =
        std::from_chars(input.begin() + separator + 1U, input.end(), result.minor);
    return major_error == std::errc{} && minor_error == std::errc{} &&
                   major_end == input.data() + separator && minor_end == input.data() + input.size()
               ? std::optional{result}
               : std::nullopt;
}

[[nodiscard]] auto mounted_device_for(const std::filesystem::path &path)
    -> std::optional<DeviceNumbers> {
    struct statx metadata{};
    if (::syscall(SYS_statx, AT_FDCWD, path.c_str(), AT_SYMLINK_NOFOLLOW, STATX_MNT_ID,
                  &metadata) != 0 ||
        (metadata.stx_mask & STATX_MNT_ID) == 0U) {
        return std::nullopt;
    }
    std::ifstream mounts{"/proc/self/mountinfo"};
    std::string line;
    std::size_t bytes{};
    constexpr std::size_t maximum_bytes{2'097'152U};
    while (std::getline(mounts, line)) {
        if (line.size() > maximum_bytes - bytes) {
            return std::nullopt;
        }
        bytes += line.size();
        std::istringstream fields{line};
        std::string mount_id;
        std::string parent_id;
        std::string device;
        if (!(fields >> mount_id >> parent_id >> device)) {
            return std::nullopt;
        }
        std::uint64_t parsed_id{};
        const auto [id_end, id_error] =
            std::from_chars(mount_id.data(), mount_id.data() + mount_id.size(), parsed_id);
        const auto parsed_device = parse_device_numbers(device);
        if (id_error != std::errc{} || id_end != mount_id.data() + mount_id.size() ||
            !parsed_device) {
            return std::nullopt;
        }
        if (parsed_id == metadata.stx_mnt_id) {
            return parsed_device;
        }
    }
    return std::nullopt;
}

[[nodiscard]] auto socket_inode(const std::filesystem::path &target)
    -> std::optional<std::uint32_t> {
    const std::string value = target.string();
    constexpr std::string_view prefix{"socket:["};
    if (!value.starts_with(prefix) || !value.ends_with(']')) {
        return std::nullopt;
    }
    const std::string_view number{value.data() + prefix.size(), value.size() - prefix.size() - 1U};
    std::uint64_t parsed{};
    const auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), parsed);
    if (number.empty() || error != std::errc{} || end != number.data() + number.size() ||
        parsed == 0U || parsed > std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(parsed);
}

struct SocketDiagnosticRequest final {
    nlmsghdr header{};
    unix_diag_req request{};
};

[[nodiscard]] auto vfs_matches_published_socket(const std::span<const std::byte> attributes,
                                                const struct stat &published,
                                                const DeviceNumbers mounted_device) -> bool {
    std::size_t offset{};
    while (offset < attributes.size()) {
        if (attributes.size() - offset < sizeof(nlattr)) {
            return false;
        }
        nlattr header{};
        // INVARIANT: bounds above ensure a complete netlink attribute header is copied.
        std::memcpy(&header, attributes.data() + offset, sizeof(header));
        if (header.nla_len < sizeof(header) || header.nla_len > attributes.size() - offset) {
            return false;
        }
        if (header.nla_type == UNIX_DIAG_VFS) {
            if (header.nla_len != sizeof(header) + sizeof(unix_diag_vfs)) {
                return false;
            }
            unix_diag_vfs vfs{};
            // INVARIANT: the exact checked attribute length holds one unix VFS payload.
            std::memcpy(&vfs, attributes.data() + offset + sizeof(header), sizeof(vfs));
            const auto diagnostic_device = static_cast<dev_t>(vfs.udiag_vfs_dev);
            return vfs.udiag_vfs_ino == published.st_ino &&
                   ::major(diagnostic_device) == mounted_device.major &&
                   ::minor(diagnostic_device) == mounted_device.minor;
        }
        const std::size_t aligned = NLA_ALIGN(header.nla_len);
        if (aligned > attributes.size() - offset) {
            return false;
        }
        offset += aligned;
    }
    return false;
}

[[nodiscard]] auto diagnostic_reply_matches_published_socket(const std::span<const std::byte> reply,
                                                             const std::uint32_t socket,
                                                             const struct stat &published,
                                                             const DeviceNumbers mounted_device)
    -> bool {
    if (reply.size() < sizeof(nlmsghdr)) {
        return false;
    }
    nlmsghdr header{};
    // INVARIANT: the checked reply contains a complete netlink header.
    std::memcpy(&header, reply.data(), sizeof(header));
    if (header.nlmsg_len != reply.size() || header.nlmsg_seq != 1U ||
        header.nlmsg_type != SOCK_DIAG_BY_FAMILY ||
        header.nlmsg_len - sizeof(header) < sizeof(unix_diag_msg)) {
        return false;
    }
    unix_diag_msg diagnostic{};
    // INVARIANT: the checked message payload contains a complete unix diagnostic header.
    std::memcpy(&diagnostic, reply.data() + sizeof(header), sizeof(diagnostic));
    if (diagnostic.udiag_family != AF_UNIX || diagnostic.udiag_type != SOCK_STREAM ||
        diagnostic.udiag_state != TCP_LISTEN || diagnostic.udiag_ino != socket) {
        return false;
    }
    const auto attributes = reply.subspan(sizeof(header) + sizeof(diagnostic));
    return vfs_matches_published_socket(attributes, published, mounted_device);
}

[[nodiscard]] auto listener_matches_published_socket(const std::uint32_t socket,
                                                     const struct stat &published,
                                                     const DeviceNumbers mounted_device) -> bool {
    SocketDiagnosticRequest request{};
    request.header.nlmsg_len = sizeof(request);
    request.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1U;
    request.request.sdiag_family = AF_UNIX;
    request.request.udiag_states = std::numeric_limits<std::uint32_t>::max();
    request.request.udiag_ino = socket;
    request.request.udiag_show = UDIAG_SHOW_VFS;
    request.request.udiag_cookie[0] = std::numeric_limits<std::uint32_t>::max();
    request.request.udiag_cookie[1] = std::numeric_limits<std::uint32_t>::max();
    const Descriptor netlink{
        ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_SOCK_DIAG)};
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    // INVARIANT: sockaddr_nl begins with sa_family and targets the fixed kernel netlink peer.
    if (netlink.get() < 0 ||
        ::connect(netlink.get(), reinterpret_cast<const sockaddr *>(&kernel), sizeof(kernel)) !=
            0 ||
        ::send(netlink.get(), &request, sizeof(request), 0) !=
            static_cast<ssize_t>(sizeof(request))) {
        return false;
    }
    pollfd ready{.fd = netlink.get(), .events = POLLIN, .revents = 0};
    if (::poll(&ready, 1U, 10) != 1) {
        return false;
    }
    const auto ready_events = static_cast<unsigned short>(ready.revents);
    if ((ready_events & static_cast<unsigned short>(POLLIN)) == 0U) {
        return false;
    }
    std::array<std::byte, 4096U> reply{};
    sockaddr_nl sender{};
    socklen_t sender_size{sizeof(sender)};
    // INVARIANT: sockaddr_nl begins with sa_family and receives only the fixed netlink reply.
    const ssize_t received = ::recvfrom(netlink.get(), reply.data(), reply.size(), MSG_TRUNC,
                                        reinterpret_cast<sockaddr *>(&sender), &sender_size);
    if (received <= 0 || std::cmp_greater(received, reply.size()) ||
        sender_size != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0U ||
        sender.nl_groups != 0U) {
        return false;
    }
    const auto size = static_cast<std::size_t>(received);
    return diagnostic_reply_matches_published_socket(std::span<const std::byte>{reply.data(), size},
                                                     socket, published, mounted_device);
}

[[nodiscard]] auto master_owns_listener(const SeatInboxRuntimeRecord &record) -> bool {
    struct stat published{};
    if (::lstat(record.control.c_str(), &published) != 0 || !S_ISSOCK(published.st_mode) ||
        published.st_ino > std::numeric_limits<std::uint32_t>::max()) {
        return false;
    }
    const auto mounted_device = mounted_device_for(record.control);
    if (!mounted_device) {
        return false;
    }
    std::error_code error;
    std::filesystem::directory_iterator entry{"/proc/" + std::to_string(record.master.pid) + "/fd",
                                              error};
    const std::filesystem::directory_iterator end;
    std::size_t count{};
    std::size_t sockets{};
    constexpr std::size_t maximum_sockets{128U};
    while (!error && entry != end && count < 4096U) {
        std::error_code link_error;
        const auto target = std::filesystem::read_symlink(entry->path(), link_error);
        const auto inode = link_error ? std::optional<std::uint32_t>{} : socket_inode(target);
        if (inode) {
            if (++sockets > maximum_sockets) {
                return false;
            }
            if (listener_matches_published_socket(*inode, published, *mounted_device)) {
                return true;
            }
        }
        ++count;
        entry.increment(error);
    }
    return false;
}

[[nodiscard]] auto borrowed_peer_matches(const SeatInboxRuntimeRecord &record) -> bool {
    const auto path = record.control.string();
    sockaddr_un address{};
    if (path.empty() || path.size() >= sizeof(address.sun_path) || path.contains('\0')) {
        return false;
    }
    address.sun_family = AF_UNIX;
    std::ranges::copy(path, address.sun_path);
    const Descriptor socket{::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)};
    if (socket.get() < 0 || ::connect(socket.get(), reinterpret_cast<const sockaddr *>(&address),
                                      sizeof(address)) != 0) {
        return false;
    }
    ucred peer{};
    socklen_t size{sizeof(peer)};
    return ::getsockopt(socket.get(), SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
           size == sizeof(peer) && peer.uid == record.master.uid && master_owns_listener(record);
}

class RootRuntimeRecords final : public SeatInboxRuntimeRecordSource {
  public:
    RootRuntimeRecords(std::filesystem::path base, const UserId owner) noexcept
        : base_{std::move(base)}, owner_{owner} {}

    [[nodiscard]] auto load(const SeatInboxMappedRoute &mapping)
        -> Result<SeatInboxRuntimeRecord> override {
        if (!safe_directories(base_ / "records", owner_)) {
            return std::unexpected{Error::denied};
        }
        const std::filesystem::path path =
            base_ / "records" / (hex_key(mapping.record_key) + ".json");
        const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
        struct stat before{};
        if (file.get() < 0 || ::fstat(file.get(), &before) != 0 ||
            !is_private_regular(before, owner_, maximum_record_bytes)) {
            return std::unexpected{Error::unavailable};
        }
        std::array<char, maximum_record_bytes + 1U> contents{};
        const ssize_t count = ::read(file.get(), contents.data(), contents.size());
        struct stat after{};
        if (count <= 0 || std::cmp_greater(count, maximum_record_bytes) ||
            ::fstat(file.get(), &after) != 0 || after.st_dev != before.st_dev ||
            after.st_ino != before.st_ino || after.st_ctim.tv_sec != before.st_ctim.tv_sec ||
            after.st_ctim.tv_nsec != before.st_ctim.tv_nsec) {
            return std::unexpected{Error::unavailable};
        }
        const std::string_view json{contents.data(), static_cast<std::size_t>(count)};
        const auto version = json_unsigned(json, "version");
        const auto plan = json_string(json, "plan");
        const auto relative = json_string(json, "root");
        const auto pid = json_unsigned(json, "pid");
        const auto start = json_unsigned(json, "start");
        const auto uid = json_unsigned(json, "uid");
        const auto device = json_unsigned(json, "control_device");
        const auto inode = json_unsigned(json, "control_inode");
        const auto boot = json_string(json, "boot");
        constexpr std::string_view deadline_prefix{"\"deadline\":"};
        const auto deadline_position = json.find(deadline_prefix);
        double deadline_seconds{};
        if (deadline_position == std::string_view::npos ||
            json.find(deadline_prefix, deadline_position + 1U) != std::string_view::npos) {
            return std::unexpected{Error::denied};
        }
        const auto deadline_text = json.substr(deadline_position + deadline_prefix.size());
        const auto [deadline_end, deadline_error] = std::from_chars(
            deadline_text.data(), deadline_text.data() + deadline_text.size(), deadline_seconds);
        const auto now = std::chrono::steady_clock::now().time_since_epoch();
        const double now_seconds = std::chrono::duration<double>(now).count();
        if (deadline_error != std::errc{} ||
            deadline_end == deadline_text.data() + deadline_text.size() || *deadline_end != ',' ||
            !std::isfinite(deadline_seconds) || deadline_seconds <= now_seconds ||
            deadline_seconds - now_seconds > (version == 2U ? 600.0 : 86'400.0) ||
            deadline_seconds >
                std::chrono::duration<double>(std::chrono::nanoseconds::max()).count()) {
            return std::unexpected{Error::expired};
        }
        const Descriptor boot_file{
            ::open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
        std::array<char, 64U> boot_bytes{};
        const ssize_t boot_size =
            boot_file.get() >= 0 ? ::read(boot_file.get(), boot_bytes.data(), boot_bytes.size())
                                 : -1;
        if (!boot || boot_size <= 1 || std::cmp_greater(boot_size, boot_bytes.size())) {
            return std::unexpected{Error::denied};
        }
        // INVARIANT: boot_size is positive and bounded by the array above; sysfs appends one
        // newline.
        if (*boot != std::string_view{boot_bytes.data(), static_cast<std::size_t>(boot_size - 1)}) {
            return std::unexpected{Error::denied};
        }
        const std::filesystem::path root =
            relative.has_value() ? std::filesystem::path{*relative} : std::filesystem::path{};
        if (!version.has_value() || (*version != 1U && *version != 2U) || !plan.has_value() ||
            *plan != hex_key(mapping.record_key) || !relative.has_value() || root.is_absolute() ||
            root.empty() || std::ranges::find(root, "..") != root.end() || !pid.has_value() ||
            !start.has_value() || !uid.has_value() || !device.has_value() || !inode.has_value() ||
            *uid != owner_ || *pid == 0U || *start == 0U ||
            *pid > std::numeric_limits<ProcessId>::max()) {
            return std::unexpected{Error::denied};
        }
        const std::filesystem::path absolute_root = base_ / root;
        const auto control = record_control(json, absolute_root);
        if (!control) {
            return std::unexpected{control.error()};
        }
        return SeatInboxRuntimeRecord{
            .master =
                {
                    .uid = owner_,
                    .pid = static_cast<ProcessId>(*pid),
                    .start_identity = *start,
                },
            .root = absolute_root,
            .control = *control,
            .control_device = *device,
            .control_inode = *inode,
            // INVARIANT: finite deadline was checked against nanoseconds::max and is positive.
            .deadline_monotonic =
                std::chrono::nanoseconds{
                    static_cast<std::chrono::nanoseconds::rep>(deadline_seconds * 1'000'000'000.0)},
            .borrowed = *version == 2U,
        };
    }

  private:
    std::filesystem::path base_;
    UserId owner_{};
};

[[nodiscard]] auto read_private(const std::filesystem::path &path, const UserId owner)
    -> Result<std::string> {
    const Descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat before{};
    if (file.get() < 0 || ::fstat(file.get(), &before) != 0 ||
        !is_private_regular(before, owner, maximum_record_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::array<char, maximum_record_bytes + 1U> input{};
    const ssize_t count = ::read(file.get(), input.data(), input.size());
    struct stat after{};
    if (count <= 0 || std::cmp_greater(count, maximum_record_bytes) ||
        ::fstat(file.get(), &after) != 0 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
        before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) {
        return std::unexpected{Error::denied};
    }
    // INVARIANT: count is positive and fits the checked bounded buffer.
    return std::string{input.data(), static_cast<std::size_t>(count)};
}
[[nodiscard]] auto safe_directory_mode(const std::uint32_t mode, const UserId owner,
                                       const UserId expected, const bool require_private) -> bool {
    return S_ISDIR(mode) && (owner == 0U || owner == expected) && (mode & 0022U) == 0U &&
           (!require_private || owner != expected || (mode & 0077U) == 0U);
}

[[nodiscard]] auto safe_directories(const std::filesystem::path &path, const UserId owner,
                                    const bool require_private) -> bool {
    std::filesystem::path current{"/"};
    for (const auto &part : path.relative_path()) {
        if (part == "." || part == "..") {
            return false;
        }
        current /= part;
        struct stat metadata{};
        if (::lstat(current.c_str(), &metadata) != 0 ||
            !safe_directory_mode(metadata.st_mode, metadata.st_uid, owner, require_private)) {
            return false;
        }
    }
    return true;
}
[[nodiscard]] auto quote_path(const std::filesystem::path &path) -> std::string {
    std::string result{"\""};
    for (const char value : path.string()) {
        if (value == '%') {
            result.push_back('%');
        }
        if (value == '\\' || value == '"') {
            result.push_back('\\');
        }
        result.push_back(value);
    }
    result.push_back('"');
    return result;
}
[[nodiscard]] auto expected_config(const SeatInboxMappedRoute &mapping,
                                   const SeatInboxRuntimeRecord &record) -> std::string {
    return "Host " + mapping.host.id + "\n  HostName " + mapping.host.address +
           "\n  HostKeyAlias " + mapping.host.id + "\n  Port " + std::to_string(mapping.host.port) +
           "\nHost *\n  User ntw\n  StrictHostKeyChecking yes\n  UserKnownHostsFile " +
           quote_path(record.root / "known_hosts") +
           "\n  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n  VerifyHostKeyDNS no\n  "
           "ForwardAgent no\n  ClearAllForwardings yes\n  ProxyCommand none\n  ProxyJump none\n  "
           "ControlMaster no\n  ControlPath none\n  ControlPersist no\n  RequestTTY no\n  "
           "PermitLocalCommand no\n  BatchMode yes\n";
}
[[nodiscard]] auto expected_command(const SeatInboxMappedRoute &mapping,
                                    const SeatInboxRuntimeRecord &record) -> std::string {
    const std::vector<std::string> arguments{
        fixed_ssh_path,
        "-F",
        (record.root / "config").string(),
        "-S",
        record.control.string(),
        "-o",
        "ControlMaster=yes",
        "-o",
        "ControlPersist=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "IdentityAgent=none",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityFile=" + (record.root / "identity").string(),
        "-o",
        "BatchMode=no",
        "-N",
        mapping.host.id,
    };
    std::string result;
    for (const auto &argument : arguments) {
        result += argument;
        result.push_back('\0');
    }
    return result;
}
using RuntimeWitness = std::array<std::pair<std::uint64_t, std::uint64_t>, 5U>;
[[nodiscard]] auto decode_base64(const std::string_view input) -> Result<Bytes> {
    if (input.empty() || input.size() > maximum_record_bytes || input.size() % 4U != 0U) {
        return std::unexpected{Error::invalid_input};
    }
    std::vector<unsigned char> encoded;
    encoded.reserve(input.size());
    for (const char value : input) {
        // INVARIANT: base64 input is ASCII; conversion preserves its unsigned byte representation.
        encoded.push_back(static_cast<unsigned char>(value));
    }
    std::vector<unsigned char> decoded(input.size());
    // INVARIANT: encoded size is bounded by maximum_record_bytes, which fits int.
    const int length =
        EVP_DecodeBlock(decoded.data(), encoded.data(), static_cast<int>(encoded.size()));
    const std::size_t padding = input.ends_with("==") ? 2U : input.ends_with('=') ? 1U : 0U;
    if (length < 0 || std::cmp_less(length, padding)) {
        return std::unexpected{Error::invalid_input};
    }
    // INVARIANT: EVP returned a nonnegative length at least as large as the checked padding.
    decoded.resize(static_cast<std::size_t>(length) - padding);
    std::vector<unsigned char> canonical(encoded.size() + 1U);
    // INVARIANT: decoded size is at most maximum_record_bytes and fits int.
    const int size =
        EVP_EncodeBlock(canonical.data(), decoded.data(), static_cast<int>(decoded.size()));
    if (!std::cmp_equal(size, encoded.size()) ||
        !std::ranges::equal(encoded, std::span{canonical.data(), encoded.size()})) {
        return std::unexpected{Error::invalid_input};
    }
    Bytes result;
    result.reserve(decoded.size());
    for (const unsigned char value : decoded) {
        // INVARIANT: unsigned char and std::byte represent the same full byte range.
        result.push_back(static_cast<std::byte>(value));
    }
    return result;
}
[[nodiscard]] auto key_field(const ByteView input, std::size_t &offset) -> Result<Bytes> {
    if (offset > input.size() || input.size() - offset < 4U) {
        return std::unexpected{Error::invalid_input};
    }
    std::size_t size{};
    for (unsigned int index{}; index < 4U; ++index) {
        size = (size << 8U) | std::to_integer<unsigned int>(input[offset++]);
    }
    if (size > input.size() - offset) {
        return std::unexpected{Error::invalid_input};
    }
    const auto field = input.subspan(offset, size);
    offset += size;
    return Bytes{field.begin(), field.end()};
}
[[nodiscard]] auto ascii_is(const ByteView value, const std::string_view expected) -> bool {
    return std::ranges::equal(
        value, expected, {},
        [](const std::byte byte) { return std::to_integer<unsigned char>(byte); },
        [](const char byte) {
            // INVARIANT: expected is a fixed ASCII marker and its characters are nonnegative.
            return static_cast<unsigned char>(byte);
        });
}
[[nodiscard]] auto private_fields_match(const ByteView private_blob, const ByteView public_blob)
    -> bool {
    if (private_blob.size() < 9U + public_blob.size() ||
        !std::ranges::equal(private_blob.first(4U), private_blob.subspan(4U, 4U)) ||
        !std::ranges::equal(private_blob.subspan(8U, public_blob.size()), public_blob)) {
        return false;
    }
    std::size_t offset = 8U + public_blob.size();
    const auto flags = std::to_integer<unsigned int>(private_blob[offset++]);
    if ((flags & 0x05U) != 0x05U || (flags & ~0x25U) != 0U) {
        return false;
    }
    const auto handle = key_field(private_blob, offset);
    const auto reserved = key_field(private_blob, offset);
    const auto comment = key_field(private_blob, offset);
    if (!handle || handle->empty() || !reserved || !reserved->empty() || !comment ||
        private_blob.size() - offset > 8U) {
        return false;
    }
    for (std::size_t index{}; offset < private_blob.size(); ++offset, ++index) {
        if (std::to_integer<std::size_t>(private_blob[offset]) != index + 1U) {
            return false;
        }
    }
    return true;
}
[[nodiscard]] auto handle_matches(const std::string_view raw, const std::string_view public_key)
    -> bool {
    constexpr std::string_view begin{"-----BEGIN OPENSSH PRIVATE KEY-----\n"};
    constexpr std::string_view end{"-----END OPENSSH PRIVATE KEY-----\n"};
    if (!raw.starts_with(begin) || !raw.ends_with(end)) {
        return false;
    }
    const auto separator = public_key.find(' ');
    if (separator == std::string_view::npos ||
        (public_key.substr(0U, separator) != "sk-ssh-ed25519@openssh.com" &&
         public_key.substr(0U, separator) != "sk-ecdsa-sha2-nistp256@openssh.com")) {
        return false;
    }
    std::string encoded;
    for (const char value : raw.substr(begin.size(), raw.size() - begin.size() - end.size())) {
        if (value != '\n') {
            encoded.push_back(value);
        }
    }
    const auto contents = decode_base64(encoded);
    const auto expected = decode_base64(public_key.substr(separator + 1U));
    if (!contents || !expected || contents->size() < 15U ||
        !ascii_is(ByteView{*contents}.first(14U), "openssh-key-v1") ||
        (*contents)[14U] != std::byte{}) {
        return false;
    }
    std::size_t offset{15U};
    const auto cipher = key_field(*contents, offset);
    const auto kdf = key_field(*contents, offset);
    const auto options = key_field(*contents, offset);
    if (!cipher || !ascii_is(*cipher, "none") || !kdf || !ascii_is(*kdf, "none") || !options ||
        !options->empty() || contents->size() - offset < 4U) {
        return false;
    }
    constexpr std::array<std::byte, 4U> one{std::byte{}, std::byte{}, std::byte{}, std::byte{1}};
    if (!std::ranges::equal(ByteView{*contents}.subspan(offset, 4U), one)) {
        return false;
    }
    offset += 4U;
    const auto public_blob = key_field(*contents, offset);
    const auto private_blob = key_field(*contents, offset);
    return public_blob && private_blob && *public_blob == *expected && offset == contents->size() &&
           private_fields_match(*private_blob, *expected);
}
[[nodiscard]] auto master_environment_failure(const SeatInboxRuntimeRecord &record) -> const
    char * {
    if (std::chrono::steady_clock::now().time_since_epoch() >= record.deadline_monotonic) {
        return "master_deadline";
    }
    if (!safe_directories(record.root, record.master.uid)) {
        return "master_directory";
    }
    if (record.borrowed &&
        !safe_directories(record.control.parent_path(), record.master.uid, false)) {
        return "master_control_directory";
    }
    if (!inbox_runtime::same_process(record.master.pid, record.master.uid,
                                     record.master.start_identity)) {
        return "master_process";
    }
    return nullptr;
}
[[nodiscard]] auto master_file_failure(const SeatInboxMappedRoute &mapping,
                                       const SeatInboxRuntimeRecord &record) -> const char * {
    const auto config = read_private(record.root / "config", record.master.uid);
    const auto known = read_private(record.root / "known_hosts", record.master.uid);
    const auto identity = read_private(record.root / "identity", record.master.uid);
    const auto enrolled_identity = read_private(mapping.host.identity_file, record.master.uid);
    if (!config || *config != expected_config(mapping, record)) {
        return "master_config";
    }
    if (!known || *known != mapping.host.id + " " + mapping.host.public_key + "\n") {
        return "master_known_hosts";
    }
    if (!identity || !enrolled_identity || *identity != *enrolled_identity) {
        return "master_identity_file";
    }
    if (!handle_matches(*identity, mapping.host.security_key_public)) {
        return "master_handle";
    }
    return nullptr;
}
[[nodiscard]] auto validate_master(const SeatInboxMappedRoute &mapping,
                                   const SeatInboxRuntimeRecord &record) -> Result<RuntimeWitness> {
    if (const char *const environment = master_environment_failure(record)) {
        log_inbox(environment);
        return std::unexpected{Error::denied};
    }
    if (const char *const files = master_file_failure(mapping, record)) {
        log_inbox(files);
        return std::unexpected{Error::denied};
    }
    const auto installed = inbox_runtime::executable_digest(fixed_ssh_path, true);
    const auto executable = inbox_runtime::executable_digest(
        "/proc/" + std::to_string(record.master.pid) + "/exe", false);
    if (!installed || !executable || *installed != *executable) {
        log_inbox("master_exe");
        return std::unexpected{Error::denied};
    }
    const Descriptor command{
        ::open(("/proc/" + std::to_string(record.master.pid) + "/cmdline").c_str(),
               O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    std::array<char, maximum_record_bytes + 1U> bytes{};
    const ssize_t count =
        command.get() >= 0 ? ::read(command.get(), bytes.data(), bytes.size()) : -1;
    if (count <= 0 || std::cmp_greater(count, maximum_record_bytes)) {
        log_inbox("master_cmdline");
        return std::unexpected{Error::denied};
    }
    // INVARIANT: positive count fits the bounded command buffer.
    if (!record.borrowed && std::string_view{bytes.data(), static_cast<std::size_t>(count)} !=
                                expected_command(mapping, record)) {
        log_inbox("master_cmdline");
        return std::unexpected{Error::denied};
    }
    RuntimeWitness result{};
    const std::array<std::filesystem::path, 5U> paths{
        record.root,
        record.root / "config",
        record.root / "known_hosts",
        record.root / "identity",
        record.control,
    };
    for (std::size_t index{}; index < paths.size(); ++index) {
        struct stat state{};
        if (::lstat(paths[index].c_str(), &state) != 0 || state.st_uid != record.master.uid ||
            (state.st_mode & 0077U) != 0U ||
            (record.borrowed && index == 4U && (state.st_mode & 0777U) != 0600U) ||
            (index == 0U   ? !S_ISDIR(state.st_mode)
             : index == 4U ? !S_ISSOCK(state.st_mode)
                           : !S_ISREG(state.st_mode))) {
            log_inbox("master_stat");
            return std::unexpected{Error::denied};
        }
        // INVARIANT: Linux device and inode types are unsigned and fit the retained uint64 fields.
        result[index] = {static_cast<std::uint64_t>(state.st_dev),
                         static_cast<std::uint64_t>(state.st_ino)};
    }
    if (result.back().first != record.control_device ||
        result.back().second != record.control_inode ||
        (record.borrowed && !borrowed_peer_matches(record))) {
        log_inbox("master_inode");
        return std::unexpected{Error::denied};
    }
    return result;
}
class RootMasterProcesses final : public SeatInboxMasterProcessInspector {
  public:
    [[nodiscard]] auto retain_and_validate(const SeatInboxMappedRoute &mapping,
                                           const SeatInboxRuntimeRecord &record)
        -> Result<void> override {
        const long opened = ::syscall(SYS_pidfd_open, record.master.pid, 0U);
        if (opened < 0 || opened > std::numeric_limits<int>::max()) {
            return std::unexpected{Error::unavailable};
        }
        // INVARIANT: pidfd_open returned an owned descriptor within int range.
        Descriptor pidfd{static_cast<int>(opened)};
        pollfd state{.fd = pidfd.get(), .events = POLLIN, .revents = 0};
        const auto witness = validate_master(mapping, record);
        if (!witness) {
            return std::unexpected{Error::denied};
        }
        const int polled = ::poll(&state, 1U, 0);
        if (polled != 0) {
            const int revents = polled > 0 ? static_cast<int>(state.revents) : -1;
            log_inbox_revents("master_not_live", revents);
            return std::unexpected{Error::denied};
        }
        retained_.insert_or_assign(mapping.route_id.value, Retained{
                                                               .mapping = mapping,
                                                               .record = record,
                                                               .pidfd = std::move(pidfd),
                                                               .witness = *witness,
                                                           });
        return {};
    }
    [[nodiscard]] auto current(const ProcessIdentity &master) -> Result<void> override {
        const auto entry = std::ranges::find_if(retained_, [&master](const auto &candidate) {
            return candidate.second.record.master.pid == master.pid;
        });
        if (entry == retained_.end() || entry->second.record.master.uid != master.uid ||
            entry->second.record.master.start_identity != master.start_identity) {
            log_inbox("master_lease");
            return std::unexpected{Error::denied};
        }
        pollfd state{.fd = entry->second.pidfd.get(), .events = POLLIN, .revents = 0};
        const auto current = validate_master(entry->second.mapping, entry->second.record);
        const int polled = ::poll(&state, 1U, 0);
        if (polled != 0) {
            if (current) {
                const int revents = polled > 0 ? static_cast<int>(state.revents) : -1;
                log_inbox_revents("master_not_live", revents);
            }
            return std::unexpected{Error::unavailable};
        }
        if (!current) {
            return std::unexpected{Error::unavailable};
        }
        if (*current != entry->second.witness) {
            log_inbox("master_witness");
            return std::unexpected{Error::unavailable};
        }
        return {};
    }

  private:
    struct Retained final {
        SeatInboxMappedRoute mapping;
        SeatInboxRuntimeRecord record;
        Descriptor pidfd;
        RuntimeWitness witness;
    };
    std::map<std::array<std::byte, 16U>, Retained> retained_;
};

class RootControlChecker final : public SeatInboxControlChecker {
  public:
    explicit RootControlChecker(std::unique_ptr<SeatInboxControlCommandRunner> runner) noexcept
        : runner_{std::move(runner)} {}
    [[nodiscard]] auto check(const SeatInboxMappedRoute &mapping,
                             const SeatInboxRuntimeRecord &record) -> Result<void> override {
        const auto owner = runner_->check(mapping, record);
        if (!owner.has_value()) {
            return std::unexpected{owner.error()};
        }
        if (*owner != record.master.pid) {
            log_master_check("pid_mismatch");
            return std::unexpected{Error::denied};
        }
        return {};
    }

  private:
    std::unique_ptr<SeatInboxControlCommandRunner> runner_;
};

class ProductionControlRunner final : public SeatInboxControlCommandRunner {
  public:
    [[nodiscard]] auto check(const SeatInboxMappedRoute &mapping,
                             const SeatInboxRuntimeRecord &record) -> Result<ProcessId> override {
        std::array<int, 2U> pair{-1, -1};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair.data()) != 0) {
            log_master_check("spawn_failed");
            return std::unexpected{Error::unavailable};
        }
        inbox_runtime::Descriptor const output{pair[0]};
        inbox_runtime::Descriptor child_output{pair[1]};
        auto child =
            inbox_runtime::spawn(fixed_ssh_path,
                                 {
                                     fixed_ssh_path,
                                     "-F",
                                     (record.root / "config").string(),
                                     "-S",
                                     record.control.string(),
                                     "-oProxyCommand=/usr/bin/false",
                                     "-oBatchMode=yes",
                                     "-oPasswordAuthentication=no",
                                     "-oKbdInteractiveAuthentication=no",
                                     "-O",
                                     "check",
                                     mapping.host.id,
                                 },
                                 {{child_output.get(), 1}, {child_output.get(), 2}}, managed_uid);
        if (!child) {
            log_master_check("spawn_failed");
            return std::unexpected{child.error()};
        }
        child_output = inbox_runtime::Descriptor{};
        const auto finished = child->finish(std::chrono::milliseconds{2'000});
        if (!finished) {
            // finish reports a non-zero exit as denied and a wait failure as unavailable.
            // Callers still see one unavailable result.
            log_master_check(finished.error() == Error::denied ? "check_exit" : "timeout");
            return std::unexpected{Error::unavailable};
        }
        std::array<char, 4'096U> text{};
        const ssize_t count = ::recv(output.get(), text.data(), text.size(), MSG_DONTWAIT);
        if (count <= 0 || std::cmp_greater_equal(count, text.size())) {
            log_master_check("output_rejected");
            return std::unexpected{Error::denied};
        }
        // INVARIANT: positive count fits the bounded output array.
        const std::string_view reply{text.data(), static_cast<std::size_t>(count)};
        constexpr std::string_view prefix{"Master running (pid="};
        if (!reply.starts_with(prefix) || !reply.ends_with(")\r\n")) {
            log_master_check("output_rejected");
            return std::unexpected{Error::denied};
        }
        const std::string_view digits =
            reply.substr(prefix.size(), reply.size() - prefix.size() - 3U);
        ProcessId pid{};
        const auto [parsed, error] =
            std::from_chars(digits.data(), digits.data() + digits.size(), pid);
        if (digits.empty() || error != std::errc{} || parsed != digits.data() + digits.size() ||
            pid <= 0) {
            log_master_check("output_rejected");
            return std::unexpected{Error::denied};
        }
        return pid;
    }
};

[[nodiscard]] auto create_backend(SeatInboxMasterBackendConfiguration configuration,
                                  const UserId owner,
                                  std::unique_ptr<SeatInboxControlCommandRunner> runner)
    -> Result<SeatInboxMasterVerifierDependencies> {
    if (configuration.runtime_base.empty() || !configuration.runtime_base.is_absolute() ||
        configuration.mappings.empty() || !runner) {
        return std::unexpected{Error::invalid_input};
    }
    return SeatInboxMasterVerifierDependencies{
        .records =
            std::make_unique<RootRuntimeRecords>(std::move(configuration.runtime_base), owner),
        .processes = std::make_unique<RootMasterProcesses>(),
        .control = std::make_unique<RootControlChecker>(std::move(runner)),
    };
}

} // namespace

auto detail::seat_inbox_private_handle_matches_for_testing(const std::string_view raw,
                                                           const std::string_view public_key)
    -> bool {
    return handle_matches(raw, public_key);
}

auto detail::seat_inbox_record_control_for_testing(const std::string_view record,
                                                   const std::filesystem::path &root)
    -> Result<std::filesystem::path> {
    return record_control(record, root);
}

auto detail::seat_inbox_borrowed_peer_matches_for_testing(const SeatInboxRuntimeRecord &record)
    -> bool {
    return borrowed_peer_matches(record);
}

auto detail::seat_inbox_borrowed_directory_mode_for_testing(const std::uint32_t mode,
                                                            const UserId owner,
                                                            const UserId expected) -> bool {
    return safe_directory_mode(mode, owner, expected, false);
}

auto create_root_owned_seat_inbox_master_backend(SeatInboxMasterBackendConfiguration configuration)
    -> Result<SeatInboxMasterVerifierDependencies> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    return create_backend(std::move(configuration), managed_uid,
                          std::make_unique<ProductionControlRunner>());
}

auto create_seat_inbox_master_backend_for_testing(
    SeatInboxMasterBackendConfiguration configuration,
    std::unique_ptr<SeatInboxControlCommandRunner> runner)
    -> Result<SeatInboxMasterVerifierDependencies> {
    const uid_t uid = ::getuid();
    if (uid == 0U || uid > std::numeric_limits<UserId>::max()) {
        return std::unexpected{Error::denied};
    }
    return create_backend(std::move(configuration), static_cast<UserId>(uid), std::move(runner));
}

} // namespace omarchy::privilege
