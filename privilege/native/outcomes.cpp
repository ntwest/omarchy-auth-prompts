#include "outcomes.hpp"
#include "launcher.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <linux/fs.h>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::size_t maximum_requester_key_bytes{4'096U};
constexpr std::size_t boot_identity_bytes{16U};
constexpr std::size_t minimum_v3_record_size{79U};
constexpr std::size_t maximum_v3_record_size{8'192U};
constexpr std::string_view production_root{"/var/lib/omarchy-privilege/outcomes"};
constexpr char lock_name[]{"outcomes.lock"};

enum class RecordState : std::uint8_t {
    prepared = 1U,
    cancelled = 2U,
    committed = 3U,
    exited = 4U,
    signaled = 5U,
    unknown = 7U,
};

struct PidNamespaceIdentity final {
    std::uint64_t device{};
    std::uint64_t inode{};

    [[nodiscard]] auto operator==(const PidNamespaceIdentity &) const noexcept -> bool = default;
};

struct CommittedChildIdentity final {
    ProcessId pid{};
    ProcessStartIdentity start_identity{};
    std::optional<PidNamespaceIdentity> pid_namespace;
};

struct Record final {
    RequestId id;
    RecordState state{RecordState::prepared};
    std::int32_t code{};
    std::optional<RequestOwner> owner;
    std::optional<CommittedChildIdentity> committed_child;
    std::array<std::byte, boot_identity_bytes> boot_identity{};
    std::uint64_t recorded_monotonic_ns{};
    std::uint64_t expiry_monotonic_ns{};
    std::uint64_t recorded_wall_ns{};
    std::uint64_t expiry_wall_ns{};
};

[[nodiscard]] auto valid_committed_child(const CommittedChildIdentity &child) noexcept -> bool {
    return child.pid > 0 && child.start_identity != 0U;
}

[[nodiscard]] auto valid_pid_namespace(const PidNamespaceIdentity &identity) noexcept -> bool {
    return identity.device != 0U && identity.inode != 0U;
}

struct RecordTimes final {
    std::array<std::byte, boot_identity_bytes> boot_identity{};
    std::uint64_t monotonic_ns{};
    std::uint64_t wall_ns{};
};

enum class Publication : std::uint8_t { create, replace };

class Descriptor final {
  public:
    explicit Descriptor(const int descriptor = -1) noexcept : descriptor_{descriptor} {}
    Descriptor(const Descriptor &) = delete;
    auto operator=(const Descriptor &) -> Descriptor & = delete;
    Descriptor(Descriptor &&other) noexcept : descriptor_{other.release()} {}
    auto operator=(Descriptor &&other) noexcept -> Descriptor & {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Descriptor() { reset(); }

    [[nodiscard]] auto get() const noexcept -> int { return descriptor_; }
    [[nodiscard]] auto release() noexcept -> int {
        const auto result = descriptor_;
        descriptor_ = -1;
        return result;
    }
    auto reset(const int descriptor = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = descriptor;
    }

  private:
    int descriptor_;
};

[[nodiscard]] auto valid_policy(const OutcomeRetentionPolicy &policy) noexcept -> bool {
    return policy.maximum_records > 0U && policy.retention > std::chrono::nanoseconds{} &&
           policy.retention <= std::chrono::hours{24 * 30};
}

[[nodiscard]] auto read_boot_identity() -> Result<std::array<std::byte, boot_identity_bytes>> {
    constexpr char path[]{"/proc/sys/kernel/random/boot_id"};
    Descriptor const file{::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    std::array<char, 37U> text{};
    const ssize_t count = ::read(file.get(), text.data(), text.size());
    if (!std::cmp_equal(count, text.size()) || text.back() != '\n') {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::array<std::byte, boot_identity_bytes> identity{};
    std::size_t output{};
    std::optional<unsigned int> high;
    for (std::size_t index{}; index < text.size() - 1U; ++index) {
        const char character = text[index];
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (character != '-') {
                return std::unexpected{Error::unknown_execution_outcome};
            }
            continue;
        }
        if (character == '-') {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        unsigned int nibble{};
        if (character >= '0' && character <= '9') {
            nibble = static_cast<unsigned int>(character - '0');
        } else if (character >= 'a' && character <= 'f') {
            nibble = static_cast<unsigned int>(character - 'a' + 10);
        } else {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        if (!high.has_value()) {
            high = nibble;
            continue;
        }
        if (output >= identity.size()) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        identity[output++] = static_cast<std::byte>((*high << 4U) | nibble);
        high.reset();
    }
    if (high.has_value() || output != identity.size() ||
        !std::ranges::any_of(identity,
                             [](const std::byte value) { return value != std::byte{}; })) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return identity;
}

template <typename Clock> [[nodiscard]] auto clock_nanoseconds() -> Result<std::uint64_t> {
    const auto count =
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch())
            .count();
    if (count < 0) {
        return std::unexpected{Error::unavailable};
    }
    return static_cast<std::uint64_t>(count);
}

[[nodiscard]] auto current_times(const std::optional<VerifiedBootIdentity> &verified_boot_identity)
    -> Result<RecordTimes> {
    const auto boot =
        verified_boot_identity.has_value()
            ? Result<std::array<std::byte, boot_identity_bytes>>{verified_boot_identity->bytes()}
            : read_boot_identity();
    const auto monotonic = clock_nanoseconds<std::chrono::steady_clock>();
    const auto wall = clock_nanoseconds<std::chrono::system_clock>();
    if (!boot.has_value() || !monotonic.has_value() || !wall.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    return RecordTimes{
        .boot_identity = *boot,
        .monotonic_ns = *monotonic,
        .wall_ns = *wall,
    };
}

[[nodiscard]] auto add_retention(const std::uint64_t start,
                                 const std::chrono::nanoseconds retention)
    -> Result<std::uint64_t> {
    const auto count = retention.count();
    if (count <= 0 ||
        static_cast<std::uintmax_t>(count) > std::numeric_limits<std::uint64_t>::max() - start) {
        return std::unexpected{Error::unavailable};
    }
    return start + static_cast<std::uint64_t>(count);
}

auto assign_retention_times(Record &record, const OutcomeRetentionPolicy &policy,
                            const RecordTimes &current) -> Result<void> {
    const auto expiry_monotonic = add_retention(current.monotonic_ns, policy.retention);
    const auto expiry_wall = add_retention(current.wall_ns, policy.retention);
    if (!expiry_monotonic.has_value() || !expiry_wall.has_value()) {
        return std::unexpected{Error::unavailable};
    }
    record.boot_identity = current.boot_identity;
    record.recorded_monotonic_ns = current.monotonic_ns;
    record.expiry_monotonic_ns = *expiry_monotonic;
    record.recorded_wall_ns = current.wall_ns;
    record.expiry_wall_ns = *expiry_wall;
    return {};
}

[[nodiscard]] auto valid_id(const RequestId &id) -> bool {
    return std::ranges::any_of(id.value,
                               [](const std::byte value) { return value != std::byte{}; });
}

[[nodiscard]] auto hex(const RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{"o-"};
    result.reserve(34U);
    for (const auto value : id.value) {
        const auto byte = std::to_integer<std::uint8_t>(value);
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto secure_directory(const std::filesystem::path &path) -> Result<Descriptor> {
    if (::geteuid() != 0 || !path.is_absolute() || path != path.lexically_normal()) {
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
        if (::fstat(next.get(), &metadata) != 0 || metadata.st_uid != 0 ||
            !S_ISDIR(metadata.st_mode) || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    struct stat root_metadata{};
    if (::fstat(current.get(), &root_metadata) != 0 || (root_metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    return current;
}

[[nodiscard]] auto lock_directory(const int directory) -> Result<Descriptor> {
    Descriptor lock{
        ::openat(directory, lock_name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (lock.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat metadata{};
    if (::fstat(lock.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 ||
        (metadata.st_mode & 0777U) != 0600U || metadata.st_nlink != 1) {
        return std::unexpected{Error::denied};
    }
    flock request{
        .l_type = F_WRLCK,
        .l_whence = SEEK_SET,
        .l_start = 0,
        .l_len = 0,
        .l_pid = 0,
    };
#ifndef F_OFD_SETLK
#error "OutcomeStore requires open-file-description locks"
#endif
    if (::fcntl(lock.get(), F_OFD_SETLK, &request) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return lock;
}

[[nodiscard]] auto checksum(const std::vector<std::uint8_t> &data) -> std::uint32_t {
    std::uint32_t value{2'166'136'261U};
    for (std::size_t index{}; index < data.size() - 4U; ++index) {
        value ^= data[index];
        value *= 16'777'619U;
    }
    return value;
}

auto append_u32(std::vector<std::uint8_t> &data, const std::uint32_t value) -> void {
    data.push_back(static_cast<std::uint8_t>(value >> 24U));
    data.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xffU));
    data.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    data.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

auto append_u64(std::vector<std::uint8_t> &data, const std::uint64_t value) -> void {
    for (std::size_t shift{8U}; shift > 0U; --shift) {
        const auto bits = static_cast<unsigned int>((shift - 1U) * 8U);
        data.push_back(static_cast<std::uint8_t>(value >> bits));
    }
}

[[nodiscard]] auto take_u32(const std::vector<std::uint8_t> &data, std::size_t &offset)
    -> std::optional<std::uint32_t> {
    if (offset > data.size() || data.size() - offset < 4U) {
        return std::nullopt;
    }
    const auto value = (static_cast<std::uint32_t>(data[offset]) << 24U) |
                       (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
                       (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) |
                       static_cast<std::uint32_t>(data[offset + 3U]);
    offset += 4U;
    return value;
}

[[nodiscard]] auto take_u64(const std::vector<std::uint8_t> &data, std::size_t &offset)
    -> std::optional<std::uint64_t> {
    if (offset > data.size() || data.size() - offset < 8U) {
        return std::nullopt;
    }
    std::uint64_t value{};
    for (std::size_t index{}; index < 8U; ++index) {
        value = (value << 8U) | static_cast<std::uint64_t>(data[offset + index]);
    }
    offset += 8U;
    return value;
}

auto append_array(std::vector<std::uint8_t> &data, const auto &value) -> void {
    for (const std::byte byte : value) {
        data.push_back(std::to_integer<std::uint8_t>(byte));
    }
}

[[nodiscard]] auto take_array(const std::vector<std::uint8_t> &data, std::size_t &offset,
                              auto &value) -> bool {
    if (offset > data.size() || data.size() - offset < value.size()) {
        return false;
    }
    for (std::size_t index{}; index < value.size(); ++index) {
        value[index] = static_cast<std::byte>(data[offset + index]);
    }
    offset += value.size();
    return true;
}

[[nodiscard]] auto valid_owner(const RequestOwner &owner) -> bool {
    return valid_id(owner.scope_id) &&
           std::ranges::any_of(owner.route_id.value,
                               [](const std::byte value) { return value != std::byte{}; }) &&
           owner.scope_cgroup != 0U && !owner.requester_broker.pinned_key.empty() &&
           owner.requester_broker.pinned_key.size() <= maximum_requester_key_bytes &&
           owner.caller_uid == owner.original_caller.uid && owner.original_caller.pid > 0 &&
           owner.original_caller.start_identity != 0U;
}

[[nodiscard]] auto encode(const Record &record) -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> data;
    const std::size_t owner_size = record.owner.has_value()
                                       ? 16U + 16U + 8U + 4U +
                                             record.owner->requester_broker.pinned_key.size() + 4U +
                                             4U + 4U + 8U
                                       : 0U;
    const std::size_t committed_child_size =
        record.committed_child.has_value()
            ? 12U + (record.committed_child->pid_namespace.has_value() ? 16U : 0U)
            : 0U;
    data.reserve(minimum_v3_record_size + owner_size + committed_child_size);
    data.insert(data.end(), {'O', 'A', 'P', 'R', 3U, static_cast<std::uint8_t>(record.state)});
    append_array(data, record.id.value);
    append_u32(data, std::bit_cast<std::uint32_t>(record.code));
    append_array(data, record.boot_identity);
    append_u64(data, record.recorded_monotonic_ns);
    append_u64(data, record.expiry_monotonic_ns);
    append_u64(data, record.recorded_wall_ns);
    append_u64(data, record.expiry_wall_ns);
    data.push_back(record.owner.has_value() ? 1U : 0U);
    if (record.owner.has_value()) {
        const RequestOwner &owner = *record.owner;
        append_array(data, owner.route_id.value);
        append_array(data, owner.scope_id.value);
        append_u64(data, owner.scope_cgroup);
        append_u32(data, static_cast<std::uint32_t>(owner.requester_broker.pinned_key.size()));
        for (const std::byte byte : owner.requester_broker.pinned_key) {
            data.push_back(std::to_integer<std::uint8_t>(byte));
        }
        append_u32(data, owner.caller_uid);
        append_u32(data, owner.original_caller.uid);
        append_u32(data, std::bit_cast<std::uint32_t>(owner.original_caller.pid));
        append_u64(data, owner.original_caller.start_identity);
    }
    if (record.committed_child.has_value()) {
        append_u32(data, std::bit_cast<std::uint32_t>(record.committed_child->pid));
        append_u64(data, record.committed_child->start_identity);
        if (record.committed_child->pid_namespace.has_value()) {
            append_u64(data, record.committed_child->pid_namespace->device);
            append_u64(data, record.committed_child->pid_namespace->inode);
        }
    }
    data.resize(data.size() + 4U);
    const std::uint32_t sum = checksum(data);
    const std::size_t checksum_offset = data.size() - 4U;
    data[checksum_offset] = static_cast<std::uint8_t>(sum >> 24U);
    data[checksum_offset + 1U] = static_cast<std::uint8_t>((sum >> 16U) & 0xffU);
    data[checksum_offset + 2U] = static_cast<std::uint8_t>((sum >> 8U) & 0xffU);
    data[checksum_offset + 3U] = static_cast<std::uint8_t>(sum & 0xffU);
    return data;
}

[[nodiscard]] auto decode_owner(const std::vector<std::uint8_t> &data, std::size_t &offset,
                                const bool has_owner, Record &record) -> Result<void> {
    if (!has_owner) {
        return {};
    }
    RequestOwner owner;
    if (!take_array(data, offset, owner.route_id.value) ||
        !take_array(data, offset, owner.scope_id.value)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto cgroup = take_u64(data, offset);
    const auto key_size = take_u32(data, offset);
    if (!cgroup.has_value() || !key_size.has_value() || *key_size == 0U ||
        *key_size > maximum_requester_key_bytes || offset > data.size() ||
        data.size() - offset < *key_size + 20U) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    owner.scope_cgroup = *cgroup;
    owner.requester_broker.pinned_key.reserve(*key_size);
    for (std::size_t index{}; index < *key_size; ++index) {
        owner.requester_broker.pinned_key.push_back(static_cast<std::byte>(data[offset + index]));
    }
    offset += *key_size;
    const auto caller_uid = take_u32(data, offset);
    const auto original_uid = take_u32(data, offset);
    const auto original_pid = take_u32(data, offset);
    const auto original_start = take_u64(data, offset);
    if (!caller_uid.has_value() || !original_uid.has_value() || !original_pid.has_value() ||
        !original_start.has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    owner.caller_uid = *caller_uid;
    owner.original_caller = {
        .uid = *original_uid,
        .pid = std::bit_cast<std::int32_t>(*original_pid),
        .start_identity = *original_start,
    };
    if (!valid_owner(owner)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    record.owner = std::move(owner);
    return {};
}

[[nodiscard]] auto decode_committed_child(const std::vector<std::uint8_t> &data,
                                          std::size_t &offset, Record &record) -> Result<void> {
    const std::size_t trailing = data.size() - 4U - offset;
    if (trailing == 0U) {
        return {};
    }
    if ((trailing != 12U && trailing != 28U) || record.state != RecordState::committed) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto child_pid = take_u32(data, offset);
    const auto child_start = take_u64(data, offset);
    if (!child_pid.has_value() || !child_start.has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const CommittedChildIdentity child{
        .pid = std::bit_cast<std::int32_t>(*child_pid),
        .start_identity = *child_start,
        .pid_namespace = std::nullopt,
    };
    if (!valid_committed_child(child)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    if (trailing == 12U) {
        if (offset != data.size() - 4U) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        record.committed_child = child;
        return {};
    }
    const auto namespace_device = take_u64(data, offset);
    const auto namespace_inode = take_u64(data, offset);
    if (!namespace_device.has_value() || !namespace_inode.has_value() ||
        offset != data.size() - 4U) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const PidNamespaceIdentity pid_namespace{
        .device = *namespace_device,
        .inode = *namespace_inode,
    };
    if (!valid_pid_namespace(pid_namespace)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    record.committed_child = CommittedChildIdentity{
        .pid = child.pid,
        .start_identity = child.start_identity,
        .pid_namespace = pid_namespace,
    };
    return {};
}

[[nodiscard]] auto decode(const std::vector<std::uint8_t> &data, const RequestId &id)
    -> Result<Record> {
    if (data.size() < minimum_v3_record_size || data[0] != 'O' || data[1] != 'A' ||
        data[2] != 'P' || data[3] != 'R' || data[4] != 3U) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::size_t checksum_offset = data.size() - 4U;
    auto stored_checksum = take_u32(data, checksum_offset);
    if (!stored_checksum.has_value() || *stored_checksum != checksum(data)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    for (std::size_t index{}; index < id.value.size(); ++index) {
        if (data[index + 6U] != std::to_integer<std::uint8_t>(id.value[index])) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
    }
    if (data[5] < static_cast<std::uint8_t>(RecordState::prepared) ||
        (data[5] > static_cast<std::uint8_t>(RecordState::signaled) &&
         data[5] != static_cast<std::uint8_t>(RecordState::unknown))) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::size_t offset{22U};
    const auto code = take_u32(data, offset);
    std::array<std::byte, boot_identity_bytes> boot_identity{};
    const bool boot_read = take_array(data, offset, boot_identity);
    const auto recorded_monotonic = take_u64(data, offset);
    const auto expiry_monotonic = take_u64(data, offset);
    const auto recorded_wall = take_u64(data, offset);
    const auto expiry_wall = take_u64(data, offset);
    if (!code.has_value() || !boot_read || !recorded_monotonic.has_value() ||
        !expiry_monotonic.has_value() || !recorded_wall.has_value() || !expiry_wall.has_value() ||
        *expiry_monotonic <= *recorded_monotonic || *expiry_wall <= *recorded_wall ||
        offset >= data.size() || !std::ranges::any_of(boot_identity, [](const std::byte value) {
            return value != std::byte{};
        })) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const std::uint8_t has_owner = data[offset++];
    if (has_owner > 1U) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    Record record{
        .id = id,
        .state = static_cast<RecordState>(data[5]),
        .code = std::bit_cast<std::int32_t>(*code),
        .owner = std::nullopt,
        .committed_child = std::nullopt,
        .boot_identity = boot_identity,
        .recorded_monotonic_ns = *recorded_monotonic,
        .expiry_monotonic_ns = *expiry_monotonic,
        .recorded_wall_ns = *recorded_wall,
        .expiry_wall_ns = *expiry_wall,
    };
    const auto owner = decode_owner(data, offset, has_owner == 1U, record);
    if (!owner.has_value()) {
        return std::unexpected{owner.error()};
    }
    const auto child = decode_committed_child(data, offset, record);
    if (!child.has_value()) {
        return std::unexpected{child.error()};
    }
    return record;
}

[[nodiscard]] auto read_record_bytes(const int directory, const RequestId &id)
    -> Result<std::optional<std::vector<std::uint8_t>>> {
    const std::string name = hex(id);
    Descriptor const file{
        ::openat(directory, name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        if (errno == ENOENT) {
            return std::nullopt;
        }
        return std::unexpected{Error::unknown_execution_outcome};
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 ||
        (metadata.st_mode & 0777U) != 0600U || metadata.st_size < 0) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto size = static_cast<std::size_t>(metadata.st_size);
    if (size < minimum_v3_record_size || size > maximum_v3_record_size) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::vector<std::uint8_t> data(size);
    std::size_t position{};
    while (position < data.size()) {
        const auto count = ::pread(file.get(), data.data() + position, data.size() - position,
                                   static_cast<off_t>(position));
        if (count <= 0) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        position += static_cast<std::size_t>(count);
    }
    return data;
}

[[nodiscard]] auto read_record(const int directory, const RequestId &id)
    -> Result<std::optional<Record>> {
    const auto data = read_record_bytes(directory, id);
    if (!data.has_value()) {
        return std::unexpected{data.error()};
    }
    if (!data->has_value()) {
        return std::nullopt;
    }
    auto parsed = decode(**data, id);
    if (!parsed.has_value()) {
        return std::unexpected{parsed.error()};
    }
    return *parsed;
}

[[nodiscard]] auto decode_hex_id(const std::string_view name) -> std::optional<RequestId> {
    if (name.size() != 34U || !name.starts_with("o-")) {
        return std::nullopt;
    }
    RequestId id{};
    for (std::size_t index{}; index < id.value.size(); ++index) {
        const char high = name[2U + index * 2U];
        const char low = name[3U + index * 2U];
        const auto nibble = [](const char value) -> std::optional<unsigned int> {
            if (value >= '0' && value <= '9') {
                return static_cast<unsigned int>(value - '0');
            }
            if (value >= 'a' && value <= 'f') {
                return static_cast<unsigned int>(value - 'a' + 10);
            }
            return std::nullopt;
        };
        const auto upper = nibble(high);
        const auto lower = nibble(low);
        if (!upper.has_value() || !lower.has_value()) {
            return std::nullopt;
        }
        id.value[index] = static_cast<std::byte>((*upper << 4U) | *lower);
    }
    return id;
}

struct ScannedRecord final {
    std::string name;
    Record record;
};

[[nodiscard]] auto scan_records(const int directory) -> Result<std::vector<ScannedRecord>> {
    // `dup()` would share the directory stream offset with OutcomeStore's long-lived descriptor.
    // Opening its anchored dot entry creates an independent directory stream for every scan.
    Descriptor scan{::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (scan.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat original{};
    struct stat scanned_metadata{};
    if (::fstat(directory, &original) != 0 || ::fstat(scan.get(), &scanned_metadata) != 0 ||
        !S_ISDIR(scanned_metadata.st_mode) || scanned_metadata.st_uid != 0 ||
        (scanned_metadata.st_mode & 0022U) != 0U || original.st_dev != scanned_metadata.st_dev ||
        original.st_ino != scanned_metadata.st_ino) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    DIR *const raw_directory = ::fdopendir(scan.release());
    if (raw_directory == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    struct Directory final {
        DIR *value;

        explicit Directory(DIR *const directory) noexcept : value{directory} {}
        Directory(const Directory &) = delete;
        auto operator=(const Directory &) -> Directory & = delete;
        Directory(Directory &&) = delete;
        auto operator=(Directory &&) -> Directory & = delete;
        ~Directory() { (void)::closedir(value); }
    };
    const Directory opened{raw_directory};
    std::vector<ScannedRecord> records;
    for (;;) {
        // `read_record()` may set errno, so only the errno observed directly after readdir()
        // distinguishes end of directory from a directory-read failure.
        errno = 0;
        dirent *const entry = ::readdir(opened.value);
        if (entry == nullptr) {
            if (errno != 0) {
                return std::unexpected{Error::unavailable};
            }
            break;
        }
        const std::string_view name{entry->d_name};
        if (name == "." || name == ".." || name == ".nobackup" || name == lock_name) {
            continue;
        }
        const auto id = decode_hex_id(name);
        if (!id.has_value()) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        const auto record = read_record(directory, *id);
        if (!record.has_value() || !record->has_value()) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        records.push_back(ScannedRecord{.name = std::string{name}, .record = **record});
    }
    return records;
}

[[nodiscard]] auto terminal(const RecordState state) noexcept -> bool {
    return state == RecordState::cancelled || state == RecordState::exited ||
           state == RecordState::signaled;
}

[[nodiscard]] auto clock_synchronized() noexcept -> bool {
    return ::access("/run/systemd/timesync/synchronized", F_OK) == 0;
}

[[nodiscard]] auto pid_namespace_identity_at(const std::string &path)
    -> std::optional<PidNamespaceIdentity> {
    struct stat metadata{};
    if (::stat(path.c_str(), &metadata) != 0 || metadata.st_dev == 0 || metadata.st_ino == 0) {
        return std::nullopt;
    }
    return PidNamespaceIdentity{
        .device = static_cast<std::uint64_t>(metadata.st_dev),
        .inode = static_cast<std::uint64_t>(metadata.st_ino),
    };
}

[[nodiscard]] auto pid_namespace_identity(const ProcessId pid)
    -> std::optional<PidNamespaceIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    return pid_namespace_identity_at("/proc/" + std::to_string(pid) + "/ns/pid");
}

[[nodiscard]] auto current_pid_namespace_identity() -> std::optional<PidNamespaceIdentity> {
    return pid_namespace_identity_at("/proc/self/ns/pid");
}

[[nodiscard]] auto observed_process_start(const ProcessId pid)
    -> std::optional<ProcessStartIdentity> {
    if (pid <= 0) {
        return std::nullopt;
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/stat";
    Descriptor const file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return std::nullopt;
    }
    std::array<char, 4096U> buffer{};
    const ssize_t count = ::read(file.get(), buffer.data(), buffer.size());
    if (count <= 0 || std::cmp_equal(count, buffer.size())) {
        return std::nullopt;
    }
    const std::string_view line{buffer.data(), static_cast<std::size_t>(count)};
    const std::size_t end = line.rfind(')');
    if (end == std::string_view::npos || end + 2U >= line.size()) {
        return std::nullopt;
    }
    std::size_t cursor = end + 2U;
    for (int field = 3; field < 22; ++field) {
        cursor = line.find(' ', cursor);
        if (cursor == std::string_view::npos) {
            return std::nullopt;
        }
        ++cursor;
        if (cursor >= line.size()) {
            return std::nullopt;
        }
    }
    ProcessStartIdentity start{};
    bool has_digit{};
    while (cursor < line.size() && line[cursor] >= '0' && line[cursor] <= '9') {
        const auto digit = static_cast<ProcessStartIdentity>(line[cursor] - '0');
        if (start > (std::numeric_limits<ProcessStartIdentity>::max() - digit) / 10U) {
            return std::nullopt;
        }
        start = start * 10U + digit;
        has_digit = true;
        ++cursor;
    }
    return has_digit && start != 0U ? std::optional{start} : std::nullopt;
}

// This returns true only when Linux proves the recorded child cannot be the process that is
// currently alive. Read, parse, and permission failures retain the record conservatively.
[[nodiscard]] auto
committed_child_cannot_run(const Record &record,
                           const std::array<std::byte, boot_identity_bytes> &current_boot) -> bool {
    if (record.boot_identity != current_boot) {
        return true;
    }
    if (!record.committed_child.has_value() || !valid_committed_child(*record.committed_child)) {
        return false;
    }
    const auto current_namespace = current_pid_namespace_identity();
    if (!record.committed_child->pid_namespace.has_value() || !current_namespace.has_value() ||
        !valid_pid_namespace(*record.committed_child->pid_namespace) ||
        *current_namespace != *record.committed_child->pid_namespace) {
        return false;
    }
    const long raw_pidfd = ::syscall(SYS_pidfd_open, record.committed_child->pid, 0U);
    if (raw_pidfd < 0) {
        return errno == ESRCH;
    }
    if (raw_pidfd > std::numeric_limits<int>::max()) {
        return false;
    }
    Descriptor const pidfd{static_cast<int>(raw_pidfd)};
    const auto start = observed_process_start(record.committed_child->pid);
    return start.has_value() && *start != record.committed_child->start_identity;
}

enum class CommittedChildState {
    live,
    dead_or_reused,
    ambiguous,
};

[[nodiscard]] auto
committed_child_state(const Record &record,
                      const std::array<std::byte, boot_identity_bytes> &current_boot)
    -> CommittedChildState {
    if (record.boot_identity != current_boot) {
        return CommittedChildState::dead_or_reused;
    }
    if (!record.committed_child.has_value() || !valid_committed_child(*record.committed_child)) {
        return CommittedChildState::ambiguous;
    }
    const auto current_namespace = current_pid_namespace_identity();
    if (!record.committed_child->pid_namespace.has_value() || !current_namespace.has_value() ||
        !valid_pid_namespace(*record.committed_child->pid_namespace) ||
        *current_namespace != *record.committed_child->pid_namespace) {
        return CommittedChildState::ambiguous;
    }
    const long raw_pidfd = ::syscall(SYS_pidfd_open, record.committed_child->pid, 0U);
    if (raw_pidfd < 0) {
        return errno == ESRCH ? CommittedChildState::dead_or_reused
                              : CommittedChildState::ambiguous;
    }
    if (raw_pidfd > std::numeric_limits<int>::max()) {
        return CommittedChildState::ambiguous;
    }
    Descriptor const pidfd{static_cast<int>(raw_pidfd)};
    const auto start = observed_process_start(record.committed_child->pid);
    if (!start.has_value()) {
        return CommittedChildState::ambiguous;
    }
    return *start == record.committed_child->start_identity ? CommittedChildState::live
                                                            : CommittedChildState::dead_or_reused;
}

[[nodiscard]] auto write_record(const int directory, const Record &record,
                                const Publication publication) -> Result<void> {
    std::array<std::uint8_t, 8> nonce{};
    if (::getrandom(nonce.data(), nonce.size(), 0) != static_cast<ssize_t>(nonce.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string temporary{"t-"};
    temporary.reserve(52U);
    temporary += hex(record.id);
    temporary += '-';
    for (const auto value : nonce) {
        temporary.push_back(digits[value >> 4U]);
        temporary.push_back(digits[value & 0x0fU]);
    }
    Descriptor file{::openat(directory, temporary.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto data = encode(record);
    std::size_t position{};
    while (position < data.size()) {
        const auto count = ::write(file.get(), data.data() + position, data.size() - position);
        if (count <= 0) {
            (void)::unlinkat(directory, temporary.c_str(), 0);
            return std::unexpected{Error::unavailable};
        }
        position += static_cast<std::size_t>(count);
    }
    if (::fsync(file.get()) != 0) {
        (void)::unlinkat(directory, temporary.c_str(), 0);
        return std::unexpected{Error::unknown_execution_outcome};
    }
    file.reset();
    const std::string permanent = hex(record.id);
    const auto flags = publication == Publication::create ? RENAME_NOREPLACE : 0U;
    if (::syscall(SYS_renameat2, directory, temporary.c_str(), directory, permanent.c_str(),
                  flags) != 0) {
        const int rename_error = errno;
        (void)::unlinkat(directory, temporary.c_str(), 0);
        if (rename_error == EEXIST && publication == Publication::create) {
            return std::unexpected{Error::denied};
        }
        return std::unexpected{Error::unknown_execution_outcome};
    }
    if (::fsync(directory) != 0) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return {};
}

[[nodiscard]] auto outcome(const Record &record) -> ExecutionResult {
    ExecutionOutcome result{Unknown{}};
    switch (record.state) {
    case RecordState::prepared:
        result = Unknown{};
        break;
    case RecordState::cancelled:
        result = NotStarted{};
        break;
    case RecordState::committed:
        result = Committed{};
        break;
    case RecordState::exited:
        result = Finished{Exited{.status = record.code}};
        break;
    case RecordState::signaled:
        result = Finished{Signaled{.signal = record.code}};
        break;
    case RecordState::unknown:
        result = Unknown{};
        break;
    }
    return ExecutionResult{.request_id = record.id, .outcome = result};
}

[[nodiscard]] auto unknown(const RequestId &id) -> ExecutionResult {
    return ExecutionResult{.request_id = id, .outcome = Unknown{}};
}

} // namespace

auto OutcomeStore::capture_boot_identity() -> Result<VerifiedBootIdentity> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    const auto identity = read_boot_identity();
    if (!identity.has_value()) {
        return std::unexpected{identity.error()};
    }
    return VerifiedBootIdentity{*identity};
}

OutcomeStore::OutcomeStore(const VerifiedDirectory directory,
                           const OutcomeRetentionPolicy policy) noexcept
    : directory_descriptor_{directory.descriptor}, lock_descriptor_{directory.lock_descriptor},
      owner_pid_{::getpid()}, policy_{policy} {}

OutcomeStore::~OutcomeStore() {
    (void)::close(lock_descriptor_);
    (void)::close(directory_descriptor_);
}

auto OutcomeStore::owned_by_current_process() const noexcept -> bool {
    return owner_pid_ == ::getpid();
}

auto OutcomeStore::open(const std::filesystem::path &root, const OutcomeRetentionPolicy policy)
    -> Result<std::unique_ptr<OutcomeStore>> {
    if (!valid_policy(policy)) {
        return std::unexpected{Error::invalid_input};
    }
    auto directory = secure_directory(root);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    auto lock = lock_directory(directory->get());
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    auto store = std::make_unique<OutcomeStore>(
        VerifiedDirectory{.descriptor = directory->release(), .lock_descriptor = lock->release()},
        policy);
    const auto current = current_times(policy.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const auto pruned = store->prune_expired_locked(current->boot_identity, current->monotonic_ns,
                                                    current->wall_ns);
    if (!pruned.has_value()) {
        return std::unexpected{pruned.error()};
    }
    return store;
}

auto OutcomeStore::audit_terminal_for_lifecycle(const std::filesystem::path &root,
                                                const OutcomeRetentionPolicy policy)
    -> Result<LifecycleOutcomeSettlement> {
    auto audit_store = open_audit_for_lifecycle(root, policy);
    return audit_store.has_value()
               ? (*audit_store)->validate_terminal_for_lifecycle()
               : Result<LifecycleOutcomeSettlement>{std::unexpected{audit_store.error()}};
}

auto OutcomeStore::open_audit_for_lifecycle(const std::filesystem::path &root,
                                            const OutcomeRetentionPolicy policy)
    -> Result<std::unique_ptr<OutcomeStore>> {
    if (!valid_policy(policy)) {
        return std::unexpected{Error::invalid_input};
    }
    auto directory = secure_directory(root);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    auto lock = lock_directory(directory->get());
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    return std::make_unique<OutcomeStore>(
        VerifiedDirectory{.descriptor = directory->release(), .lock_descriptor = lock->release()},
        policy);
}

auto OutcomeStore::prune_expired_locked(const std::array<std::byte, 16> &boot_identity,
                                        const std::uint64_t monotonic_ns,
                                        const std::uint64_t wall_ns) -> Result<void> {
    const auto records = scan_records(directory_descriptor_);
    if (!records.has_value()) {
        return std::unexpected{records.error()};
    }
    std::uint64_t latest_recorded_wall_ns{};
    for (const ScannedRecord &scanned : *records) {
        latest_recorded_wall_ns =
            std::max(latest_recorded_wall_ns, scanned.record.recorded_wall_ns);
    }
    const bool cross_boot_clock_safe = clock_synchronized() && wall_ns >= latest_recorded_wall_ns;
    std::size_t retained{};
    bool removed{};
    for (const ScannedRecord &scanned : *records) {
        const Record &record = scanned.record;
        bool expired{};
        if (record.boot_identity == boot_identity) {
            expired = monotonic_ns >= record.expiry_monotonic_ns;
        } else if (cross_boot_clock_safe) {
            expired = wall_ns >= record.expiry_wall_ns;
        }
        // Prepared records have no durable proof that their barrier stayed closed, so they are
        // never reclaimed here. A committed record needs both expiry and proof that the held
        // child cannot still run.
        const bool removable =
            terminal(record.state) || (record.state == RecordState::committed &&
                                       committed_child_cannot_run(record, boot_identity));
        if (removable && expired) {
            if (::unlinkat(directory_descriptor_, scanned.name.c_str(), 0) != 0) {
                return std::unexpected{Error::unknown_execution_outcome};
            }
            removed = true;
            continue;
        }
        ++retained;
    }
    if (removed && ::fsync(directory_descriptor_) != 0) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    retained_records_ = retained;
    return {};
}

auto OutcomeStore::record_prepared(const RequestId &id) -> Result<void> {
    // The executor primitive has no authenticated requester identity. Its record remains
    // deliberately unusable by a future status admission check.
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto pruned =
        prune_expired_locked(current->boot_identity, current->monotonic_ns, current->wall_ns);
    if (!pruned.has_value()) {
        return std::unexpected{pruned.error()};
    }
    if (retained_records_ >= policy_.maximum_records) {
        return std::unexpected{Error::unavailable};
    }
    Record record{.id = id, .owner = std::nullopt, .committed_child = std::nullopt};
    const auto dated = assign_retention_times(record, policy_, *current);
    if (!dated.has_value()) {
        return std::unexpected{dated.error()};
    }
    const auto written = write_record(directory_descriptor_, record, Publication::create);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto [unused, inserted] = owned_ids_.insert(id.value);
    if (!inserted) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    ++retained_records_;
    return {};
}

auto OutcomeStore::record_prepared(const RequestId &id, const VerifiedRequestOwner &owner)
    -> Result<void> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
    }
    if (!valid_owner(owner.owner_)) {
        return std::unexpected{Error::denied};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto pruned =
        prune_expired_locked(current->boot_identity, current->monotonic_ns, current->wall_ns);
    if (!pruned.has_value()) {
        return std::unexpected{pruned.error()};
    }
    if (retained_records_ >= policy_.maximum_records) {
        return std::unexpected{Error::unavailable};
    }
    Record record{.id = id, .owner = owner.owner_, .committed_child = std::nullopt};
    const auto dated = assign_retention_times(record, policy_, *current);
    if (!dated.has_value()) {
        return std::unexpected{dated.error()};
    }
    const auto written = write_record(directory_descriptor_, record, Publication::create);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto [unused, inserted] = owned_ids_.insert(id.value);
    if (!inserted) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    ++retained_records_;
    return {};
}

auto OutcomeStore::commit(const RequestId &id, const ProcessIdentity &child)
    -> Result<ExecutionResult> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    const CommittedChildIdentity persisted_child{
        .pid = child.pid,
        .start_identity = child.start_identity,
        .pid_namespace = pid_namespace_identity(child.pid),
    };
    const auto current_namespace = current_pid_namespace_identity();
    const auto observed_start = observed_process_start(child.pid);
    if (!valid_id(id) || !valid_committed_child(persisted_child) ||
        !persisted_child.pid_namespace.has_value() || !current_namespace.has_value() ||
        !valid_pid_namespace(*persisted_child.pid_namespace) ||
        *persisted_child.pid_namespace != *current_namespace || !observed_start.has_value() ||
        *observed_start != child.start_identity) {
        return std::unexpected{Error::invalid_input};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    if (!owned_ids_.contains(id.value)) {
        return std::unexpected{Error::denied};
    }
    auto prior = read_record(directory_descriptor_, id);
    if (!prior.has_value() || !prior->has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    if ((*prior)->state != RecordState::prepared) {
        return std::unexpected{Error::denied};
    }
    Record next{
        .id = id,
        .state = RecordState::committed,
        .owner = (*prior)->owner,
        .committed_child = persisted_child,
    };
    const auto dated = assign_retention_times(next, policy_, *current);
    if (!dated.has_value()) {
        return std::unexpected{dated.error()};
    }
    auto written = write_record(directory_descriptor_, next, Publication::replace);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    return outcome(next);
}

auto OutcomeStore::cancel(const RequestId &id) -> Result<ExecutionResult> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    if (!owned_ids_.contains(id.value)) {
        return std::unexpected{Error::denied};
    }
    auto prior = read_record(directory_descriptor_, id);
    if (!prior.has_value() || !prior->has_value()) {
        return unknown(id);
    }
    if ((*prior)->state != RecordState::prepared) {
        return outcome(**prior);
    }
    Record next{
        .id = id,
        .state = RecordState::cancelled,
        .owner = (*prior)->owner,
        .committed_child = std::nullopt,
    };
    const auto dated = assign_retention_times(next, policy_, *current);
    if (!dated.has_value()) {
        return std::unexpected{dated.error()};
    }
    auto written = write_record(directory_descriptor_, next, Publication::replace);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    return outcome(next);
}

auto OutcomeStore::finish(const RequestId &id, const TerminalStatus &status)
    -> Result<ExecutionResult> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    if (!owned_ids_.contains(id.value)) {
        return std::unexpected{Error::denied};
    }
    auto prior = read_record(directory_descriptor_, id);
    if (!prior.has_value() || !prior->has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    if ((*prior)->state != RecordState::committed) {
        return std::unexpected{Error::denied};
    }
    Record next{.id = id, .owner = (*prior)->owner, .committed_child = std::nullopt};
    if (std::holds_alternative<Exited>(status)) {
        next.state = RecordState::exited;
        next.code = std::get<Exited>(status).status;
        if (next.code < 0 || next.code > 255) {
            return std::unexpected{Error::invalid_input};
        }
    } else {
        next.state = RecordState::signaled;
        next.code = std::get<Signaled>(status).signal;
        if (next.code <= 0 || next.code > 64) {
            return std::unexpected{Error::invalid_input};
        }
    }
    const auto dated = assign_retention_times(next, policy_, *current);
    if (!dated.has_value()) {
        return std::unexpected{dated.error()};
    }
    auto written = write_record(directory_descriptor_, next, Publication::replace);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    return outcome(next);
}

auto OutcomeStore::query(const RequestId &id) -> Result<ExecutionResult> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return unknown(id);
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return unknown(id);
    }
    const std::scoped_lock lock{mutex_};
    const auto pruned =
        prune_expired_locked(current->boot_identity, current->monotonic_ns, current->wall_ns);
    if (!pruned.has_value()) {
        return unknown(id);
    }
    auto record = read_record(directory_descriptor_, id);
    if (!record.has_value() || !record->has_value()) {
        return unknown(id);
    }
    return outcome(**record);
}

auto OutcomeStore::request_owner(const RequestId &id) -> Result<std::optional<RequestOwner>> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::nullopt;
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::nullopt;
    }
    const std::scoped_lock lock{mutex_};
    const auto pruned =
        prune_expired_locked(current->boot_identity, current->monotonic_ns, current->wall_ns);
    if (!pruned.has_value()) {
        return std::nullopt;
    }
    auto record = read_record(directory_descriptor_, id);
    if (!record.has_value() || !record->has_value()) {
        return std::nullopt;
    }
    return (**record).owner;
}

auto OutcomeStore::read_owner_and_outcome(const RequestId &id)
    -> Result<std::optional<DurableOwnedOutcome>> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::nullopt;
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::nullopt;
    }
    const std::scoped_lock lock{mutex_};
    const auto pruned =
        prune_expired_locked(current->boot_identity, current->monotonic_ns, current->wall_ns);
    if (!pruned.has_value()) {
        return std::nullopt;
    }
    auto record = read_record(directory_descriptor_, id);
    if (!record.has_value() || !record->has_value() || !(**record).owner.has_value()) {
        return std::nullopt;
    }
    return DurableOwnedOutcome{
        .owner = *(**record).owner,
        .execution = outcome(**record),
    };
}

auto OutcomeStore::settle_for_lifecycle() -> Result<LifecycleOutcomeSettlement> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto records = scan_records(directory_descriptor_);
    if (!records.has_value()) {
        return std::unexpected{records.error()};
    }
    LifecycleOutcomeSettlement settlement;
    for (const ScannedRecord &scanned : *records) {
        const Record &record = scanned.record;
        if (terminal(record.state)) {
            continue;
        }
        if (record.state == RecordState::prepared || record.state == RecordState::unknown) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        if (record.state != RecordState::committed) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        switch (committed_child_state(record, current->boot_identity)) {
        case CommittedChildState::live:
            ++settlement.active_committed_jobs;
            break;
        case CommittedChildState::ambiguous:
            return std::unexpected{Error::unknown_execution_outcome};
        case CommittedChildState::dead_or_reused: {
            Record unknown_record{
                .id = record.id,
                .state = RecordState::unknown,
                .owner = record.owner,
                .committed_child = std::nullopt,
            };
            const auto dated = assign_retention_times(unknown_record, policy_, *current);
            if (!dated.has_value()) {
                return std::unexpected{dated.error()};
            }
            const auto written =
                write_record(directory_descriptor_, unknown_record, Publication::replace);
            if (!written.has_value()) {
                return std::unexpected{written.error()};
            }
            return std::unexpected{Error::unknown_execution_outcome};
        }
        }
    }
    return settlement;
}

auto OutcomeStore::validate_terminal_for_lifecycle() -> Result<LifecycleOutcomeSettlement> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto records = scan_records(directory_descriptor_);
    if (!records.has_value()) {
        return std::unexpected{records.error()};
    }
    LifecycleOutcomeSettlement settlement;
    for (const ScannedRecord &scanned : *records) {
        const Record &record = scanned.record;
        if (terminal(record.state)) {
            continue;
        }
        if (record.state != RecordState::committed) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        if (committed_child_state(record, current->boot_identity) != CommittedChildState::live) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        ++settlement.active_committed_jobs;
    }
    return settlement;
}

auto OutcomeStore::audit_finished_for_lifecycle(const RequestId &id)
    -> Result<FinishedOutcomeAudit> {
    if (!owned_by_current_process() || !valid_id(id)) {
        return std::unexpected{Error::denied};
    }
    const std::scoped_lock lock{mutex_};
    auto data = read_record_bytes(directory_descriptor_, id);
    if (!data.has_value() || !data->has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    auto record = decode(**data, id);
    if (!record.has_value() || !record->owner.has_value()) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto decoded = outcome(*record);
    const auto *const finished = std::get_if<Finished>(&decoded.outcome);
    if (finished == nullptr) {
        return std::unexpected{Error::denied};
    }
    return FinishedOutcomeAudit{
        .request_id = record->id,
        .bytes = std::move(**data),
        .boot_identity = record->boot_identity,
        .owner = std::move(*record->owner),
        .terminal = *finished,
    };
}

auto OutcomeStore::count_current_boot_records_for_lifecycle() -> Result<std::size_t> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    const auto current = current_times(policy_.verified_boot_identity);
    if (!current.has_value()) {
        return std::unexpected{current.error()};
    }
    const std::scoped_lock lock{mutex_};
    const auto records = scan_records(directory_descriptor_);
    if (!records.has_value()) {
        return std::unexpected{records.error()};
    }
    return static_cast<std::size_t>(
        std::ranges::count_if(*records, [&current](const ScannedRecord &scanned) -> bool {
            return scanned.record.boot_identity == current->boot_identity;
        }));
}

auto OutcomeStore::lifecycle_lock_identity() const -> Result<OutcomeStoreLockIdentity> {
    struct stat metadata{};
    if (!owned_by_current_process() || ::fstat(lock_descriptor_, &metadata) != 0 ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != 0U || metadata.st_nlink != 1U ||
        (metadata.st_mode & 0777U) != 0600U || metadata.st_dev == 0 || metadata.st_ino == 0) {
        return std::unexpected{Error::denied};
    }
    return OutcomeStoreLockIdentity{
        .device = static_cast<std::uint64_t>(metadata.st_dev),
        .inode = static_cast<std::uint64_t>(metadata.st_ino),
    };
}

auto query_outcome(const RequestId &id) -> Result<ExecutionResult> {
    auto directory = secure_directory(std::filesystem::path{production_root});
    if (!directory.has_value() || !valid_id(id)) {
        return unknown(id);
    }
    auto record = read_record(directory->get(), id);
    if (!record.has_value() || !record->has_value()) {
        return unknown(id);
    }
    return outcome(**record);
}

} // namespace omarchy::privilege
