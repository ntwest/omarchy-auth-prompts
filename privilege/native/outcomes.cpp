#include "outcomes.hpp"
#include "launcher.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <fcntl.h>
#include <filesystem>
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
constexpr std::size_t minimum_v2_record_size{31U};
constexpr std::size_t maximum_v2_record_size{4'192U};
constexpr std::string_view production_root{"/var/lib/omarchy-privilege/outcomes"};

enum class RecordState : std::uint8_t {
    prepared = 1U,
    cancelled = 2U,
    committed = 3U,
    exited = 4U,
    signaled = 5U,
};

struct Record final {
    RequestId id;
    RecordState state{RecordState::prepared};
    std::int32_t code{};
    std::optional<RequestOwner> owner;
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
    data.reserve(minimum_v2_record_size + owner_size);
    data.insert(data.end(), {'O', 'A', 'P', 'R', 2U, static_cast<std::uint8_t>(record.state)});
    append_array(data, record.id.value);
    append_u32(data, std::bit_cast<std::uint32_t>(record.code));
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
    data.resize(data.size() + 4U);
    const std::uint32_t sum = checksum(data);
    const std::size_t checksum_offset = data.size() - 4U;
    data[checksum_offset] = static_cast<std::uint8_t>(sum >> 24U);
    data[checksum_offset + 1U] = static_cast<std::uint8_t>((sum >> 16U) & 0xffU);
    data[checksum_offset + 2U] = static_cast<std::uint8_t>((sum >> 8U) & 0xffU);
    data[checksum_offset + 3U] = static_cast<std::uint8_t>(sum & 0xffU);
    return data;
}

[[nodiscard]] auto decode(const std::vector<std::uint8_t> &data, const RequestId &id)
    -> Result<Record> {
    if (data.size() < minimum_v2_record_size || data[0] != 'O' || data[1] != 'A' ||
        data[2] != 'P' || data[3] != 'R' || data[4] != 2U) {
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
        data[5] > static_cast<std::uint8_t>(RecordState::signaled)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::size_t offset{22U};
    const auto code = take_u32(data, offset);
    if (!code.has_value() || offset >= data.size()) {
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
    };
    if (has_owner == 0U) {
        if (offset != data.size() - 4U) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
        return record;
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
        !original_start.has_value() || offset != data.size() - 4U) {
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
    return record;
}

[[nodiscard]] auto read_record(const int directory, const RequestId &id)
    -> Result<std::optional<Record>> {
    const std::string name = hex(id);
    Descriptor const file{::openat(directory, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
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
    if (size < minimum_v2_record_size || size > maximum_v2_record_size) {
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
    auto parsed = decode(data, id);
    if (!parsed.has_value()) {
        return std::unexpected{parsed.error()};
    }
    return *parsed;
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
    }
    return ExecutionResult{.request_id = record.id, .outcome = result};
}

[[nodiscard]] auto unknown(const RequestId &id) -> ExecutionResult {
    return ExecutionResult{.request_id = id, .outcome = Unknown{}};
}

} // namespace

OutcomeStore::OutcomeStore(const VerifiedDirectory directory) noexcept
    : directory_descriptor_{directory.descriptor}, owner_pid_{::getpid()} {}

OutcomeStore::~OutcomeStore() { (void)::close(directory_descriptor_); }

auto OutcomeStore::owned_by_current_process() const noexcept -> bool {
    return owner_pid_ == ::getpid();
}

auto OutcomeStore::open(const std::filesystem::path &root)
    -> Result<std::unique_ptr<OutcomeStore>> {
    auto directory = secure_directory(root);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    auto store = std::make_unique<OutcomeStore>(VerifiedDirectory{directory->get()});
    (void)directory->release();
    return store;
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
    const std::scoped_lock lock{mutex_};
    const auto written = write_record(directory_descriptor_,
                                      Record{.id = id, .owner = std::nullopt}, Publication::create);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto [unused, inserted] = owned_ids_.insert(id.value);
    return inserted ? Result<void>{} : Result<void>{std::unexpected{Error::unavailable}};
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
    const std::scoped_lock lock{mutex_};
    const auto written = write_record(directory_descriptor_,
                                      Record{.id = id, .owner = owner.owner_}, Publication::create);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto [unused, inserted] = owned_ids_.insert(id.value);
    return inserted ? Result<void>{} : Result<void>{std::unexpected{Error::unavailable}};
}

auto OutcomeStore::commit(const RequestId &id) -> Result<ExecutionResult> {
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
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
    Record const next{.id = id, .state = RecordState::committed, .owner = (*prior)->owner};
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
    Record const next{.id = id, .state = RecordState::cancelled, .owner = (*prior)->owner};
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
    Record next{.id = id, .owner = (*prior)->owner};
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
    const std::scoped_lock lock{mutex_};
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
    const std::scoped_lock lock{mutex_};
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
    const std::scoped_lock lock{mutex_};
    auto record = read_record(directory_descriptor_, id);
    if (!record.has_value() || !record->has_value() || !(**record).owner.has_value()) {
        return std::nullopt;
    }
    return DurableOwnedOutcome{
        .owner = *(**record).owner,
        .execution = outcome(**record),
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
