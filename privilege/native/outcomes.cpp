#include "outcomes.hpp"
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

namespace omarchy::privilege {
namespace {

constexpr std::size_t record_size{30U};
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

[[nodiscard]] auto checksum(const std::array<std::uint8_t, record_size> &data) -> std::uint32_t {
    std::uint32_t value{2'166'136'261U};
    for (std::size_t index{}; index < record_size - 4U; ++index) {
        value ^= data[index];
        value *= 16'777'619U;
    }
    return value;
}

auto write_u32(std::array<std::uint8_t, record_size> &data, const std::size_t offset,
               const std::uint32_t value) -> void {
    data[offset] = static_cast<std::uint8_t>(value >> 24U);
    data[offset + 1U] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    data[offset + 2U] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    data[offset + 3U] = static_cast<std::uint8_t>(value & 0xffU);
}

[[nodiscard]] auto read_u32(const std::array<std::uint8_t, record_size> &data,
                            const std::size_t offset) -> std::uint32_t {
    return (static_cast<std::uint32_t>(data[offset]) << 24U) |
           (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
           (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) |
           static_cast<std::uint32_t>(data[offset + 3U]);
}

[[nodiscard]] auto encode(const Record &record) -> std::array<std::uint8_t, record_size> {
    std::array<std::uint8_t, record_size> data{};
    data[0] = 'O';
    data[1] = 'A';
    data[2] = 'P';
    data[3] = 'R';
    data[4] = 1U;
    data[5] = static_cast<std::uint8_t>(record.state);
    for (std::size_t index{}; index < record.id.value.size(); ++index) {
        data[index + 6U] = std::to_integer<std::uint8_t>(record.id.value[index]);
    }
    write_u32(data, 22U, std::bit_cast<std::uint32_t>(record.code));
    write_u32(data, 26U, checksum(data));
    return data;
}

[[nodiscard]] auto decode(const std::array<std::uint8_t, record_size> &data, const RequestId &id)
    -> Result<Record> {
    if (data[0] != 'O' || data[1] != 'A' || data[2] != 'P' || data[3] != 'R' || data[4] != 1U ||
        read_u32(data, 26U) != checksum(data)) {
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
    return Record{
        .id = id,
        .state = static_cast<RecordState>(data[5]),
        .code = std::bit_cast<std::int32_t>(read_u32(data, 22U)),
    };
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
        (metadata.st_mode & 0777U) != 0600U || !std::cmp_equal(metadata.st_size, record_size)) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    std::array<std::uint8_t, record_size> data{};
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
    if (!owned_by_current_process()) {
        return std::unexpected{Error::denied};
    }
    if (!valid_id(id)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    const auto written = write_record(directory_descriptor_, Record{.id = id}, Publication::create);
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
    Record const next{.id = id, .state = RecordState::committed};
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
    Record const next{.id = id, .state = RecordState::cancelled};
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
    Record next{.id = id};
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
