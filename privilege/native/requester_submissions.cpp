#include "requester_submissions.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <limits>
#include <linux/fs.h>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr std::string_view record_magic{"RSB\x01"};
constexpr std::size_t maximum_field_bytes{4'096U};
constexpr std::size_t minimum_record_bytes{91U};
constexpr std::size_t maximum_record_bytes{12'384U};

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
        const int result = descriptor_;
        descriptor_ = -1;
        return result;
    }
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            (void)::close(descriptor_);
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

[[nodiscard]] auto nonzero(const auto &value) -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_submission(const RequesterSubmission &submission) -> bool {
    return nonzero(submission.request_id.value) && nonzero(submission.route_id.value) &&
           submission.requester_uid != 0U && !submission.target_broker.pinned_key.empty() &&
           submission.target_broker.pinned_key.size() <= maximum_field_bytes &&
           submission.original_caller.uid == submission.requester_uid &&
           submission.original_caller.pid > 0 && submission.original_caller.start_identity != 0U &&
           submission.requester_cgroup_identity != 0U &&
           !submission.invocation_digest.value.empty() &&
           submission.invocation_digest.value.size() <= maximum_field_bytes &&
           !submission.target_boot_identity.value.empty() &&
           submission.target_boot_identity.value.size() <= maximum_field_bytes &&
           submission.policy_generation != 0U;
}

[[nodiscard]] auto file_name(const RequestId &id) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string result{"s-"};
    result.reserve(34U);
    for (const std::byte value : id.value) {
        const auto byte = std::to_integer<std::uint8_t>(value);
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] auto origin_proof_name(const RequestId &id) -> std::string {
    std::string result = file_name(id);
    result.front() = 'p';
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
        struct stat metadata{};
        if (next.get() < 0 || ::fstat(next.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
            metadata.st_uid != 0 || (metadata.st_mode & 0022U) != 0U) {
            return std::unexpected{Error::denied};
        }
        current = std::move(next);
    }
    struct stat metadata{};
    if (::fstat(current.get(), &metadata) != 0 || (metadata.st_mode & 0777U) != 0700U) {
        return std::unexpected{Error::denied};
    }
    return current;
}

[[nodiscard]] auto entry_count(const int directory) -> Result<std::size_t> {
    struct stat expected{};
    if (::fstat(directory, &expected) != 0) {
        return std::unexpected{Error::unavailable};
    }
    const int independent =
        ::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (independent < 0) {
        return std::unexpected{Error::unavailable};
    }
    struct stat actual{};
    if (::fstat(independent, &actual) != 0 || actual.st_dev != expected.st_dev ||
        actual.st_ino != expected.st_ino) {
        (void)::close(independent);
        return std::unexpected{Error::denied};
    }
    DIR *const entries = ::fdopendir(independent);
    if (entries == nullptr) {
        (void)::close(independent);
        return std::unexpected{Error::unavailable};
    }
    std::size_t count{};
    errno = 0;
    while (dirent *const entry = ::readdir(entries)) {
        const std::string_view name{entry->d_name};
        if (name == "." || name == "..") {
            continue;
        }
        if (count == RequesterSubmissionStore::maximum_entries) {
            (void)::closedir(entries);
            return count + 1U;
        }
        ++count;
        errno = 0;
    }
    const int error = errno;
    (void)::closedir(entries);
    return error == 0 ? Result<std::size_t>{count}
                      : Result<std::size_t>{std::unexpected{Error::unavailable}};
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

auto append_array(std::vector<std::uint8_t> &data, const auto &value) -> void {
    for (const std::byte byte : value) {
        data.push_back(std::to_integer<std::uint8_t>(byte));
    }
}

[[nodiscard]] auto take_u32(const std::vector<std::uint8_t> &data, std::size_t &offset)
    -> std::optional<std::uint32_t> {
    if (offset > data.size() || data.size() - offset < 4U) {
        return std::nullopt;
    }
    const auto result = (static_cast<std::uint32_t>(data[offset]) << 24U) |
                        (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
                        (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) |
                        static_cast<std::uint32_t>(data[offset + 3U]);
    offset += 4U;
    return result;
}

[[nodiscard]] auto take_u64(const std::vector<std::uint8_t> &data, std::size_t &offset)
    -> std::optional<std::uint64_t> {
    if (offset > data.size() || data.size() - offset < 8U) {
        return std::nullopt;
    }
    std::uint64_t result{};
    for (std::size_t index{}; index < 8U; ++index) {
        result = (result << 8U) | static_cast<std::uint64_t>(data[offset + index]);
    }
    offset += 8U;
    return result;
}

[[nodiscard]] auto take_array(const std::vector<std::uint8_t> &data, std::size_t &offset,
                              auto &result) -> bool {
    if (offset > data.size() || data.size() - offset < result.size()) {
        return false;
    }
    for (std::size_t index{}; index < result.size(); ++index) {
        result[index] = static_cast<std::byte>(data[offset + index]);
    }
    offset += result.size();
    return true;
}

[[nodiscard]] auto encode(const RequesterSubmission &submission) -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> result;
    result.reserve(minimum_record_bytes + submission.target_broker.pinned_key.size());
    for (const char value : record_magic) {
        result.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(value)));
    }
    append_array(result, submission.request_id.value);
    append_array(result, submission.route_id.value);
    append_u32(result, submission.requester_uid);
    append_u32(result, static_cast<std::uint32_t>(submission.target_broker.pinned_key.size()));
    append_array(result, submission.target_broker.pinned_key);
    append_u32(result, static_cast<std::uint32_t>(submission.invocation_digest.value.size()));
    append_array(result, submission.invocation_digest.value);
    append_u32(result, static_cast<std::uint32_t>(submission.target_boot_identity.value.size()));
    append_array(result, submission.target_boot_identity.value);
    append_u32(result, submission.original_caller.uid);
    append_u32(result, static_cast<std::uint32_t>(submission.original_caller.pid));
    append_u64(result, submission.original_caller.start_identity);
    append_u64(result, submission.requester_cgroup_identity);
    append_u64(result, submission.policy_generation);
    result.resize(result.size() + 4U);
    const auto sum = checksum(result);
    const auto offset = result.size() - 4U;
    result[offset] = static_cast<std::uint8_t>(sum >> 24U);
    result[offset + 1U] = static_cast<std::uint8_t>((sum >> 16U) & 0xffU);
    result[offset + 2U] = static_cast<std::uint8_t>((sum >> 8U) & 0xffU);
    result[offset + 3U] = static_cast<std::uint8_t>(sum & 0xffU);
    return result;
}

[[nodiscard]] auto decode(const std::vector<std::uint8_t> &data, const RequestId &request_id)
    -> Result<RequesterSubmission> {
    if (data.size() < minimum_record_bytes || data.size() > maximum_record_bytes ||
        !std::ranges::equal(std::span{data}.first(record_magic.size()), record_magic)) {
        return std::unexpected{Error::denied};
    }
    std::size_t checksum_offset = data.size() - 4U;
    const auto saved_sum = take_u32(data, checksum_offset);
    if (!saved_sum.has_value() || *saved_sum != checksum(data)) {
        return std::unexpected{Error::denied};
    }
    std::size_t offset{record_magic.size()};
    RequesterSubmission result{};
    if (!take_array(data, offset, result.request_id.value) ||
        !take_array(data, offset, result.route_id.value)) {
        return std::unexpected{Error::denied};
    }
    const auto requester_uid = take_u32(data, offset);
    const auto key_size = take_u32(data, offset);
    if (!requester_uid.has_value() || !key_size.has_value() || *key_size == 0U ||
        *key_size > maximum_field_bytes || offset > data.size() ||
        data.size() - offset < *key_size + 46U) {
        return std::unexpected{Error::denied};
    }
    result.requester_uid = *requester_uid;
    result.target_broker.pinned_key.reserve(*key_size);
    for (std::size_t index{}; index < *key_size; ++index) {
        result.target_broker.pinned_key.push_back(static_cast<std::byte>(data[offset + index]));
    }
    offset += *key_size;
    const auto digest_size = take_u32(data, offset);
    if (!digest_size.has_value() || *digest_size != 32U || offset > data.size() ||
        data.size() - offset < *digest_size + 41U) {
        return std::unexpected{Error::denied};
    }
    result.invocation_digest.value.reserve(*digest_size);
    for (std::size_t index{}; index < *digest_size; ++index) {
        result.invocation_digest.value.push_back(static_cast<std::byte>(data[offset + index]));
    }
    offset += *digest_size;
    const auto boot_size = take_u32(data, offset);
    if (!boot_size.has_value() || *boot_size == 0U || *boot_size > maximum_field_bytes ||
        offset > data.size() || data.size() - offset < *boot_size + 36U) {
        return std::unexpected{Error::denied};
    }
    result.target_boot_identity.value.reserve(*boot_size);
    for (std::size_t index{}; index < *boot_size; ++index) {
        result.target_boot_identity.value.push_back(static_cast<std::byte>(data[offset + index]));
    }
    offset += *boot_size;
    const auto original_uid = take_u32(data, offset);
    const auto original_pid = take_u32(data, offset);
    const auto original_start = take_u64(data, offset);
    const auto cgroup = take_u64(data, offset);
    const auto generation = take_u64(data, offset);
    if (!original_uid.has_value() || !original_pid.has_value() ||
        *original_pid > static_cast<std::uint32_t>(std::numeric_limits<ProcessId>::max()) ||
        !original_start.has_value() || !cgroup.has_value() || !generation.has_value() ||
        offset != data.size() - 4U) {
        return std::unexpected{Error::denied};
    }
    result.original_caller = {
        .uid = *original_uid,
        .pid = static_cast<ProcessId>(*original_pid),
        .start_identity = *original_start,
    };
    result.requester_cgroup_identity = *cgroup;
    result.policy_generation = *generation;
    if (result.request_id.value != request_id.value || !valid_submission(result)) {
        return std::unexpected{Error::denied};
    }
    return result;
}

[[nodiscard]] auto read_record(const int directory, const RequestId &request_id)
    -> Result<std::optional<RequesterSubmission>> {
    const auto name = file_name(request_id);
    Descriptor const file{::openat(directory, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (file.get() < 0) {
        return errno == ENOENT
                   ? Result<std::optional<RequesterSubmission>>{std::nullopt}
                   : Result<std::optional<RequesterSubmission>>{std::unexpected{Error::denied}};
    }
    struct stat metadata{};
    if (::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 ||
        metadata.st_nlink != 1 || (metadata.st_mode & 0777U) != 0600U || metadata.st_size < 0) {
        return std::unexpected{Error::denied};
    }
    const auto size = static_cast<std::size_t>(metadata.st_size);
    if (size < minimum_record_bytes || size > maximum_record_bytes) {
        return std::unexpected{Error::denied};
    }
    std::vector<std::uint8_t> data(size);
    std::size_t offset{};
    while (offset < data.size()) {
        const auto count = ::pread(file.get(), data.data() + offset, data.size() - offset,
                                   static_cast<off_t>(offset));
        if (count <= 0) {
            return std::unexpected{Error::denied};
        }
        offset += static_cast<std::size_t>(count);
    }
    const auto result = decode(data, request_id);
    return result.has_value()
               ? Result<std::optional<RequesterSubmission>>{*result}
               : Result<std::optional<RequesterSubmission>>{std::unexpected{result.error()}};
}

[[nodiscard]] auto write_all(const int descriptor, const std::vector<std::uint8_t> &data) -> bool {
    std::size_t offset{};
    while (offset < data.size()) {
        const auto count = ::write(descriptor, data.data() + offset, data.size() - offset);
        if (count <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    return true;
}

[[nodiscard]] auto publish_record(const int directory, const RequesterSubmission &submission)
    -> Result<void> {
    std::array<std::uint8_t, 8> random{};
    if (::getrandom(random.data(), random.size(), 0U) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string temporary{"t-"};
    temporary.reserve(52U);
    temporary += file_name(submission.request_id);
    temporary.push_back('-');
    for (const std::uint8_t value : random) {
        temporary.push_back(digits[value >> 4U]);
        temporary.push_back(digits[value & 0x0fU]);
    }
    Descriptor file{::openat(directory, temporary.c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto remove_temporary = [&] { (void)::unlinkat(directory, temporary.c_str(), 0); };
    const auto data = encode(submission);
    if (!write_all(file.get(), data) || ::fsync(file.get()) != 0) {
        remove_temporary();
        return std::unexpected{Error::unavailable};
    }
    file.reset();
    const auto permanent = file_name(submission.request_id);
    if (::syscall(SYS_renameat2, directory, temporary.c_str(), directory, permanent.c_str(),
                  RENAME_NOREPLACE) != 0) {
        const int error = errno;
        remove_temporary();
        return error == EEXIST ? Result<void>{std::unexpected{Error::denied}}
                               : Result<void>{std::unexpected{Error::unavailable}};
    }
    if (::fsync(directory) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

} // namespace

RequesterSubmissionStore::RequesterSubmissionStore(const VerifiedDirectory directory) noexcept
    : directory_descriptor_{directory.descriptor}, owner_pid_{::getpid()} {}

RequesterSubmissionStore::~RequesterSubmissionStore() { (void)::close(directory_descriptor_); }

auto RequesterSubmissionStore::owned_by_current_process() const noexcept -> bool {
    return owner_pid_ == ::getpid();
}

auto RequesterSubmissionStore::open(const std::filesystem::path &root)
    -> Result<std::unique_ptr<RequesterSubmissionStore>> {
    auto directory = secure_directory(root);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto existing_entries = entry_count(directory->get());
    if (!existing_entries.has_value() || *existing_entries > maximum_entries) {
        return std::unexpected{existing_entries.has_value() ? Error::denied
                                                            : existing_entries.error()};
    }
    auto store =
        std::make_unique<RequesterSubmissionStore>(VerifiedDirectory{directory->release()});
    return store;
}

auto RequesterSubmissionStore::record(const RequesterSubmission &submission) -> Result<void> {
    if (!owned_by_current_process() || ::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    if (!valid_submission(submission)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::scoped_lock lock{mutex_};
    if (recorded_ids_.contains(submission.request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const auto capacity = has_capacity_for_new_entry();
    if (!capacity.has_value()) {
        return std::unexpected{capacity.error()};
    }
    const auto written = publish_record(directory_descriptor_, submission);
    if (!written.has_value()) {
        return std::unexpected{written.error()};
    }
    const auto [unused, inserted] = recorded_ids_.insert(submission.request_id.value);
    return inserted ? Result<void>{} : Result<void>{std::unexpected{Error::unavailable}};
}

auto RequesterSubmissionStore::lookup(const RequestId &request_id)
    -> Result<std::optional<RequesterSubmission>> {
    if (!owned_by_current_process() || ::geteuid() != 0 || !nonzero(request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const std::scoped_lock lock{mutex_};
    return read_record(directory_descriptor_, request_id);
}

auto RequesterSubmissionStore::reserve_origin_proof(const RequestId &request_id) -> Result<void> {
    if (!owned_by_current_process() || ::geteuid() != 0 || !nonzero(request_id.value)) {
        return std::unexpected{Error::denied};
    }
    const std::scoped_lock lock{mutex_};
    const auto record = read_record(directory_descriptor_, request_id);
    if (!record.has_value() || !record->has_value()) {
        return std::unexpected{record.has_value() ? Error::denied : record.error()};
    }
    const auto capacity = has_capacity_for_new_entry();
    if (!capacity.has_value()) {
        return std::unexpected{capacity.error()};
    }
    const auto name = origin_proof_name(request_id);
    const Descriptor marker{::openat(directory_descriptor_, name.c_str(),
                                     O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)};
    if (marker.get() < 0) {
        return std::unexpected{errno == EEXIST ? Error::denied : Error::unavailable};
    }
    if (::fsync(marker.get()) != 0 || ::fsync(directory_descriptor_) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

auto RequesterSubmissionStore::has_capacity_for_new_entry() const -> Result<void> {
    const auto entries = entry_count(directory_descriptor_);
    if (!entries.has_value()) {
        return std::unexpected{entries.error()};
    }
    return *entries < maximum_entries ? Result<void>{}
                                      : Result<void>{std::unexpected{Error::denied}};
}

} // namespace omarchy::privilege
